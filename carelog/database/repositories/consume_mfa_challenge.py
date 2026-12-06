from datetime import datetime

from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def consume_mfa_challenge(
    cursor: Cursor,
    challenge_digest: bytes,
    purpose: str,
    user_id: int,
    credential_id: int,
    credential_version: int,
    auth_generation: int,
    now: datetime,
    max_age_seconds: int
) -> int | None:

    # Used by the "auth" database capability.
    # ONE statement checks the challenge and inserts its consumption marker.
    # The challenge must exist with this digest, this purpose, this user, this
    # credential id and version and this generation, it must be unexpired and
    # younger than max_age_seconds counted from issued_at (not only from the
    # remaining time), the account generation must still be the one of the
    # challenge, the account must be active, and the password credential must
    # still have the bound id and version. The unique constraint on the
    # marker makes the challenge single-use: of two concurrent statements, the
    # second waits for the first and then inserts nothing.
    # The caller must run this statement in the same transaction that records
    # the replay protection and issues the session.
    # Returns the challenge id, or None if any check failed or the challenge
    # was consumed before.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO mfa_challenge_consumptions (challenge_id)
        SELECT c.id
        FROM mfa_challenges AS c
        WHERE c.challenge_digest = %s
          AND c.purpose = %s
          AND c.user_id = %s
          AND c.credential_id = %s
          AND c.credential_version = %s
          AND c.auth_generation = %s
          AND c.issued_at <= %s
          AND c.expires_at > %s
          AND c.issued_at + (%s::integer) * INTERVAL '1 second' > %s
          AND (
              SELECT MAX(a.auth_generation)
              FROM account_auth_state AS a
              WHERE a.user_id = c.user_id
          ) = c.auth_generation
          AND EXISTS (
              SELECT 1
              FROM users AS u
              WHERE u.id = c.user_id
                AND u.is_active
          )
          AND EXISTS (
              SELECT 1
              FROM password_credentials AS p
              WHERE p.id = c.credential_id
                AND p.user_id = c.user_id
                AND p.version = c.credential_version
          )
        ON CONFLICT (challenge_id) DO NOTHING
        RETURNING challenge_id
        """,
        (
            challenge_digest,
            purpose,
            user_id,
            credential_id,
            credential_version,
            auth_generation,
            now,
            now,
            max_age_seconds,
            now
        )
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return result[0]
