from datetime import datetime

from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def insert_mfa_challenge(
    cursor: Cursor,
    user_id: int,
    challenge_digest: bytes,
    credential_id: int,
    credential_version: int,
    expected_generation: int,
    issued_at: datetime,
    expires_at: datetime,
    max_open_challenges: int
) -> int | None:

    # Used by the "auth" database capability.
    # ONE statement checks and inserts, so all checks use one snapshot of the
    # database: the account is active, the password credential still has the
    # verified id and version, the current generation (the highest one in the
    # ledger) is the expected one, the account has an active authenticator,
    # and it has fewer than max_open_challenges open challenges (not expired
    # and not consumed). The generation of the challenge is read from the
    # ledger and never chosen by the caller. Only the digest of the opaque
    # challenge token is stored. A digest that already exists inserts nothing.
    # Returns the challenge id, or None if any check failed.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO mfa_challenges (
            user_id, purpose, challenge_digest, credential_id,
            credential_version, auth_generation, issued_at, expires_at
        )
        SELECT %s, 'mfa-login', %s, %s, %s, g.auth_generation, %s, %s
        FROM (
            SELECT MAX(auth_generation) AS auth_generation
            FROM account_auth_state
            WHERE user_id = %s
        ) AS g
        WHERE g.auth_generation = %s
          AND EXISTS (
              SELECT 1
              FROM users AS u
              WHERE u.id = %s
                AND u.is_active
          )
          AND EXISTS (
              SELECT 1
              FROM password_credentials AS c
              WHERE c.id = %s
                AND c.user_id = %s
                AND c.version = %s
                AND c.verifier IS NOT NULL
                AND c.verifier_format = 'argon2id'
          )
          AND EXISTS (
              SELECT 1
              FROM mfa_authenticators AS a
              JOIN mfa_authenticator_activations AS act
                ON act.authenticator_id = a.id
              WHERE a.user_id = %s
                AND NOT EXISTS (
                    SELECT 1
                    FROM mfa_authenticator_revocations AS r
                    WHERE r.authenticator_id = a.id
                )
          )
          AND (
              SELECT COUNT(*)
              FROM mfa_challenges AS ch
              WHERE ch.user_id = %s
                AND ch.purpose = 'mfa-login'
                AND ch.expires_at > %s
                AND NOT EXISTS (
                    SELECT 1
                    FROM mfa_challenge_consumptions AS k
                    WHERE k.challenge_id = ch.id
                )
          ) < %s
        ON CONFLICT (challenge_digest) DO NOTHING
        RETURNING id
        """,
        (
            user_id,
            challenge_digest,
            credential_id,
            credential_version,
            issued_at,
            expires_at,
            user_id,
            expected_generation,
            user_id,
            credential_id,
            user_id,
            credential_version,
            user_id,
            user_id,
            issued_at,
            max_open_challenges
        )
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return result[0]
