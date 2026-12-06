from datetime import datetime

from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def insert_authenticated_session(
    cursor: Cursor,
    user_id: int,
    credential_id: int,
    credential_version: int,
    expected_generation: int,
    token_digest: bytes,
    assurance_level: str,
    expires_at: datetime,
    max_active_sessions: int
) -> tuple[int, datetime] | None:

    # Used by the "auth" database capability.
    # ONE statement checks and inserts, so all checks use one snapshot of
    # the database: the account is active, the password credential still
    # has the verified id and version and a usable Argon2id verifier, the
    # current generation (the highest one in the ledger) is the expected
    # one, and the account has fewer than max_active_sessions sessions that
    # are neither expired nor revoked and have the current generation (a
    # session of an older generation never validates again, so it must not
    # fill the limit). The generation of the session is
    # read from the ledger and never chosen by the caller.
    # A change that commits after the snapshot is caught when the session
    # is validated: every security change appends a generation.
    # Under concurrent issuance the session limit is a soft limit: two
    # statements with the same snapshot can both pass it.
    # Returns (session id, created_at), or None if any check failed.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO sessions (
            user_id, token_digest, auth_generation, assurance_level, expires_at
        )
        SELECT %s, %s, g.auth_generation, %s, %s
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
          AND (
              SELECT COUNT(*)
              FROM sessions AS s
              WHERE s.user_id = %s
                AND s.auth_generation = g.auth_generation
                AND s.expires_at > (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')
                AND NOT EXISTS (
                    SELECT 1
                    FROM session_revocations AS r
                    WHERE r.session_id = s.id
                )
          ) < %s
        RETURNING id, created_at
        """,
        (
            user_id,
            token_digest,
            assurance_level,
            expires_at,
            user_id,
            expected_generation,
            user_id,
            credential_id,
            user_id,
            credential_version,
            user_id,
            max_active_sessions
        )
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return (result[0], result[1])
