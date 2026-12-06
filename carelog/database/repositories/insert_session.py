from datetime import datetime

from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def insert_session(
    cursor: Cursor,
    user_id: int,
    token_digest: bytes,
    expected_generation: int,
    assurance_level: str,
    expires_at: datetime
) -> int | None:

    # Used by the "auth" database capability.
    # Only the 32-byte digest of the session token is stored, never the
    # token. created_at gets the database clock from its default value.
    # The generation of the session is never chosen by the caller: it is
    # read from the ledger in the same statement. The row is inserted only
    # if the current generation of the account (the highest one) equals
    # expected_generation.
    # Returns the session id, or None if the account has no authorization
    # state or its current generation differs from expected_generation.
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
        RETURNING id
        """,
        (
            user_id,
            token_digest,
            assurance_level,
            expires_at,
            user_id,
            expected_generation
        )
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return result[0]
