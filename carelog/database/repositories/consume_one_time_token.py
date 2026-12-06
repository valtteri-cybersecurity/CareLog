from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def consume_one_time_token(
    cursor: Cursor,
    purpose: str,
    token_digest: bytes
) -> int | None:

    # Used by the "auth" database capability.
    # Both statements run in the caller's transaction. The first one adds
    # the consumption marker of a matching, unexpired token. The unique
    # constraint on token_id makes the token single-use, also when two
    # requests use it at the same time: only one of them inserts the
    # marker. The database clock decides if the token has expired.
    # Returns the user id, or None if the token is unknown, already used,
    # expired or has another purpose.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO one_time_token_consumptions (token_id)
        SELECT t.id
        FROM one_time_tokens AS t
        WHERE t.purpose = %s
          AND t.token_digest = %s
          AND t.expires_at > (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')
        ON CONFLICT (token_id) DO NOTHING
        RETURNING token_id
        """,
        (purpose, token_digest)
    )

    result = cursor.fetchone()

    if result is None:
        return None

    token_id = result[0]

    execute_auth_statement(
        cursor,
        """
        SELECT user_id
        FROM one_time_tokens
        WHERE id = %s
        """,
        (token_id,)
    )

    return cursor.fetchone()[0]
