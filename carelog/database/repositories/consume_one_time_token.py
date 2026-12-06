from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def consume_one_time_token(
    cursor: Cursor,
    purpose: str,
    token_digest: bytes
) -> int | None:

    # Used by the "auth" database capability.
    # One atomic UPDATE checks and consumes the token, so two requests
    # cannot both use it. The database clock decides if it has expired.
    # Returns the user id, or None if the token is unknown, already used,
    # expired or has another purpose.
    execute_auth_statement(
        cursor,
        """
        UPDATE one_time_tokens
        SET consumed_at = (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')
        WHERE purpose = %s
          AND token_digest = %s
          AND consumed_at IS NULL
          AND expires_at > (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')
        RETURNING user_id
        """,
        (purpose, token_digest)
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return result[0]
