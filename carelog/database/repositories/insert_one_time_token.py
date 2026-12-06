from datetime import datetime

from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def insert_one_time_token(
    cursor: Cursor,
    user_id: int,
    purpose: str,
    token_digest: bytes,
    expires_at: datetime
) -> int:

    # Used by the "auth" database capability.
    # Only the 32-byte digest of the token is stored, never the token.
    # issued_at gets the database clock from its default value.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO one_time_tokens (user_id, purpose, token_digest, expires_at)
        VALUES (%s, %s, %s, %s)
        RETURNING id
        """,
        (user_id, purpose, token_digest, expires_at)
    )

    return cursor.fetchone()[0]
