from datetime import datetime

from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def insert_session(
    cursor: Cursor,
    user_id: int,
    token_digest: bytes,
    auth_generation: int,
    assurance_level: str,
    expires_at: datetime
) -> int:

    # Used by the "auth" database capability.
    # Only the 32-byte digest of the session token is stored, never the
    # token. created_at gets the database clock from its default value.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO sessions (
            user_id, token_digest, auth_generation, assurance_level, expires_at
        )
        VALUES (%s, %s, %s, %s, %s)
        RETURNING id
        """,
        (user_id, token_digest, auth_generation, assurance_level, expires_at)
    )

    return cursor.fetchone()[0]
