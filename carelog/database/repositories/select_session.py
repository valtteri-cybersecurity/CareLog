from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def select_session(cursor: Cursor, token_digest: bytes) -> dict | None:

    # Used by the "auth" database capability.
    # The digest is only used to find the row and is not returned. The
    # service decides whether the session is still valid.
    # Returns None if no session has this digest.
    execute_auth_statement(
        cursor,
        """
        SELECT id, user_id, auth_generation, assurance_level,
               created_at, expires_at, revoked_at
        FROM sessions
        WHERE token_digest = %s
        """,
        (token_digest,)
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return {
        "id": result[0],
        "user_id": result[1],
        "auth_generation": result[2],
        "assurance_level": result[3],
        "created_at": result[4],
        "expires_at": result[5],
        "revoked_at": result[6],
    }
