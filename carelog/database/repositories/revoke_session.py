from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def revoke_session(cursor: Cursor, session_id: int) -> bool:

    # Used by the "auth" database capability.
    # Returns False if the session does not exist or is already revoked,
    # so the first revocation time is never overwritten.
    execute_auth_statement(
        cursor,
        """
        UPDATE sessions
        SET revoked_at = (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')
        WHERE id = %s
          AND revoked_at IS NULL
        """,
        (session_id,)
    )

    return cursor.rowcount > 0
