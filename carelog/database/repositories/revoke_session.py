from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def revoke_session(cursor: Cursor, session_id: int) -> bool:

    # Used by the "auth" database capability.
    # A revocation is a marker row that is only added, never changed or
    # removed. The unique constraint on session_id keeps the first
    # revocation time. Returns False if the session is already revoked.
    # A session that does not exist raises AuthStatementError (foreign
    # key violation).
    execute_auth_statement(
        cursor,
        """
        INSERT INTO session_revocations (session_id)
        VALUES (%s)
        ON CONFLICT (session_id) DO NOTHING
        RETURNING id
        """,
        (session_id,)
    )

    return cursor.fetchone() is not None
