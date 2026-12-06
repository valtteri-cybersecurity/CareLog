from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def revoke_user_sessions(cursor: Cursor, user_id: int) -> int:

    # Used by the "auth" database capability.
    # Adds a revocation marker for every unexpired session of the account
    # that has none yet. An expired session never validates and may be
    # removed by the cleanup at the same moment, so it gets no marker. Returns the number of sessions revoked by this call. A
    # session that another transaction inserts at the same time is not
    # covered by the markers: the service also appends a generation, which
    # stops every session of an older generation.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO session_revocations (session_id)
        SELECT s.id
        FROM sessions AS s
        WHERE s.user_id = %s
          AND s.expires_at > (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')
        ON CONFLICT (session_id) DO NOTHING
        """,
        (user_id,)
    )

    return cursor.rowcount
