from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def delete_expired_auth_records(cursor: Cursor) -> dict:

    # Used by the "auth_maintenance" database capability.
    # Removes the sessions and one-time tokens whose expiry time has
    # passed according to the database clock.
    execute_auth_statement(
        cursor,
        """
        DELETE FROM sessions
        WHERE expires_at <= (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')
        """,
        ()
    )

    deleted_sessions = cursor.rowcount

    execute_auth_statement(
        cursor,
        """
        DELETE FROM one_time_tokens
        WHERE expires_at <= (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')
        """,
        ()
    )

    deleted_tokens = cursor.rowcount

    return {
        "sessions": deleted_sessions,
        "one_time_tokens": deleted_tokens,
    }
