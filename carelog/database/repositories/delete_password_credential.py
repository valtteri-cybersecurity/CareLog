from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def delete_password_credential(cursor: Cursor, user_id: int) -> bool:

    # Used by the "auth" database capability.
    # After this the account has no password sign-in.
    # Returns False if the account had no credential.
    execute_auth_statement(
        cursor,
        """
        DELETE FROM password_credentials
        WHERE user_id = %s
        """,
        (user_id,)
    )

    return cursor.rowcount > 0
