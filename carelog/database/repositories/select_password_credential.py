from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def select_password_credential(cursor: Cursor, user_id: int) -> dict | None:

    # Used by the "auth" database capability.
    # Returns None if the account has no password sign-in.
    execute_auth_statement(
        cursor,
        """
        SELECT user_id, verifier, verifier_format, version, changed_at
        FROM password_credentials
        WHERE user_id = %s
        """,
        (user_id,)
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return {
        "user_id": result[0],
        "verifier": result[1],
        "verifier_format": result[2],
        "version": result[3],
        "changed_at": result[4],
    }
