from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def select_password_credential(cursor: Cursor, user_id: int) -> dict | None:

    # Used by the "auth" database capability.
    # Returns None if the account has no password sign-in.
    execute_auth_statement(
        cursor,
        """
        SELECT id, user_id, verifier, verifier_format, version, changed_at
        FROM password_credentials
        WHERE user_id = %s
        """,
        (user_id,)
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return {
        "id": result[0],
        "user_id": result[1],
        "verifier": result[2],
        "verifier_format": result[3],
        "version": result[4],
        "changed_at": result[5],
    }
