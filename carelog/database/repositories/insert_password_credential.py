from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def insert_password_credential(
    cursor: Cursor,
    user_id: int,
    verifier: str,
    verifier_format: str
) -> int:

    # Used by the "auth" database capability.
    # The verifier is a secret: it is never logged or returned in errors.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO password_credentials (user_id, verifier, verifier_format)
        VALUES (%s, %s, %s)
        RETURNING id
        """,
        (user_id, verifier, verifier_format)
    )

    return cursor.fetchone()[0]
