from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def update_password_credential(
    cursor: Cursor,
    user_id: int,
    expected_version: int,
    verifier: str,
    verifier_format: str
) -> bool:

    # Used by the "auth" database capability.
    # Compare-and-set on the version: returns False if the credential does
    # not exist or was changed by someone else after it was read.
    execute_auth_statement(
        cursor,
        """
        UPDATE password_credentials
        SET verifier = %s,
            verifier_format = %s,
            version = version + 1,
            changed_at = (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')
        WHERE user_id = %s
          AND version = %s
        """,
        (verifier, verifier_format, user_id, expected_version)
    )

    return cursor.rowcount > 0
