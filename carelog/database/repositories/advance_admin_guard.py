from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def advance_admin_guard(cursor: Cursor) -> int:

    # Used by the "auth" and "identity" database capabilities.
    # Updating the single guard row locks it until the transaction ends,
    # so changes that could remove the last administrator who can sign in
    # run one at a time.
    execute_auth_statement(
        cursor,
        """
        UPDATE admin_guard
        SET guard_version = guard_version + 1
        WHERE id = 1
        RETURNING guard_version
        """,
        ()
    )

    result = cursor.fetchone()

    if result is None:
        raise RuntimeError("Administrator guard row is missing")

    return result[0]
