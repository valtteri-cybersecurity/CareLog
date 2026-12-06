from psycopg import Cursor


def select_login_account(cursor: Cursor, email: str) -> dict | None:

    # Used by the account directory step of password authentication, with
    # the application database account. It finds the account of a login
    # identifier and returns only the id and the active flag: never the
    # email, the name, the role or any credential. The comparison is made
    # without letter case, like the unique index uq_users_email.
    # Returns None if no account has the address.
    cursor.execute(
        """
        SELECT id, is_active
        FROM users
        WHERE lower(email) = lower(%s)
        """,
        (email,)
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return {
        "id": result[0],
        "is_active": result[1],
    }
