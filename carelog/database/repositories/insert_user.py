from psycopg import Cursor


def insert_user(cursor: Cursor, email: str, display_name: str, role: str) -> int:

    # password_hash is left NULL and the other columns get their defaults,
    # so a new account is active but has no way to sign in with a password.
    cursor.execute(
        """
        INSERT INTO users (email, display_name, role)
        VALUES (%s, %s, %s)
        RETURNING id
        """,
        (email, display_name, role)
    )

    return cursor.fetchone()[0]
