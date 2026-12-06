from psycopg import Cursor


def insert_user(cursor: Cursor, email: str, display_name: str, role: str) -> int:

    # password_hash does not exist in users any more, and the other columns
    # get their defaults, so a new account is active but has no way to sign
    # in with a password.
    # The account and its generation 1 ledger row are created in ONE
    # statement, so a user can never exist without authorization state.
    # The statement needs INSERT on account_auth_state (user_id) only; the
    # generation gets its default value 1.
    cursor.execute(
        """
        WITH new_user AS (
            INSERT INTO users (email, display_name, role)
            VALUES (%s, %s, %s)
            RETURNING id
        ),
        new_state AS (
            INSERT INTO account_auth_state (user_id)
            SELECT id FROM new_user
        )
        SELECT id FROM new_user
        """,
        (email, display_name, role)
    )

    return cursor.fetchone()[0]
