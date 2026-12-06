from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def select_account_auth_state(cursor: Cursor, user_id: int) -> dict | None:

    # Used by the "auth" and "identity" database capabilities.
    # account_auth_state is an append-only ledger, so the current
    # generation of the account is the highest generation of its rows.
    # Returns None if the account has no authorization state.
    execute_auth_statement(
        cursor,
        """
        SELECT user_id, MAX(auth_generation)
        FROM account_auth_state
        WHERE user_id = %s
        GROUP BY user_id
        """,
        (user_id,)
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return {
        "user_id": result[0],
        "auth_generation": result[1],
    }
