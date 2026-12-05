from psycopg import Cursor


def select_user_account(
    cursor: Cursor,
    user_id: int,
    for_update: bool = False
) -> dict | None:

    # One user account with the columns the API may show, or None.
    sql = """
        SELECT id, email, display_name, role, is_active
        FROM users
        WHERE id = %s
    """

    # FOR NO KEY UPDATE blocks other changes of the account, but not the
    # new records that refer to the user with a foreign key.
    if for_update:
        sql += " FOR NO KEY UPDATE"

    cursor.execute(sql, (user_id,))

    result = cursor.fetchone()

    if result is None:
        return None

    return {
        "id": result[0],
        "email": result[1],
        "display_name": result[2],
        "role": result[3],
        "is_active": result[4],
    }
