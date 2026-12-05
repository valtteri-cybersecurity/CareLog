from psycopg import Cursor


def select_users(
    cursor: Cursor,
    role: str | None = None,
    is_active: bool | None = None
) -> list[dict]:

    # User accounts ordered by id. Only the columns the application account
    # may read are selected, so password_hash is never returned.
    sql = """
        SELECT id, email, display_name, role, is_active
        FROM users
        WHERE TRUE
    """

    values = []

    if role is not None:
        sql += " AND role = %s"
        values.append(role)

    if is_active is not None:
        sql += " AND is_active = %s"
        values.append(is_active)

    sql += " ORDER BY id"

    cursor.execute(sql, tuple(values))

    results = cursor.fetchall()
    users = []

    for result in results:
        user = {
            "id": result[0],
            "email": result[1],
            "display_name": result[2],
            "role": result[3],
            "is_active": result[4],
        }
        users.append(user)

    return users
