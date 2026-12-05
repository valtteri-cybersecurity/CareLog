from psycopg import Cursor


# The columns this function may change. The column names of the query come
# only from this tuple; is_active is changed only by deactivation.
ALLOWED_FIELDS = ("email", "display_name", "role")


def update_user_record(cursor: Cursor, user_id: int, changes: dict) -> bool:

    # Returns False if the user does not exist. The updated_at column is set
    # by the trigger of the table.
    assignments = []
    values = []

    for field, value in changes.items():
        if field not in ALLOWED_FIELDS:
            raise ValueError("Field cannot be updated")

        assignments.append(field + " = %s")
        values.append(value)

    if not assignments:
        raise ValueError("No fields to update")

    values.append(user_id)

    query = "UPDATE users SET " + ", ".join(assignments) + " WHERE id = %s"
    cursor.execute(query, tuple(values))

    return cursor.rowcount == 1
