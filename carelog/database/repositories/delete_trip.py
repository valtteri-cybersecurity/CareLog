from psycopg import Cursor


def delete_trip_record(
    cursor: Cursor,
    trip_id: int,
    creator_user_id: int | None
) -> bool:

    sql = """
        DELETE FROM trips
        WHERE id = %s
    """

    values = [trip_id]

    if creator_user_id is not None:
        sql += " AND created_by_user_id = %s"
        values.append(creator_user_id)

    cursor.execute(sql, tuple(values))

    if cursor.rowcount == 0:
        return False

    return True
