from psycopg import Cursor


def select_visit_note(
    cursor: Cursor,
    note_id: int,
    owner_user_id: int | None = None
) -> dict | None:

    # With owner_user_id the note is returned only if it belongs to a visit
    # of that worker. Access follows visits.user_id, not the note's creator.
    sql = """
        SELECT n.id, n.visit_id, n.content, n.created_at, n.updated_at
        FROM visit_notes AS n
        JOIN visits AS v
          ON v.id = n.visit_id
        WHERE n.id = %s
    """

    values = [note_id]

    if owner_user_id is not None:
        sql += " AND v.user_id = %s"
        values.append(owner_user_id)

    cursor.execute(sql, tuple(values))

    result = cursor.fetchone()

    if result is None:
        return None

    note = {}

    for index, column in enumerate(cursor.description):
        column_name = column[0]
        note[column_name] = result[index]

    return note
