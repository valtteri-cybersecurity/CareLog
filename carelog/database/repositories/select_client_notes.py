from datetime import date

from psycopg import Cursor


# The local calendar day on which a note was written. created_at is stored
# in UTC. Fixed SQL, no user values.
NOTE_DAY_SQL = """
    (n.created_at AT TIME ZONE 'UTC' AT TIME ZONE 'Europe/Helsinki')::date
"""


def select_client_notes(
    cursor: Cursor,
    client_id: int,
    owner_user_id: int | None = None,
    start_date: date | None = None,
    end_date: date | None = None
) -> list[dict]:

    # The notes of all visits of one client with a single query
    sql = """
        SELECT n.id, n.visit_id, n.content, n.created_at, n.updated_at
        FROM visit_notes AS n
        JOIN visits AS v
          ON v.id = n.visit_id
        WHERE v.client_id = %s
    """

    values = [client_id]

    # With owner_user_id only the notes of that worker's visits are
    # returned. Access follows visits.user_id, not the note's creator.
    if owner_user_id is not None:
        sql += " AND v.user_id = %s"
        values.append(owner_user_id)

    # The date filters include both ends
    if start_date is not None:
        sql += " AND " + NOTE_DAY_SQL + " >= %s"
        values.append(start_date)

    if end_date is not None:
        sql += " AND " + NOTE_DAY_SQL + " <= %s"
        values.append(end_date)

    # Oldest first. Notes added at the same time are ordered by id.
    sql += " ORDER BY n.created_at ASC, n.id ASC"

    cursor.execute(sql, tuple(values))

    results = cursor.fetchall()
    notes = []

    for result in results:
        note = {}

        for index, column in enumerate(cursor.description):
            column_name = column[0]
            note[column_name] = result[index]

        notes.append(note)

    return notes
