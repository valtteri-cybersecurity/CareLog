from datetime import date

from psycopg import Cursor


# The local calendar day of a visit: for a completed visit the day it was
# done, otherwise the planned day. Old rows may have only a time, which is
# stored in UTC. NULL if the visit has no day. Fixed SQL, no user values.
VISIT_DAY_SQL = """
    CASE WHEN status = 'completed' THEN
        COALESCE(
            completed_date,
            (started_at AT TIME ZONE 'UTC' AT TIME ZONE 'Europe/Helsinki')::date
        )
    ELSE
        COALESCE(
            planned_date,
            (planned_at AT TIME ZONE 'UTC' AT TIME ZONE 'Europe/Helsinki')::date
        )
    END
"""


def select_client_visits(
    cursor: Cursor,
    client_id: int,
    owner_user_id: int | None = None,
    status: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None
) -> list[dict]:

    # Newest first by the visit day (VISIT_DAY_SQL), then the planned week.
    # Visits without either use the creation time. Within a day the latest
    # time comes first, and the id keeps the order stable.
    sql = """
        SELECT
            id,
            client_id,
            service_id,
            status,
            priority,
            planned_week,
            planned_date,
            planned_at,
            planned_duration_minutes,
            completed_date,
            duration_minutes,
            started_at,
            ended_at,
            description,
            distance_km,
            price,
            created_at,
            updated_at,
            user_id,
            created_by_user_id,
            updated_by_user_id
        FROM visits
        WHERE client_id = %s
    """

    values = [client_id]

    # With owner_user_id only the visits of that worker are returned
    if owner_user_id is not None:
        sql += " AND user_id = %s"
        values.append(owner_user_id)

    if status is not None:
        sql += " AND status = %s"
        values.append(status)

    # The date filters include both ends. A visit planned only for a week
    # matches if any day of that week is in the range. A visit without a
    # day or a week does not match a date filter.
    if start_date is not None:
        sql += " AND COALESCE(" + VISIT_DAY_SQL + """,
            CASE WHEN status <> 'completed' THEN planned_week + 6 END
        ) >= %s"""
        values.append(start_date)

    if end_date is not None:
        sql += " AND COALESCE(" + VISIT_DAY_SQL + """,
            CASE WHEN status <> 'completed' THEN planned_week END
        ) <= %s"""
        values.append(end_date)

    sql += " ORDER BY COALESCE(" + VISIT_DAY_SQL + """,
            planned_week, DATE(created_at)
        ) DESC,
        COALESCE(started_at, planned_at) DESC NULLS LAST,
        created_at DESC,
        id DESC
    """

    cursor.execute(sql, tuple(values))

    results = cursor.fetchall()
    visits = []

    for result in results:
        visit = {}

        for index, column in enumerate(cursor.description):
            column_name = column[0]
            visit[column_name] = result[index]

        visits.append(visit)

    return visits
