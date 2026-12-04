from datetime import date, datetime

from psycopg import Cursor


def select_week_visits(
    cursor: Cursor,
    week_start: date,
    next_week_start: date,
    week_start_utc: datetime,
    next_week_start_utc: datetime,
    owner_user_id: int | None = None,
    include_cancelled: bool = False
) -> list[dict]:

    # Planned visits of the week, and completed visits whose local day is
    # in the week. Old completed visits without completed_date use
    # started_at, which is compared with the week's limits in UTC.
    # Cancelled visits of the planned week are included only with
    # include_cancelled.
    #
    # Ordered by the day (completed day, or the local day of started_at for
    # old completed visits, otherwise the planned day), then by the time, then by priority. Visits without a day or a time come
    # first, because of NULLS FIRST.
    # The names of the client, the service and the worker are joined in, so
    # a week needs only one query. The joined columns are NOT NULL foreign
    # keys, so no visit is lost. Of users only id and display_name are read.
    sql = """
        SELECT
            visits.id,
            visits.client_id,
            visits.service_id,
            visits.status,
            visits.priority,
            visits.planned_week,
            visits.planned_date,
            visits.planned_at,
            visits.planned_duration_minutes,
            visits.completed_date,
            visits.duration_minutes,
            visits.started_at,
            visits.ended_at,
            visits.description,
            visits.distance_km,
            visits.price,
            visits.created_at,
            visits.updated_at,
            visits.user_id,
            visits.created_by_user_id,
            visits.updated_by_user_id,
            clients.first_name AS client_first_name,
            clients.last_name AS client_last_name,
            services.name AS service_name,
            users.display_name AS worker_display_name
        FROM visits
        JOIN clients ON clients.id = visits.client_id
        JOIN services ON services.id = visits.service_id
        JOIN users ON users.id = visits.user_id
        WHERE (
            (
                visits.status = 'planned'
                AND visits.planned_week = %s
            )
            OR (
                visits.status = 'completed'
                AND visits.completed_date >= %s
                AND visits.completed_date < %s
            )
            OR (
                visits.status = 'completed'
                AND visits.completed_date IS NULL
                AND visits.started_at >= %s
                AND visits.started_at < %s
            )
            OR (
                %s
                AND visits.status = 'cancelled'
                AND visits.planned_week = %s
            )
        )
    """

    values = [
        week_start,
        week_start,
        next_week_start,
        week_start_utc,
        next_week_start_utc,
        include_cancelled,
        week_start
    ]

    # With owner_user_id only the visits of that worker are returned.
    # The parentheses above keep the condition for every status.
    if owner_user_id is not None:
        sql += " AND visits.user_id = %s"
        values.append(owner_user_id)

    sql += """
        ORDER BY
            COALESCE(
                visits.completed_date,
                CASE WHEN visits.status = 'completed' THEN
                    (visits.started_at AT TIME ZONE 'UTC'
                        AT TIME ZONE 'Europe/Helsinki')::date
                END,
                visits.planned_date
            ) NULLS FIRST,
            COALESCE(visits.started_at, visits.planned_at) NULLS FIRST,
            visits.priority,
            visits.id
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
