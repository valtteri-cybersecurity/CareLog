from psycopg import Cursor


def select_planned_visits(
    cursor: Cursor,
    owner_user_id: int | None = None
) -> list[dict]:

    # All planned visits, also the ones left in past weeks.
    # NULLS FIRST: within a week the visits without a day come first, and
    # within a day the visits without a time come first. PostgreSQL would
    # otherwise sort NULL last.
    # The names of the client, the service and the worker are joined in, so
    # no further queries are needed. The joined columns are NOT NULL foreign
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
        WHERE visits.status = 'planned'
    """

    values = []

    # With owner_user_id only the visits of that worker are returned
    if owner_user_id is not None:
        sql += " AND visits.user_id = %s"
        values.append(owner_user_id)

    sql += """
        ORDER BY
            visits.planned_week NULLS FIRST,
            visits.planned_date NULLS FIRST,
            visits.planned_at NULLS FIRST,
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
