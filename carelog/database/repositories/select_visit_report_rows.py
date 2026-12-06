from datetime import date

from psycopg import Cursor

from carelog.database.repositories.select_client_visits import VISIT_DAY_SQL


def select_visit_report_rows(
    cursor: Cursor,
    start_date: date,
    end_date: date,
    owner_user_id: int | None = None,
    summary_only: bool = False
) -> list[dict]:

    # One aggregated row for every worker, service and client that has
    # visits in the period. All visit reports are summed from these rows.
    #
    # A visit belongs to the period by its local day (VISIT_DAY_SQL). A
    # visit that has only a planned week belongs to it when the whole week
    # is inside the period, so it is never counted in two separate periods.
    # A week that is only partly inside is counted separately.
    #
    # The value of a completed visit is its own hourly rate times its
    # actual duration, rounded to cents for each visit. It is NULL when
    # either of them is unknown.
    sql = """
        WITH report_visits AS (
            SELECT
                user_id,
                service_id,
                client_id,
                status,
                planned_week,
                planned_duration_minutes,
                duration_minutes,
                distance_km,
                ROUND(price * duration_minutes / 60.0, 2) AS service_value,
    """ + VISIT_DAY_SQL + """ AS visit_day
            FROM visits
    """

    values = []

    # With owner_user_id only the visits of that worker are counted
    if owner_user_id is not None:
        sql += " WHERE user_id = %s"
        values.append(owner_user_id)

    sql += """
        ),
        period AS (
            SELECT %s::date AS first_day, %s::date AS last_day
        ),
        classified AS (
            SELECT
                report_visits.*,
                COALESCE(
                    visit_day BETWEEN first_day AND last_day,
                    status <> 'completed'
                        AND planned_week >= first_day
                        AND planned_week + 6 <= last_day,
                    false
                ) AS in_period,
                COALESCE(
                    visit_day IS NULL
                        AND status <> 'completed'
                        AND planned_week <= last_day
                        AND planned_week + 6 >= first_day
                        AND NOT (
                            planned_week >= first_day
                            AND planned_week + 6 <= last_day
                        ),
                    false
                ) AS partial_week
            FROM report_visits
            CROSS JOIN period
        )
        SELECT
            (SELECT COUNT(DISTINCT client_id) FROM classified
                WHERE in_period AND status = 'completed') AS unique_client_count,
            COALESCE(SUM(v.duration_minutes) FILTER (
                WHERE v.in_period AND v.status = 'completed'
                    AND v.service_value IS NOT NULL
            ), 0) AS value_duration_minutes,
    """
    if not summary_only:
        sql += """
            v.user_id,
            u.display_name AS worker_name,
            v.service_id,
            s.name AS service_name,
            v.client_id,
            c.first_name || ' ' || c.last_name AS client_name,
            c.archived_at IS NOT NULL AS client_archived,
        """
    sql += """
            COUNT(*) FILTER (
                WHERE v.in_period AND v.status = 'completed'
            ) AS completed_visit_count,
            COALESCE(SUM(v.duration_minutes) FILTER (
                WHERE v.in_period AND v.status = 'completed'
            ), 0) AS completed_minutes,
            COUNT(*) FILTER (
                WHERE v.in_period AND v.status = 'completed'
                    AND v.duration_minutes IS NULL
            ) AS completed_visits_without_duration,
            COUNT(*) FILTER (
                WHERE v.in_period AND v.status = 'planned'
            ) AS planned_visit_count,
            COALESCE(SUM(v.planned_duration_minutes) FILTER (
                WHERE v.in_period AND v.status = 'planned'
            ), 0) AS planned_minutes,
            COUNT(*) FILTER (
                WHERE v.in_period AND v.status = 'planned'
                    AND v.planned_duration_minutes IS NULL
            ) AS planned_visits_without_duration,
            COUNT(*) FILTER (
                WHERE v.in_period AND v.status = 'cancelled'
            ) AS cancelled_visit_count,
            COUNT(*) FILTER (
                WHERE v.partial_week AND v.status = 'planned'
            ) AS partial_week_planned_visit_count,
            COUNT(*) FILTER (
                WHERE v.partial_week AND v.status = 'cancelled'
            ) AS partial_week_cancelled_visit_count,
            COALESCE(SUM(v.distance_km) FILTER (
                WHERE v.in_period AND v.status = 'completed'
            ), 0.00) AS distance_km,
            COUNT(*) FILTER (
                WHERE v.in_period AND v.status = 'completed'
                    AND v.distance_km IS NULL
            ) AS completed_visits_without_distance,
            COALESCE(SUM(v.service_value) FILTER (
                WHERE v.in_period AND v.status = 'completed'
            ), 0.00) AS service_value,
            COUNT(*) FILTER (
                WHERE v.in_period AND v.status = 'completed'
                    AND v.service_value IS NULL
            ) AS completed_visits_without_value
        FROM classified AS v
    """
    if summary_only:
        sql += " WHERE v.in_period OR v.partial_week "
    else:
        sql += """
            JOIN users AS u ON u.id = v.user_id
            JOIN services AS s ON s.id = v.service_id
            JOIN clients AS c ON c.id = v.client_id
            WHERE v.in_period OR v.partial_week
            GROUP BY
                v.user_id, u.display_name, v.service_id, s.name,
                v.client_id, c.first_name, c.last_name, c.archived_at
            ORDER BY v.user_id, v.service_id, v.client_id
        """

    values.append(start_date)
    values.append(end_date)

    cursor.execute(sql, tuple(values))

    results = cursor.fetchall()
    rows = []

    for result in results:
        row = {}

        for index, column in enumerate(cursor.description):
            column_name = column[0]
            row[column_name] = result[index]

        rows.append(row)

    return rows
