from datetime import date, datetime, timedelta
from decimal import Decimal

import pytest

from fastapi import status

from carelog.database.repositories.select_visit_report_rows import (
    select_visit_report_rows as real_select_visit_report_rows,
)
from carelog.services.expenses import add_expense, update_expense
from carelog.services.visit_trips import save_visit_trip
from tests.postgres_helpers import insert_client


REPORT_URL = "/api/v1/reports/work-hours"

TOTAL_FIELDS = (
    "completed_visit_count",
    "completed_minutes",
    "completed_visits_without_duration",
    "planned_visit_count",
    "planned_minutes",
    "planned_visits_without_duration",
    "partial_week_planned_visit_count",
)

EXPECTED_REPORT_FIELDS = set(TOTAL_FIELDS) | {"start_date", "end_date", "workers", "services"}
EXPECTED_WORKER_FIELDS = set(TOTAL_FIELDS) | {"user_id", "name"}
EXPECTED_SERVICE_FIELDS = set(TOTAL_FIELDS) | {"service_id", "name"}

PERIOD = {"start_date": "2026-03-01", "end_date": "2026-03-31"}

VISIT_ROWS_SQL = "SELECT * FROM visits ORDER BY id"

# Helsinki is UTC+2 in winter and UTC+3 in summer. Each case is a UTC time
# and the Helsinki day that it belongs to.
MIDNIGHT_CASES = [
    ("completed", datetime(2026, 1, 14, 21, 59), date(2026, 1, 14)),
    ("completed", datetime(2026, 1, 14, 22, 0), date(2026, 1, 15)),
    ("completed", datetime(2026, 7, 14, 20, 59), date(2026, 7, 14)),
    ("completed", datetime(2026, 7, 14, 21, 0), date(2026, 7, 15)),
    ("planned", datetime(2026, 1, 14, 21, 59), date(2026, 1, 14)),
    ("planned", datetime(2026, 7, 14, 21, 0), date(2026, 7, 15)),
]

# Each Monday is a real Monday. The week is the one of the leap day.
LEAP_DAY_CASES = [
    (date(2024, 2, 29), date(2024, 2, 26)),
    (date(2028, 2, 29), date(2028, 2, 28)),
]

INVALID_QUERIES = [
    {},
    {"start_date": "2026-03-01"},
    {"end_date": "2026-03-31"},
    {"start_date": "", "end_date": "2026-03-31"},
    {"start_date": "2026-13-01", "end_date": "2026-03-31"},
    {"start_date": "2026-02-30", "end_date": "2026-03-31"},
    {"start_date": "2026/03/01", "end_date": "2026-03-31"},
    {"start_date": "yesterday", "end_date": "2026-03-31"},
    {"start_date": "2026-03-01", "end_date": "2026-13-31"},
    {"start_date": "2026-03-31", "end_date": "2026-03-01"},
]


@pytest.fixture
def reports_api_database(migrated_cursor, connect_to_test_postgres, monkeypatch):
    database = migrated_cursor.connection.info.dbname

    def get_test_connection():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr("carelog.services.reports.get_postgres_connection", get_test_connection)
    monkeypatch.setattr("carelog.services.visit_trips.get_postgres_connection", get_test_connection)
    monkeypatch.setattr("carelog.services.expenses.get_postgres_connection", get_test_connection)


def make_totals(
    completed_visit_count=0,
    completed_minutes=0,
    completed_visits_without_duration=0,
    planned_visit_count=0,
    planned_minutes=0,
    planned_visits_without_duration=0,
    partial_week_planned_visit_count=0,
):
    return {
        "completed_visit_count": completed_visit_count,
        "completed_minutes": completed_minutes,
        "completed_visits_without_duration": completed_visits_without_duration,
        "planned_visit_count": planned_visit_count,
        "planned_minutes": planned_minutes,
        "planned_visits_without_duration": planned_visits_without_duration,
        "partial_week_planned_visit_count": partial_week_planned_visit_count,
    }


def make_group(id_name, group_id, name, totals):
    group = {id_name: group_id, "name": name}
    group.update(totals)
    return group


def make_report(start_date, end_date, totals, workers, services):
    report = {
        "start_date": start_date,
        "end_date": end_date,
        "workers": workers,
        "services": services,
    }
    report.update(totals)
    return report


def pick_totals(report):
    totals = {}

    for field in TOTAL_FIELDS:
        totals[field] = report[field]

    return totals


def get_report(api_client, params):
    return api_client.get(REPORT_URL, params=params)


def insert_named_service(cursor, name, user_id):
    cursor.execute(
        "INSERT INTO services (name, created_by_user_id) VALUES (%s, %s) RETURNING id",
        (name, user_id),
    )
    return cursor.fetchone()[0]


def set_display_name(cursor, user_id, display_name):
    cursor.execute(
        "UPDATE users SET display_name = %s WHERE id = %s",
        (display_name, user_id),
    )


def insert_report_visit(
    cursor,
    worker_id,
    service_id,
    visit_status,
    planned_week=None,
    planned_date=None,
    planned_at=None,
    started_at=None,
    completed_date=None,
    planned_minutes=None,
    duration_minutes=None,
    distance_km=None,
    price=None,
    client_id=None,
):
    # Without client_id every visit gets its own client. The worker is also
    # the creator.
    if client_id is None:
        client_id = insert_client(cursor, worker_id)

    cursor.execute(
        """
        INSERT INTO visits (
            client_id, service_id, user_id, created_by_user_id, status,
            planned_week, planned_date, planned_at, started_at, completed_date,
            planned_duration_minutes, duration_minutes, distance_km, price
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            client_id,
            service_id,
            worker_id,
            worker_id,
            visit_status,
            planned_week,
            planned_date,
            planned_at,
            started_at,
            completed_date,
            planned_minutes,
            duration_minutes,
            distance_km,
            price,
        ),
    )
    return cursor.fetchone()[0]


def archive_visit_client(cursor, visit_id):
    cursor.execute(
        "UPDATE clients SET archived_at = CURRENT_TIMESTAMP "
        "WHERE id = (SELECT client_id FROM visits WHERE id = %s)",
        (visit_id,),
    )


def rename_visit_client(cursor, visit_id, first_name, last_name):
    cursor.execute(
        "UPDATE clients SET first_name = %s, last_name = %s "
        "WHERE id = (SELECT client_id FROM visits WHERE id = %s)",
        (first_name, last_name, visit_id),
    )


def read_visit_rows(cursor):
    cursor.execute(VISIT_ROWS_SQL)
    return cursor.fetchall()


def insert_work_hours_scenario(cursor, user_ids):
    # Worker Anna and worker Bert in March 2026. Anna's visits are counted
    # for Anna only. The returned IDs name the services and one visit.
    worker_id = user_ids["worker"]
    other_id = user_ids["other_worker"]

    home_help = insert_named_service(cursor, "Home help", worker_id)
    shopping = insert_named_service(cursor, "Shopping", worker_id)
    set_display_name(cursor, worker_id, "Anna Test")
    set_display_name(cursor, other_id, "Bert Test")

    # Completed with a duration
    insert_report_visit(
        cursor, worker_id, home_help, "completed",
        completed_date=date(2026, 3, 5), duration_minutes=60,
    )

    # Completed on the day of started_at (10:00 UTC is 12:00 in Helsinki)
    insert_report_visit(
        cursor, worker_id, shopping, "completed",
        started_at=datetime(2026, 3, 6, 10, 0), duration_minutes=45,
    )

    # Completed without a duration. The planned duration is never used.
    insert_report_visit(
        cursor, worker_id, home_help, "completed",
        completed_date=date(2026, 3, 7), planned_minutes=90,
    )

    # Planned on a day, and planned on a time that is the next day in Helsinki
    insert_report_visit(
        cursor, worker_id, home_help, "planned",
        planned_date=date(2026, 3, 10), planned_minutes=30,
    )
    insert_report_visit(
        cursor, worker_id, home_help, "planned",
        planned_at=datetime(2026, 3, 11, 23, 30),
    )

    # Planned for a whole week that is inside the period
    week_visit_id = insert_report_visit(
        cursor, worker_id, shopping, "planned",
        planned_week=date(2026, 3, 16), planned_minutes=20,
    )

    # Cancelled visits are never counted
    insert_report_visit(
        cursor, worker_id, home_help, "cancelled",
        planned_date=date(2026, 3, 12), planned_minutes=40,
    )

    # Planned for a week that starts inside the period and ends outside it
    insert_report_visit(
        cursor, worker_id, shopping, "planned",
        planned_week=date(2026, 3, 30), planned_minutes=25,
    )

    # Completed before the period
    insert_report_visit(
        cursor, worker_id, home_help, "completed",
        completed_date=date(2026, 2, 28), duration_minutes=99,
    )

    # Bert's planned visit for a whole week inside the period
    insert_report_visit(
        cursor, other_id, home_help, "planned",
        planned_week=date(2026, 3, 23), planned_minutes=10,
    )

    return {
        "home_help": home_help,
        "shopping": shopping,
        "week_visit": week_visit_id,
    }


def expected_admin_report(ids, user_ids):
    workers = [
        make_group(
            "user_id", user_ids["worker"], "Anna Test",
            make_totals(
                completed_visit_count=3,
                completed_minutes=105,
                completed_visits_without_duration=1,
                planned_visit_count=3,
                planned_minutes=50,
                planned_visits_without_duration=1,
                partial_week_planned_visit_count=1,
            ),
        ),
        make_group(
            "user_id", user_ids["other_worker"], "Bert Test",
            make_totals(planned_visit_count=1, planned_minutes=10),
        ),
    ]
    services = [
        make_group(
            "service_id", ids["home_help"], "Home help",
            make_totals(
                completed_visit_count=2,
                completed_minutes=60,
                completed_visits_without_duration=1,
                planned_visit_count=3,
                planned_minutes=40,
                planned_visits_without_duration=1,
            ),
        ),
        make_group(
            "service_id", ids["shopping"], "Shopping",
            make_totals(
                completed_visit_count=1,
                completed_minutes=45,
                planned_visit_count=1,
                planned_minutes=20,
                partial_week_planned_visit_count=1,
            ),
        ),
    ]
    totals = make_totals(
        completed_visit_count=3,
        completed_minutes=105,
        completed_visits_without_duration=1,
        planned_visit_count=4,
        planned_minutes=60,
        planned_visits_without_duration=1,
        partial_week_planned_visit_count=1,
    )
    return make_report("2026-03-01", "2026-03-31", totals, workers, services)


def expected_worker_report(ids, user_ids):
    worker_totals = make_totals(
        completed_visit_count=3,
        completed_minutes=105,
        completed_visits_without_duration=1,
        planned_visit_count=3,
        planned_minutes=50,
        planned_visits_without_duration=1,
        partial_week_planned_visit_count=1,
    )
    workers = [make_group("user_id", user_ids["worker"], "Anna Test", worker_totals)]
    services = [
        make_group(
            "service_id", ids["home_help"], "Home help",
            make_totals(
                completed_visit_count=2,
                completed_minutes=60,
                completed_visits_without_duration=1,
                planned_visit_count=2,
                planned_minutes=30,
                planned_visits_without_duration=1,
            ),
        ),
        make_group(
            "service_id", ids["shopping"], "Shopping",
            make_totals(
                completed_visit_count=1,
                completed_minutes=45,
                planned_visit_count=1,
                planned_minutes=20,
                partial_week_planned_visit_count=1,
            ),
        ),
    ]
    return make_report("2026-03-01", "2026-03-31", worker_totals, workers, services)


def test_work_hours_admin_sees_all_workers_and_services(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    # Arrange
    ids = insert_work_hours_scenario(migrated_cursor, user_ids)

    # Act
    with as_user(user_ids["admin"]):
        response = get_report(api_client, PERIOD)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    assert response.json() == expected_admin_report(ids, user_ids)


def test_work_hours_worker_sees_only_own_visits(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    ids = insert_work_hours_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["worker"]):
        response = get_report(api_client, PERIOD)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == expected_worker_report(ids, user_ids)


def test_work_hours_other_worker_sees_only_own_visits(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_work_hours_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["other_worker"]):
        response = get_report(api_client, PERIOD)

    assert response.status_code == status.HTTP_200_OK
    assert response.json()["workers"] == [
        make_group(
            "user_id", user_ids["other_worker"], "Bert Test",
            make_totals(planned_visit_count=1, planned_minutes=10),
        ),
    ]
    assert pick_totals(response.json()) == make_totals(planned_visit_count=1, planned_minutes=10)
    assert len(response.json()["services"]) == 1
    assert response.json()["services"][0]["name"] == "Home help"


def test_work_hours_reassigned_visit_counts_for_current_worker(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    # Arrange: the week visit moves from Anna to Bert
    ids = insert_work_hours_scenario(migrated_cursor, user_ids)
    migrated_cursor.execute(
        "UPDATE visits SET user_id = %s WHERE id = %s",
        (user_ids["other_worker"], ids["week_visit"]),
    )

    # Act
    with as_user(user_ids["worker"]):
        worker_response = get_report(api_client, PERIOD)

    with as_user(user_ids["other_worker"]):
        other_response = get_report(api_client, PERIOD)

    # Assert: each worker has the visit only if it is the current worker
    worker_groups = worker_response.json()["workers"]
    other_groups = other_response.json()["workers"]

    assert worker_response.status_code == status.HTTP_200_OK
    assert len(worker_groups) == 1
    assert worker_groups[0]["user_id"] == user_ids["worker"]
    assert worker_groups[0]["planned_visit_count"] == 2
    assert worker_groups[0]["planned_minutes"] == 30

    assert other_response.status_code == status.HTTP_200_OK
    assert len(other_groups) == 1
    assert other_groups[0]["user_id"] == user_ids["other_worker"]
    assert other_groups[0]["planned_visit_count"] == 2
    assert other_groups[0]["planned_minutes"] == 30


def test_work_hours_query_params_cannot_widen_access(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    ids = insert_work_hours_scenario(migrated_cursor, user_ids)
    worker_params = {
        "start_date": "2026-03-01",
        "end_date": "2026-03-31",
        "user_id": user_ids["other_worker"],
        "actor_user_id": user_ids["admin"],
    }
    admin_params = {
        "start_date": "2026-03-01",
        "end_date": "2026-03-31",
        "user_id": user_ids["worker"],
    }

    with as_user(user_ids["worker"]):
        worker_response = get_report(api_client, worker_params)

    with as_user(user_ids["admin"]):
        admin_response = get_report(api_client, admin_params)

    assert worker_response.status_code == status.HTTP_200_OK
    assert worker_response.json() == expected_worker_report(ids, user_ids)
    assert admin_response.status_code == status.HTTP_200_OK
    assert admin_response.json() == expected_admin_report(ids, user_ids)


@pytest.mark.parametrize(
    "period_start, period_end, expected_count, expected_minutes",
    [
        ("2026-03-01", "2026-03-31", 2, 50),
        ("2026-03-31", "2026-03-31", 1, 30),
        ("2026-03-01", "2026-03-01", 1, 20),
        ("2026-02-28", "2026-02-28", 1, 10),
        ("2026-04-01", "2026-04-01", 1, 40),
        ("2026-03-02", "2026-03-30", 0, 0),
    ],
)
def test_work_hours_period_limits_are_inclusive(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor,
    period_start, period_end, expected_count, expected_minutes,
):
    # Arrange: one completed visit just before, on each limit and just after
    worker_id = user_ids["worker"]
    service_id = insert_named_service(migrated_cursor, "Home help", worker_id)
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=date(2026, 2, 28), duration_minutes=10,
    )
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=date(2026, 3, 1), duration_minutes=20,
    )
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=date(2026, 3, 31), duration_minutes=30,
    )
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=date(2026, 4, 1), duration_minutes=40,
    )

    # Act
    with as_user(user_ids["admin"]):
        response = get_report(api_client, {"start_date": period_start, "end_date": period_end})

    # Assert
    assert response.status_code == status.HTTP_200_OK
    assert pick_totals(response.json()) == make_totals(
        completed_visit_count=expected_count,
        completed_minutes=expected_minutes,
    )


@pytest.mark.parametrize("visit_status, utc_time, local_day", MIDNIGHT_CASES)
def test_work_hours_uses_helsinki_day_around_midnight(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor,
    visit_status, utc_time, local_day,
):
    # Arrange
    worker_id = user_ids["worker"]
    service_id = insert_named_service(migrated_cursor, "Home help", worker_id)

    if visit_status == "completed":
        insert_report_visit(
            migrated_cursor, worker_id, service_id, "completed",
            started_at=utc_time, duration_minutes=30,
        )
    else:
        insert_report_visit(
            migrated_cursor, worker_id, service_id, "planned",
            planned_at=utc_time, planned_minutes=30,
        )

    day_before = local_day - timedelta(days=1)

    # Act
    with as_user(user_ids["admin"]):
        on_day = get_report(
            api_client,
            {"start_date": local_day.isoformat(), "end_date": local_day.isoformat()},
        )
        before_day = get_report(
            api_client,
            {"start_date": day_before.isoformat(), "end_date": day_before.isoformat()},
        )

    # Assert
    if visit_status == "completed":
        expected = make_totals(completed_visit_count=1, completed_minutes=30)
    else:
        expected = make_totals(planned_visit_count=1, planned_minutes=30)

    assert on_day.status_code == status.HTTP_200_OK
    assert pick_totals(on_day.json()) == expected
    assert before_day.status_code == status.HTTP_200_OK
    assert pick_totals(before_day.json()) == make_totals()


@pytest.mark.parametrize("leap_day, monday", LEAP_DAY_CASES)
def test_work_hours_leap_day_and_its_week(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor,
    leap_day, monday,
):
    # Arrange: a completed visit on the leap day and a planned visit for its week
    worker_id = user_ids["worker"]
    service_id = insert_named_service(migrated_cursor, "Home help", worker_id)
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=leap_day, duration_minutes=30,
    )
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "planned",
        planned_week=monday, planned_minutes=15,
    )
    sunday = monday + timedelta(days=6)
    march_first = date(leap_day.year, 3, 1)
    march_last = date(leap_day.year, 3, 31)

    # Act
    with as_user(user_ids["admin"]):
        leap_response = get_report(
            api_client,
            {"start_date": leap_day.isoformat(), "end_date": leap_day.isoformat()},
        )
        week_response = get_report(
            api_client,
            {"start_date": monday.isoformat(), "end_date": sunday.isoformat()},
        )
        march_response = get_report(
            api_client,
            {"start_date": march_first.isoformat(), "end_date": march_last.isoformat()},
        )

    # Assert: the leap day alone only takes a part of the planned week
    assert leap_response.status_code == status.HTTP_200_OK
    assert pick_totals(leap_response.json()) == make_totals(
        completed_visit_count=1,
        completed_minutes=30,
        partial_week_planned_visit_count=1,
    )

    assert week_response.status_code == status.HTTP_200_OK
    assert pick_totals(week_response.json()) == make_totals(
        completed_visit_count=1,
        completed_minutes=30,
        planned_visit_count=1,
        planned_minutes=15,
    )

    assert march_response.status_code == status.HTTP_200_OK
    assert pick_totals(march_response.json()) == make_totals(
        partial_week_planned_visit_count=1,
    )


def test_work_hours_year_boundary_and_week(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    # Arrange: a week from 2025-12-29 to 2026-01-04 crosses the year
    worker_id = user_ids["worker"]
    service_id = insert_named_service(migrated_cursor, "Home help", worker_id)
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=date(2025, 12, 31), duration_minutes=30,
    )
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=date(2026, 1, 1), duration_minutes=20,
    )
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "planned",
        planned_week=date(2025, 12, 29), planned_minutes=10,
    )

    # Act
    with as_user(user_ids["admin"]):
        whole_week = get_report(api_client, {"start_date": "2025-12-29", "end_date": "2026-01-04"})
        new_year = get_report(api_client, {"start_date": "2026-01-01", "end_date": "2026-12-31"})
        old_year = get_report(api_client, {"start_date": "2025-12-31", "end_date": "2025-12-31"})

    # Assert
    assert pick_totals(whole_week.json()) == make_totals(
        completed_visit_count=2,
        completed_minutes=50,
        planned_visit_count=1,
        planned_minutes=10,
    )
    assert pick_totals(new_year.json()) == make_totals(
        completed_visit_count=1,
        completed_minutes=20,
        partial_week_planned_visit_count=1,
    )
    assert pick_totals(old_year.json()) == make_totals(
        completed_visit_count=1,
        completed_minutes=30,
        partial_week_planned_visit_count=1,
    )


def test_work_hours_empty_period_returns_zeros_and_empty_lists(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_work_hours_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_report(api_client, {"start_date": "2026-06-01", "end_date": "2026-06-30"})

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == make_report(
        "2026-06-01", "2026-06-30", make_totals(), [], []
    )


def test_work_hours_cancelled_visits_are_not_counted(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    # Arrange: only cancelled visits, on a day, in a whole week and in a partial week
    worker_id = user_ids["worker"]
    service_id = insert_named_service(migrated_cursor, "Home help", worker_id)
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "cancelled",
        planned_date=date(2026, 3, 12), planned_minutes=30,
    )
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "cancelled",
        planned_week=date(2026, 3, 2), planned_minutes=15,
    )
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "cancelled",
        planned_week=date(2026, 3, 30), planned_minutes=25,
    )

    # Act
    with as_user(user_ids["admin"]):
        response = get_report(api_client, PERIOD)

    # Assert: no group has content, so no worker and no service is listed
    assert response.status_code == status.HTTP_200_OK
    assert response.json() == make_report("2026-03-01", "2026-03-31", make_totals(), [], [])


def test_work_hours_missing_duration_is_counted_separately(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    # Arrange: a completed visit with only a planned duration of 90 minutes
    worker_id = user_ids["worker"]
    service_id = insert_named_service(migrated_cursor, "Home help", worker_id)
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=date(2026, 3, 5), planned_minutes=90,
    )

    # Act
    with as_user(user_ids["admin"]):
        response = get_report(api_client, PERIOD)

    # Assert: the 90 planned minutes are never used as completed minutes
    assert response.status_code == status.HTTP_200_OK
    assert pick_totals(response.json()) == make_totals(
        completed_visit_count=1,
        completed_minutes=0,
        completed_visits_without_duration=1,
    )


def test_work_hours_archived_client_visits_are_included(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    worker_id = user_ids["worker"]
    service_id = insert_named_service(migrated_cursor, "Home help", worker_id)
    visit_id = insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=date(2026, 3, 5), duration_minutes=30,
    )
    archive_visit_client(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = get_report(api_client, PERIOD)

    assert response.status_code == status.HTTP_200_OK
    assert pick_totals(response.json()) == make_totals(
        completed_visit_count=1,
        completed_minutes=30,
    )


def test_work_hours_extreme_dates_work(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    # Arrange: the first and the last day that the database can hold in the period
    worker_id = user_ids["worker"]
    service_id = insert_named_service(migrated_cursor, "Home help", worker_id)
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=date(1, 1, 1), duration_minutes=30,
    )
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "planned",
        planned_date=date(9999, 12, 31), planned_minutes=15,
    )
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "planned",
        planned_week=date(9999, 12, 27), planned_minutes=25,
    )

    # Act
    with as_user(user_ids["admin"]):
        response = get_report(api_client, {"start_date": "0001-01-01", "end_date": "9999-12-31"})

    # Assert
    assert response.status_code == status.HTTP_200_OK
    assert response.json()["start_date"] == "0001-01-01"
    assert response.json()["end_date"] == "9999-12-31"
    assert pick_totals(response.json()) == make_totals(
        completed_visit_count=1,
        completed_minutes=30,
        planned_visit_count=1,
        planned_minutes=15,
        partial_week_planned_visit_count=1,
    )


@pytest.mark.parametrize("query", INVALID_QUERIES)
def test_work_hours_rejects_invalid_or_missing_dates(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor, query
):
    insert_work_hours_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_report(api_client, query)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


def test_work_hours_unknown_user(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_work_hours_scenario(migrated_cursor, user_ids)
    unknown_user_id = max(user_ids.values()) + 1

    with as_user(unknown_user_id):
        response = get_report(api_client, PERIOD)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_work_hours_inactive_user(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_work_hours_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["inactive"]):
        response = get_report(api_client, PERIOD)

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_work_hours_unauthenticated(api_client, monkeypatch):
    def no_settings(path):
        return {}

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", no_settings)
    monkeypatch.setattr(
        "carelog.api.v1.routers.reports.get_work_hours_report",
        unexpected_service_call,
    )

    response = get_report(api_client, PERIOD)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_work_hours_reading_changes_nothing(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_work_hours_scenario(migrated_cursor, user_ids)
    rows_before = read_visit_rows(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = get_report(api_client, PERIOD)

    rows_after = read_visit_rows(migrated_cursor)

    assert response.status_code == status.HTTP_200_OK
    assert len(rows_before) == 10
    assert rows_after == rows_before


def test_work_hours_uses_one_repository_query(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor, monkeypatch
):
    # Arrange: many visits, but the report must read them in one query
    calls = []

    def counting_select(cursor, *args, **kwargs):
        calls.append(args)
        return real_select_visit_report_rows(cursor, *args, **kwargs)

    monkeypatch.setattr("carelog.services.reports.select_visit_report_rows", counting_select)

    worker_id = user_ids["worker"]
    service_id = insert_named_service(migrated_cursor, "Home help", worker_id)

    for index in range(25):
        insert_report_visit(
            migrated_cursor, worker_id, service_id, "planned",
            planned_date=date(2026, 3, 10), planned_minutes=10,
        )

    # Act
    with as_user(user_ids["admin"]):
        response = get_report(api_client, PERIOD)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    assert len(calls) == 1
    assert pick_totals(response.json()) == make_totals(
        planned_visit_count=25,
        planned_minutes=250,
    )


def test_work_hours_response_contains_no_client_data(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    # Arrange: the client has a name that must not appear in the report
    worker_id = user_ids["worker"]
    service_id = insert_named_service(migrated_cursor, "Home help", worker_id)
    visit_id = insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=date(2026, 3, 5), duration_minutes=30,
    )
    rename_visit_client(migrated_cursor, visit_id, "Vera", "Secretname")

    # Act
    with as_user(user_ids["admin"]):
        response = get_report(api_client, PERIOD)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    assert "Vera" not in response.text
    assert "Secretname" not in response.text
    assert set(response.json()) == EXPECTED_REPORT_FIELDS

    for group in response.json()["workers"]:
        assert set(group) == EXPECTED_WORKER_FIELDS

    for group in response.json()["services"]:
        assert set(group) == EXPECTED_SERVICE_FIELDS


def test_work_hours_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()
    operation = document["paths"][REPORT_URL]["get"]

    parameters = {}

    for parameter in operation["parameters"]:
        parameters[parameter["name"]] = parameter

    # The actor comes from the authentication, never from a query parameter
    assert sorted(parameters) == ["end_date", "start_date"]

    for name in ["start_date", "end_date"]:
        assert parameters[name]["in"] == "query"
        assert parameters[name]["required"] is True

    responses = operation["responses"]

    success_schema = responses["200"]["content"]["application/json"]["schema"]
    assert success_schema["$ref"].endswith("/WorkHoursReport")

    schema_401 = responses["401"]["content"]["application/json"]["schema"]
    assert schema_401["$ref"].endswith("/AuthenticationRequiredResponse")

    schema_403 = responses["403"]["content"]["application/json"]["schema"]
    assert schema_403["$ref"].endswith("/ForbiddenResponse")

    schema_422 = responses["422"]["content"]["application/json"]["schema"]
    assert schema_422["$ref"].endswith("/InvalidInputResponse")

    schemas = document["components"]["schemas"]
    assert set(schemas["WorkHoursReport"]["properties"]) == EXPECTED_REPORT_FIELDS
    assert set(schemas["WorkerWork"]["properties"]) == EXPECTED_WORKER_FIELDS
    assert set(schemas["ServiceWork"]["properties"]) == EXPECTED_SERVICE_FIELDS

    authentication = schemas["AuthenticationRequiredResponse"]
    assert authentication["properties"]["detail"]["const"] == "Authentication required"

    forbidden = schemas["ForbiddenResponse"]
    assert forbidden["properties"]["detail"]["const"] == "Forbidden"

    invalid_input = schemas["InvalidInputResponse"]
    assert invalid_input["properties"]["detail"]["const"] == "Invalid input"


# MILEAGE REPORT TESTS

MILEAGE_URL = "/api/v1/reports/mileage"

MILEAGE_TOTAL_FIELDS = (
    "completed_visit_count",
    "completed_visits_without_distance",
    "distance_km",
)

MILEAGE_FIELDS = set(MILEAGE_TOTAL_FIELDS) | {"start_date", "end_date", "workers", "services"}
MILEAGE_WORKER_FIELDS = set(MILEAGE_TOTAL_FIELDS) | {"user_id", "name"}
MILEAGE_SERVICE_FIELDS = set(MILEAGE_TOTAL_FIELDS) | {"service_id", "name"}

# Each case: period start, period end, completed visits in it, distance in it
MILEAGE_PERIOD_CASES = [
    ("2026-03-01", "2026-03-31", 2, "5.00"),
    ("2026-03-31", "2026-03-31", 1, "3.00"),
    ("2026-03-01", "2026-03-01", 1, "2.00"),
    ("2026-02-28", "2026-02-28", 1, "1.00"),
    ("2026-04-01", "2026-04-01", 1, "4.00"),
    ("2026-03-02", "2026-03-30", 0, "0.00"),
]


def make_mileage_totals(
    completed_visit_count=0,
    completed_visits_without_distance=0,
    distance_km="0.00",
):
    return {
        "completed_visit_count": completed_visit_count,
        "completed_visits_without_distance": completed_visits_without_distance,
        "distance_km": distance_km,
    }


def make_mileage_report(start_date, end_date, totals, workers, services):
    report = {
        "start_date": start_date,
        "end_date": end_date,
        "workers": workers,
        "services": services,
    }
    report.update(totals)
    return report


def pick_mileage_totals(report):
    totals = {}

    for field in MILEAGE_TOTAL_FIELDS:
        totals[field] = report[field]

    return totals


def get_mileage(api_client, params):
    return api_client.get(MILEAGE_URL, params=params)


def save_one_leg(worker_id, visit_id, distance_km):
    # One leg of the given distance, saved with the service of the app
    return save_visit_trip(
        worker_id,
        visit_id,
        [{"start_location": "Home", "destination": "Client", "distance_km": distance_km}],
    )


def insert_mileage_scenario(cursor, user_ids):
    # Anna (worker) and Bert (other worker) in March 2026
    worker_id = user_ids["worker"]
    other_id = user_ids["other_worker"]

    home_help = insert_named_service(cursor, "Home help", worker_id)
    shopping = insert_named_service(cursor, "Shopping", worker_id)
    set_display_name(cursor, worker_id, "Anna Test")
    set_display_name(cursor, other_id, "Bert Test")

    # Completed with two legs. The visit total is the sum once: 20.30.
    legs_visit_id = insert_report_visit(
        cursor, worker_id, home_help, "completed", completed_date=date(2026, 3, 5),
    )
    save_visit_trip(
        worker_id,
        legs_visit_id,
        [
            {"start_location": "Home", "destination": "Client A", "distance_km": Decimal("10.10")},
            {"start_location": "Client A", "destination": "Home", "distance_km": Decimal("10.20")},
        ],
    )

    # Completed with a manual total, on the day of started_at (12:00 in Helsinki)
    insert_report_visit(
        cursor, worker_id, shopping, "completed",
        started_at=datetime(2026, 3, 6, 10, 0), distance_km=Decimal("0.10"),
    )
    insert_report_visit(
        cursor, worker_id, shopping, "completed",
        completed_date=date(2026, 3, 7), distance_km=Decimal("0.20"),
    )

    # Completed with an unknown distance, and a known distance of 0
    insert_report_visit(
        cursor, worker_id, home_help, "completed",
        completed_date=date(2026, 3, 8), distance_km=None,
    )
    insert_report_visit(
        cursor, worker_id, home_help, "completed",
        completed_date=date(2026, 3, 9), distance_km=Decimal("0.00"),
    )

    # Planned with legs and cancelled: the distances are never counted
    planned_visit_id = insert_report_visit(
        cursor, worker_id, home_help, "planned", planned_date=date(2026, 3, 10),
    )
    save_one_leg(worker_id, planned_visit_id, Decimal("5.00"))
    insert_report_visit(
        cursor, worker_id, home_help, "cancelled",
        planned_date=date(2026, 3, 12), distance_km=Decimal("7.00"),
    )

    # Completed before the period
    insert_report_visit(
        cursor, worker_id, home_help, "completed",
        completed_date=date(2026, 2, 28), distance_km=Decimal("99.00"),
    )

    # Bert's completed visit with one leg of 3.33 km
    bert_visit_id = insert_report_visit(
        cursor, other_id, home_help, "completed", completed_date=date(2026, 3, 23),
    )
    save_one_leg(other_id, bert_visit_id, Decimal("3.33"))

    return {"home_help": home_help, "shopping": shopping}


def expected_mileage_admin(ids, user_ids):
    workers = [
        make_group(
            "user_id", user_ids["worker"], "Anna Test",
            make_mileage_totals(
                completed_visit_count=5,
                completed_visits_without_distance=1,
                distance_km="20.60",
            ),
        ),
        make_group(
            "user_id", user_ids["other_worker"], "Bert Test",
            make_mileage_totals(completed_visit_count=1, distance_km="3.33"),
        ),
    ]
    services = [
        make_group(
            "service_id", ids["home_help"], "Home help",
            make_mileage_totals(
                completed_visit_count=4,
                completed_visits_without_distance=1,
                distance_km="23.63",
            ),
        ),
        make_group(
            "service_id", ids["shopping"], "Shopping",
            make_mileage_totals(completed_visit_count=2, distance_km="0.30"),
        ),
    ]
    totals = make_mileage_totals(
        completed_visit_count=6,
        completed_visits_without_distance=1,
        distance_km="23.93",
    )
    return make_mileage_report("2026-03-01", "2026-03-31", totals, workers, services)


def expected_mileage_worker(ids, user_ids):
    workers = [
        make_group(
            "user_id", user_ids["worker"], "Anna Test",
            make_mileage_totals(
                completed_visit_count=5,
                completed_visits_without_distance=1,
                distance_km="20.60",
            ),
        ),
    ]
    services = [
        make_group(
            "service_id", ids["home_help"], "Home help",
            make_mileage_totals(
                completed_visit_count=3,
                completed_visits_without_distance=1,
                distance_km="20.30",
            ),
        ),
        make_group(
            "service_id", ids["shopping"], "Shopping",
            make_mileage_totals(completed_visit_count=2, distance_km="0.30"),
        ),
    ]
    totals = make_mileage_totals(
        completed_visit_count=5,
        completed_visits_without_distance=1,
        distance_km="20.60",
    )
    return make_mileage_report("2026-03-01", "2026-03-31", totals, workers, services)


def test_mileage_admin_sees_all_workers_and_services(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    ids = insert_mileage_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_mileage(api_client, PERIOD)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == expected_mileage_admin(ids, user_ids)


def test_mileage_worker_sees_only_own_visits(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    ids = insert_mileage_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["worker"]):
        response = get_mileage(api_client, PERIOD)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == expected_mileage_worker(ids, user_ids)


def test_mileage_other_worker_sees_only_own_visits(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    ids = insert_mileage_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["other_worker"]):
        response = get_mileage(api_client, PERIOD)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == make_mileage_report(
        "2026-03-01",
        "2026-03-31",
        make_mileage_totals(completed_visit_count=1, distance_km="3.33"),
        [make_group(
            "user_id", user_ids["other_worker"], "Bert Test",
            make_mileage_totals(completed_visit_count=1, distance_km="3.33"),
        )],
        [make_group(
            "service_id", ids["home_help"], "Home help",
            make_mileage_totals(completed_visit_count=1, distance_km="3.33"),
        )],
    )


def test_mileage_query_params_cannot_widen_access(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    ids = insert_mileage_scenario(migrated_cursor, user_ids)
    worker_params = {
        "start_date": "2026-03-01",
        "end_date": "2026-03-31",
        "user_id": user_ids["other_worker"],
        "actor_user_id": user_ids["admin"],
    }
    admin_params = {
        "start_date": "2026-03-01",
        "end_date": "2026-03-31",
        "user_id": user_ids["worker"],
    }

    with as_user(user_ids["worker"]):
        worker_response = get_mileage(api_client, worker_params)

    with as_user(user_ids["admin"]):
        admin_response = get_mileage(api_client, admin_params)

    assert worker_response.status_code == status.HTTP_200_OK
    assert worker_response.json() == expected_mileage_worker(ids, user_ids)
    assert admin_response.status_code == status.HTTP_200_OK
    assert admin_response.json() == expected_mileage_admin(ids, user_ids)


def test_mileage_leg_distances_are_counted_once(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_mileage_scenario(migrated_cursor, user_ids)

    # The legs exist in visit_trip_legs, but the report reads visits.distance_km only
    migrated_cursor.execute("SELECT COUNT(*) FROM visit_trip_legs")
    leg_count = migrated_cursor.fetchone()[0]

    with as_user(user_ids["admin"]):
        response = get_mileage(api_client, {"start_date": "2026-03-05", "end_date": "2026-03-05"})

    assert leg_count == 4
    assert response.status_code == status.HTTP_200_OK
    assert pick_mileage_totals(response.json()) == make_mileage_totals(
        completed_visit_count=1,
        distance_km="20.30",
    )


def test_mileage_planned_and_cancelled_visits_are_excluded(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    # Planned visit with legs of 5.00 (March 10) and cancelled 7.00 (March 12)
    insert_mileage_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_mileage(api_client, {"start_date": "2026-03-10", "end_date": "2026-03-12"})

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == make_mileage_report(
        "2026-03-10", "2026-03-12", make_mileage_totals(), [], [],
    )


@pytest.mark.parametrize("period_start, period_end, expected_count, expected_distance", MILEAGE_PERIOD_CASES)
def test_mileage_period_limits_are_inclusive(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor,
    period_start, period_end, expected_count, expected_distance,
):
    # Arrange: completed visits just before, on each limit and just after
    worker_id = user_ids["worker"]
    service_id = insert_named_service(migrated_cursor, "Home help", worker_id)
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=date(2026, 2, 28), distance_km=Decimal("1.00"),
    )
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=date(2026, 3, 1), distance_km=Decimal("2.00"),
    )
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=date(2026, 3, 31), distance_km=Decimal("3.00"),
    )
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=date(2026, 4, 1), distance_km=Decimal("4.00"),
    )

    # Act
    with as_user(user_ids["admin"]):
        response = get_mileage(api_client, {"start_date": period_start, "end_date": period_end})

    # Assert
    assert response.status_code == status.HTTP_200_OK
    assert pick_mileage_totals(response.json()) == make_mileage_totals(
        completed_visit_count=expected_count,
        distance_km=expected_distance,
    )


@pytest.mark.parametrize("visit_status, utc_time, local_day", MIDNIGHT_CASES)
def test_mileage_uses_helsinki_day_around_midnight(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor,
    visit_status, utc_time, local_day,
):
    # Arrange: a completed visit with 1.50 km, or a planned one that never counts
    worker_id = user_ids["worker"]
    service_id = insert_named_service(migrated_cursor, "Home help", worker_id)

    if visit_status == "completed":
        insert_report_visit(
            migrated_cursor, worker_id, service_id, "completed",
            started_at=utc_time, distance_km=Decimal("1.50"),
        )
    else:
        insert_report_visit(
            migrated_cursor, worker_id, service_id, "planned",
            planned_at=utc_time, distance_km=Decimal("1.50"),
        )

    day_before = local_day - timedelta(days=1)

    # Act
    with as_user(user_ids["admin"]):
        on_day = get_mileage(
            api_client,
            {"start_date": local_day.isoformat(), "end_date": local_day.isoformat()},
        )
        before_day = get_mileage(
            api_client,
            {"start_date": day_before.isoformat(), "end_date": day_before.isoformat()},
        )

    # Assert
    if visit_status == "completed":
        expected = make_mileage_totals(completed_visit_count=1, distance_km="1.50")
    else:
        expected = make_mileage_totals()

    assert on_day.status_code == status.HTTP_200_OK
    assert pick_mileage_totals(on_day.json()) == expected
    assert before_day.status_code == status.HTTP_200_OK
    assert pick_mileage_totals(before_day.json()) == make_mileage_totals()


def test_mileage_unknown_and_zero_distance_are_counted_separately(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_mileage_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        unknown_day = get_mileage(api_client, {"start_date": "2026-03-08", "end_date": "2026-03-08"})
        zero_day = get_mileage(api_client, {"start_date": "2026-03-09", "end_date": "2026-03-09"})

    assert pick_mileage_totals(unknown_day.json()) == make_mileage_totals(
        completed_visit_count=1,
        completed_visits_without_distance=1,
        distance_km="0.00",
    )
    assert pick_mileage_totals(zero_day.json()) == make_mileage_totals(
        completed_visit_count=1,
        distance_km="0.00",
    )


def test_mileage_decimal_sum_is_exact(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_mileage_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_mileage(api_client, {"start_date": "2026-03-06", "end_date": "2026-03-07"})

    assert response.status_code == status.HTTP_200_OK
    assert response.json()["distance_km"] == "0.30"


def test_mileage_sum_beyond_one_row_limit_is_exact(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    # Arrange: three visits of the largest stored distance and one of 0.01
    worker_id = user_ids["worker"]
    service_id = insert_named_service(migrated_cursor, "Home help", worker_id)

    for index in range(3):
        insert_report_visit(
            migrated_cursor, worker_id, service_id, "completed",
            completed_date=date(2026, 3, 5), distance_km=Decimal("99999999.99"),
        )

    insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=date(2026, 3, 5), distance_km=Decimal("0.01"),
    )

    # Act
    with as_user(user_ids["admin"]):
        response = get_mileage(api_client, PERIOD)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    assert pick_mileage_totals(response.json()) == make_mileage_totals(
        completed_visit_count=4,
        distance_km="299999999.98",
    )
    assert response.json()["workers"][0]["distance_km"] == "299999999.98"
    assert response.json()["services"][0]["distance_km"] == "299999999.98"


def test_mileage_groups_listed_only_with_completed_visits(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    # Arrange: a planned visit of Bert and a cancelled visit of Anna, with distances
    worker_id = user_ids["worker"]
    other_id = user_ids["other_worker"]
    shopping = insert_named_service(migrated_cursor, "Shopping", worker_id)
    cleaning = insert_named_service(migrated_cursor, "Cleaning", worker_id)
    insert_report_visit(
        migrated_cursor, other_id, shopping, "planned",
        planned_date=date(2026, 3, 10), distance_km=Decimal("2.00"),
    )
    insert_report_visit(
        migrated_cursor, worker_id, cleaning, "cancelled",
        planned_date=date(2026, 3, 11), distance_km=Decimal("4.00"),
    )

    with as_user(user_ids["admin"]):
        response = get_mileage(api_client, PERIOD)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == make_mileage_report(
        "2026-03-01", "2026-03-31", make_mileage_totals(), [], [],
    )


@pytest.mark.parametrize("query", INVALID_QUERIES)
def test_mileage_rejects_invalid_or_missing_dates(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor, query
):
    insert_mileage_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_mileage(api_client, query)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


def test_mileage_empty_period_returns_zeros_and_empty_lists(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_mileage_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_mileage(api_client, {"start_date": "2026-06-01", "end_date": "2026-06-30"})

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == make_mileage_report(
        "2026-06-01", "2026-06-30", make_mileage_totals(), [], [],
    )


def test_mileage_unknown_user(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_mileage_scenario(migrated_cursor, user_ids)
    unknown_user_id = max(user_ids.values()) + 1

    with as_user(unknown_user_id):
        response = get_mileage(api_client, PERIOD)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_mileage_inactive_user(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_mileage_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["inactive"]):
        response = get_mileage(api_client, PERIOD)

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_mileage_unauthenticated(api_client, monkeypatch):
    def no_settings(path):
        return {}

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", no_settings)
    monkeypatch.setattr(
        "carelog.api.v1.routers.reports.get_mileage_report",
        unexpected_service_call,
    )

    response = get_mileage(api_client, PERIOD)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_mileage_reading_changes_nothing(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_mileage_scenario(migrated_cursor, user_ids)
    rows_before = read_visit_rows(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = get_mileage(api_client, PERIOD)

    rows_after = read_visit_rows(migrated_cursor)

    assert response.status_code == status.HTTP_200_OK
    assert len(rows_before) == 9
    assert rows_after == rows_before


def test_mileage_response_contains_only_distance_fields(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_mileage_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_mileage(api_client, PERIOD)

    # Assert: no money, compensation or client fields
    assert response.status_code == status.HTTP_200_OK
    assert set(response.json()) == MILEAGE_FIELDS

    for group in response.json()["workers"]:
        assert set(group) == MILEAGE_WORKER_FIELDS

    for group in response.json()["services"]:
        assert set(group) == MILEAGE_SERVICE_FIELDS

    assert "service_value" not in response.text
    assert "compensation" not in response.text


def test_mileage_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()
    operation = document["paths"][MILEAGE_URL]["get"]

    parameters = {}

    for parameter in operation["parameters"]:
        parameters[parameter["name"]] = parameter

    assert sorted(parameters) == ["end_date", "start_date"]

    for name in ["start_date", "end_date"]:
        assert parameters[name]["in"] == "query"
        assert parameters[name]["required"] is True

    responses = operation["responses"]

    success_schema = responses["200"]["content"]["application/json"]["schema"]
    assert success_schema["$ref"].endswith("/MileageReport")

    schema_401 = responses["401"]["content"]["application/json"]["schema"]
    assert schema_401["$ref"].endswith("/AuthenticationRequiredResponse")

    schema_403 = responses["403"]["content"]["application/json"]["schema"]
    assert schema_403["$ref"].endswith("/ForbiddenResponse")

    schema_422 = responses["422"]["content"]["application/json"]["schema"]
    assert schema_422["$ref"].endswith("/InvalidInputResponse")

    schemas = document["components"]["schemas"]
    assert set(schemas["MileageReport"]["properties"]) == MILEAGE_FIELDS
    assert set(schemas["WorkerMileage"]["properties"]) == MILEAGE_WORKER_FIELDS
    assert set(schemas["ServiceMileage"]["properties"]) == MILEAGE_SERVICE_FIELDS


# EXPENSE REPORT TESTS

EXPENSE_REPORT_URL = "/api/v1/reports/expenses"

EXPENSE_REPORT_FIELDS = {
    "start_date",
    "end_date",
    "expense_count",
    "total_amount",
    "categories",
    "workers",
}
EXPENSE_CATEGORY_FIELDS = {"category", "expense_count", "total_amount"}
EXPENSE_WORKER_FIELDS = {"user_id", "name", "expense_count", "total_amount", "categories"}

EXPENSE_ROWS_SQL = "SELECT * FROM expenses ORDER BY id"

# Each case: period start, period end, expenses in it, total of them
EXPENSE_PERIOD_CASES = [
    ("2024-02-29", "2024-02-29", 1, "5.00"),
    ("2024-02-28", "2024-03-01", 3, "15.00"),
    ("2024-03-01", "2024-03-01", 1, "6.00"),
    ("2025-12-31", "2026-01-01", 2, "3.00"),
    ("2026-01-01", "2026-12-31", 1, "2.00"),
    ("2028-02-28", "2028-03-01", 1, "7.00"),
    ("2027-01-01", "2027-12-31", 0, "0.00"),
    ("2024-01-01", "2028-12-31", 6, "25.00"),
]


def make_expense_category(category, expense_count, total_amount):
    return {
        "category": category,
        "expense_count": expense_count,
        "total_amount": total_amount,
    }


def make_expense_worker(user_id, name, expense_count, total_amount, categories):
    return {
        "user_id": user_id,
        "name": name,
        "expense_count": expense_count,
        "total_amount": total_amount,
        "categories": categories,
    }


def make_expense_report(start_date, end_date, expense_count, total_amount, categories, workers):
    return {
        "start_date": start_date,
        "end_date": end_date,
        "expense_count": expense_count,
        "total_amount": total_amount,
        "categories": categories,
        "workers": workers,
    }


def pick_expense_totals(report):
    return {
        "expense_count": report["expense_count"],
        "total_amount": report["total_amount"],
    }


def get_expense_report(api_client, params):
    return api_client.get(EXPENSE_REPORT_URL, params=params)


def read_expense_rows(cursor):
    cursor.execute(EXPENSE_ROWS_SQL)
    return cursor.fetchall()


def insert_expense_row(cursor, owner_id, expense_date, amount, category):
    # Written directly, so dates in the future or far away can be used.
    # The service rejects future dates.
    cursor.execute(
        "INSERT INTO expenses (user_id, created_by_user_id, expense_date, amount, category) "
        "VALUES (%s, %s, %s, %s, %s) RETURNING id",
        (owner_id, owner_id, expense_date, amount, category),
    )
    return cursor.fetchone()[0]


def insert_expense_scenario(cursor, user_ids):
    # Anna (worker), Bert (other worker) and the admin in March 2026
    worker_id = user_ids["worker"]
    other_id = user_ids["other_worker"]
    admin_id = user_ids["admin"]

    home_help = insert_named_service(cursor, "Home help", worker_id)
    set_display_name(cursor, worker_id, "Anna Test")
    set_display_name(cursor, other_id, "Bert Test")

    # Completed visit with a trip leg, and cancelled visit: expenses are counted once each
    legs_visit_id = insert_report_visit(
        cursor, worker_id, home_help, "completed", completed_date=date(2026, 3, 4),
    )
    save_one_leg(worker_id, legs_visit_id, Decimal("12.00"))
    cancelled_visit_id = insert_report_visit(
        cursor, worker_id, home_help, "cancelled", planned_date=date(2026, 3, 9),
    )

    add_expense(
        worker_id, date(2026, 3, 5), Decimal("10.10"), "company",
        description="Secret parking note",
    )
    add_expense(worker_id, date(2026, 3, 6), Decimal("0.20"), "company")
    add_expense(worker_id, date(2026, 3, 7), Decimal("0.10"), "company")
    add_expense(worker_id, date(2026, 3, 8), Decimal("40.00"), "customer", visit_id=legs_visit_id)
    add_expense(worker_id, date(2026, 3, 9), Decimal("12.50"), "customer", visit_id=cancelled_visit_id)
    add_expense(worker_id, date(2026, 3, 31), Decimal("0.01"), "company")
    add_expense(worker_id, date(2026, 3, 1), Decimal("1.00"), "company")

    # Outside the period
    add_expense(worker_id, date(2026, 2, 28), Decimal("99.00"), "company")
    add_expense(worker_id, date(2026, 4, 1), Decimal("99.00"), "company")

    # The admin books Bert's expense on Anna's visit: Bert owns it, Anna does not
    add_expense(
        admin_id, date(2026, 3, 15), Decimal("5.00"), "customer",
        visit_id=legs_visit_id, user_id=other_id,
    )
    add_expense(other_id, date(2026, 3, 20), Decimal("7.00"), "company")

    return {"home_help": home_help}


def expected_expense_admin(user_ids):
    workers = [
        make_expense_worker(
            user_ids["worker"], "Anna Test", 7, "63.91",
            [
                make_expense_category("company", 5, "11.41"),
                make_expense_category("customer", 2, "52.50"),
            ],
        ),
        make_expense_worker(
            user_ids["other_worker"], "Bert Test", 2, "12.00",
            [
                make_expense_category("company", 1, "7.00"),
                make_expense_category("customer", 1, "5.00"),
            ],
        ),
    ]
    categories = [
        make_expense_category("company", 6, "18.41"),
        make_expense_category("customer", 3, "57.50"),
    ]
    return make_expense_report("2026-03-01", "2026-03-31", 9, "75.91", categories, workers)


def expected_expense_worker(user_ids):
    categories = [
        make_expense_category("company", 5, "11.41"),
        make_expense_category("customer", 2, "52.50"),
    ]
    workers = [
        make_expense_worker(user_ids["worker"], "Anna Test", 7, "63.91", categories),
    ]
    return make_expense_report("2026-03-01", "2026-03-31", 7, "63.91", categories, workers)


def test_expense_report_admin_sees_all_workers(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_expense_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_expense_report(api_client, PERIOD)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == expected_expense_admin(user_ids)


def test_expense_report_worker_sees_only_owned_expenses(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_expense_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["worker"]):
        response = get_expense_report(api_client, PERIOD)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == expected_expense_worker(user_ids)


def test_expense_report_other_worker_sees_expense_on_anna_visit(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_expense_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["other_worker"]):
        response = get_expense_report(api_client, PERIOD)

    categories = [
        make_expense_category("company", 1, "7.00"),
        make_expense_category("customer", 1, "5.00"),
    ]
    assert response.status_code == status.HTTP_200_OK
    assert response.json() == make_expense_report(
        "2026-03-01", "2026-03-31", 2, "12.00", categories,
        [make_expense_worker(user_ids["other_worker"], "Bert Test", 2, "12.00", categories)],
    )


def test_expense_report_query_params_cannot_widen_access(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_expense_scenario(migrated_cursor, user_ids)
    worker_params = {
        "start_date": "2026-03-01",
        "end_date": "2026-03-31",
        "user_id": user_ids["other_worker"],
        "actor_user_id": user_ids["admin"],
    }
    admin_params = {
        "start_date": "2026-03-01",
        "end_date": "2026-03-31",
        "user_id": user_ids["worker"],
    }

    with as_user(user_ids["worker"]):
        worker_response = get_expense_report(api_client, worker_params)

    with as_user(user_ids["admin"]):
        admin_response = get_expense_report(api_client, admin_params)

    assert worker_response.status_code == status.HTTP_200_OK
    assert worker_response.json() == expected_expense_worker(user_ids)
    assert admin_response.status_code == status.HTTP_200_OK
    assert admin_response.json() == expected_expense_admin(user_ids)


def test_expense_report_counts_visit_linked_expenses_once(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    # The legs visit (8 March) and the cancelled visit (9 March) each count once
    insert_expense_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        legs_day = get_expense_report(api_client, {"start_date": "2026-03-08", "end_date": "2026-03-08"})
        cancelled_day = get_expense_report(api_client, {"start_date": "2026-03-09", "end_date": "2026-03-09"})

    assert pick_expense_totals(legs_day.json()) == {"expense_count": 1, "total_amount": "40.00"}
    assert pick_expense_totals(cancelled_day.json()) == {"expense_count": 1, "total_amount": "12.50"}


def test_expense_report_categories_only_present_and_alphabetical(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_expense_scenario(migrated_cursor, user_ids)

    # Only Bert's company expense of 20 March is inside this period
    with as_user(user_ids["admin"]):
        response = get_expense_report(api_client, {"start_date": "2026-03-20", "end_date": "2026-03-20"})

    assert response.status_code == status.HTTP_200_OK
    assert response.json()["categories"] == [make_expense_category("company", 1, "7.00")]
    assert response.json()["workers"] == [
        make_expense_worker(
            user_ids["other_worker"], "Bert Test", 1, "7.00",
            [make_expense_category("company", 1, "7.00")],
        ),
    ]


def test_expense_report_decimal_sum_is_exact(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_expense_scenario(migrated_cursor, user_ids)

    # 0.20 on 6 March and 0.10 on 7 March
    with as_user(user_ids["admin"]):
        response = get_expense_report(api_client, {"start_date": "2026-03-06", "end_date": "2026-03-07"})

    assert response.status_code == status.HTTP_200_OK
    assert pick_expense_totals(response.json()) == {"expense_count": 2, "total_amount": "0.30"}


def test_expense_report_total_beyond_single_amount_limit_is_exact(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    worker_id = user_ids["worker"]

    for index in range(3):
        add_expense(worker_id, date(2026, 3, 10), Decimal("99999999.99"), "company")

    add_expense(worker_id, date(2026, 3, 10), Decimal("0.03"), "company")

    with as_user(user_ids["admin"]):
        response = get_expense_report(api_client, PERIOD)

    assert response.status_code == status.HTTP_200_OK
    assert pick_expense_totals(response.json()) == {"expense_count": 4, "total_amount": "300000000.00"}
    assert response.json()["categories"][0]["total_amount"] == "300000000.00"
    assert response.json()["workers"][0]["total_amount"] == "300000000.00"


@pytest.mark.parametrize(
    "period_start, period_end, expected_count, expected_total", EXPENSE_PERIOD_CASES,
)
def test_expense_report_period_limits_are_inclusive(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor,
    period_start, period_end, expected_count, expected_total,
):
    # Arrange: expenses on the leap days, the year ends and the limits of the periods
    worker_id = user_ids["worker"]
    insert_expense_row(migrated_cursor, worker_id, date(2024, 2, 28), Decimal("4.00"), "company")
    insert_expense_row(migrated_cursor, worker_id, date(2024, 2, 29), Decimal("5.00"), "company")
    insert_expense_row(migrated_cursor, worker_id, date(2024, 3, 1), Decimal("6.00"), "company")
    insert_expense_row(migrated_cursor, worker_id, date(2025, 12, 31), Decimal("1.00"), "company")
    insert_expense_row(migrated_cursor, worker_id, date(2026, 1, 1), Decimal("2.00"), "company")
    insert_expense_row(migrated_cursor, worker_id, date(2028, 2, 29), Decimal("7.00"), "company")

    # Act
    with as_user(user_ids["admin"]):
        response = get_expense_report(api_client, {"start_date": period_start, "end_date": period_end})

    # Assert
    assert response.status_code == status.HTTP_200_OK
    assert pick_expense_totals(response.json()) == {
        "expense_count": expected_count,
        "total_amount": expected_total,
    }


def test_expense_report_correction_counts_new_values_only(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    worker_id = user_ids["worker"]
    expense_id = add_expense(worker_id, date(2026, 3, 12), Decimal("25.00"), "company")
    update_expense(user_ids["admin"], expense_id, {"amount": Decimal("30.00")})

    with as_user(user_ids["admin"]):
        corrected = get_expense_report(api_client, PERIOD)

    update_expense(user_ids["admin"], expense_id, {"expense_date": date(2026, 4, 2)})

    with as_user(user_ids["admin"]):
        moved_out = get_expense_report(api_client, PERIOD)

    assert pick_expense_totals(corrected.json()) == {"expense_count": 1, "total_amount": "30.00"}
    assert pick_expense_totals(moved_out.json()) == {"expense_count": 0, "total_amount": "0.00"}


def test_expense_report_empty_period_returns_zeros_and_empty_lists(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_expense_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_expense_report(api_client, {"start_date": "2026-06-01", "end_date": "2026-06-30"})

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == make_expense_report("2026-06-01", "2026-06-30", 0, "0.00", [], [])


def test_expense_report_has_no_description_or_visit_data(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_expense_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_expense_report(api_client, PERIOD)

    assert response.status_code == status.HTTP_200_OK
    assert "Secret parking note" not in response.text
    assert set(response.json()) == EXPENSE_REPORT_FIELDS

    for category in response.json()["categories"]:
        assert set(category) == EXPENSE_CATEGORY_FIELDS

    for worker in response.json()["workers"]:
        assert set(worker) == EXPENSE_WORKER_FIELDS

        for category in worker["categories"]:
            assert set(category) == EXPENSE_CATEGORY_FIELDS


@pytest.mark.parametrize("query", INVALID_QUERIES)
def test_expense_report_rejects_invalid_or_missing_dates(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor, query
):
    insert_expense_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_expense_report(api_client, query)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


def test_expense_report_unknown_user(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_expense_scenario(migrated_cursor, user_ids)
    unknown_user_id = max(user_ids.values()) + 1

    with as_user(unknown_user_id):
        response = get_expense_report(api_client, PERIOD)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_expense_report_inactive_user(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_expense_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["inactive"]):
        response = get_expense_report(api_client, PERIOD)

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_expense_report_unauthenticated(api_client, monkeypatch):
    def no_settings(path):
        return {}

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", no_settings)
    monkeypatch.setattr(
        "carelog.api.v1.routers.reports.get_expense_report",
        unexpected_service_call,
    )

    response = get_expense_report(api_client, PERIOD)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_expense_report_reading_changes_nothing(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_expense_scenario(migrated_cursor, user_ids)
    rows_before = read_expense_rows(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = get_expense_report(api_client, PERIOD)

    rows_after = read_expense_rows(migrated_cursor)

    assert response.status_code == status.HTTP_200_OK
    assert len(rows_before) == 11
    assert rows_after == rows_before


def test_expense_report_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()
    operation = document["paths"][EXPENSE_REPORT_URL]["get"]

    parameters = {}

    for parameter in operation["parameters"]:
        parameters[parameter["name"]] = parameter

    assert sorted(parameters) == ["end_date", "start_date"]

    for name in ["start_date", "end_date"]:
        assert parameters[name]["in"] == "query"
        assert parameters[name]["required"] is True

    responses = operation["responses"]

    success_schema = responses["200"]["content"]["application/json"]["schema"]
    assert success_schema["$ref"].endswith("/ExpenseReport")

    schema_401 = responses["401"]["content"]["application/json"]["schema"]
    assert schema_401["$ref"].endswith("/AuthenticationRequiredResponse")

    schema_403 = responses["403"]["content"]["application/json"]["schema"]
    assert schema_403["$ref"].endswith("/ForbiddenResponse")

    schema_422 = responses["422"]["content"]["application/json"]["schema"]
    assert schema_422["$ref"].endswith("/InvalidInputResponse")

    schemas = document["components"]["schemas"]
    assert set(schemas["ExpenseReport"]["properties"]) == EXPENSE_REPORT_FIELDS
    assert set(schemas["WorkerExpenses"]["properties"]) == EXPENSE_WORKER_FIELDS
    assert set(schemas["CategoryExpenses"]["properties"]) == EXPENSE_CATEGORY_FIELDS


# REVENUE REPORT TESTS

REVENUE_URL = "/api/v1/reports/revenue"

REVENUE_TOTAL_FIELDS = (
    "completed_visit_count",
    "completed_visits_without_value",
    "service_value",
)

REVENUE_FIELDS = set(REVENUE_TOTAL_FIELDS) | {"start_date", "end_date", "services", "clients", "workers"}
REVENUE_SERVICE_FIELDS = set(REVENUE_TOTAL_FIELDS) | {"service_id", "name"}
REVENUE_CLIENT_FIELDS = set(REVENUE_TOTAL_FIELDS) | {"client_id", "name"}
REVENUE_WORKER_FIELDS = set(REVENUE_TOTAL_FIELDS) | {"user_id", "name"}

# Each case: price per hour, duration in minutes, value after rounding per visit
REVENUE_ROUNDING_CASES = [
    (Decimal("0.30"), 5, "0.03"),
    (Decimal("0.35"), 30, "0.18"),
    (Decimal("10.00"), 1, "0.17"),
    (Decimal("0.10"), 1, "0.00"),
    (Decimal("1.00"), 90, "1.50"),
    (Decimal("99999999.99"), 60, "99999999.99"),
    (Decimal("0.00"), 60, "0.00"),
]


def make_revenue_totals(
    completed_visit_count=0,
    completed_visits_without_value=0,
    service_value="0.00",
):
    return {
        "completed_visit_count": completed_visit_count,
        "completed_visits_without_value": completed_visits_without_value,
        "service_value": service_value,
    }


def make_revenue_report(start_date, end_date, totals, services, clients, workers):
    report = {
        "start_date": start_date,
        "end_date": end_date,
        "services": services,
        "clients": clients,
        "workers": workers,
    }
    report.update(totals)
    return report


def pick_revenue_totals(report):
    totals = {}

    for field in REVENUE_TOTAL_FIELDS:
        totals[field] = report[field]

    return totals


def get_revenue(api_client, params):
    return api_client.get(REVENUE_URL, params=params)


def rename_client(cursor, client_id, first_name, last_name):
    cursor.execute(
        "UPDATE clients SET first_name = %s, last_name = %s WHERE id = %s",
        (first_name, last_name, client_id),
    )


def sum_group_values(groups):
    total = Decimal("0.00")

    for group in groups:
        total += Decimal(group["service_value"])

    return total


def insert_revenue_scenario(cursor, user_ids):
    # Anna (worker) and Bert (other worker) in March 2026. Clients are created
    # in this order, so their IDs and the order of the report agree.
    worker_id = user_ids["worker"]
    other_id = user_ids["other_worker"]

    home_help = insert_named_service(cursor, "Home help", worker_id)
    shopping = insert_named_service(cursor, "Shopping", worker_id)
    set_display_name(cursor, worker_id, "Anna Test")
    set_display_name(cursor, other_id, "Bert Test")

    vera = insert_client(cursor, worker_id)
    rename_client(cursor, vera, "Vera", "Lind")
    otto = insert_client(cursor, worker_id)
    rename_client(cursor, otto, "Otto", "Berg")
    ida = insert_client(cursor, worker_id)
    rename_client(cursor, ida, "Ida", "Kall")
    pia = insert_client(cursor, other_id)
    rename_client(cursor, pia, "Pia", "Nord")

    # Completed: 60 minutes at 30.00 per hour
    insert_report_visit(
        cursor, worker_id, home_help, "completed", client_id=vera,
        completed_date=date(2026, 3, 5), duration_minutes=60, price=Decimal("30.00"),
    )

    # Completed, on the day of started_at (12:00 in Helsinki): 45 min at 20.00
    insert_report_visit(
        cursor, worker_id, shopping, "completed", client_id=otto,
        started_at=datetime(2026, 3, 6, 10, 0), duration_minutes=45, price=Decimal("20.00"),
    )

    # Completed: 5 min at 0.30 per hour is 0.025, rounded half-up to 0.03
    insert_report_visit(
        cursor, worker_id, home_help, "completed", client_id=vera,
        completed_date=date(2026, 3, 7), duration_minutes=5, price=Decimal("0.30"),
    )

    # Completed without a price, and completed without a duration
    insert_report_visit(
        cursor, worker_id, home_help, "completed", client_id=ida,
        completed_date=date(2026, 3, 8), duration_minutes=60, price=None,
    )
    insert_report_visit(
        cursor, worker_id, home_help, "completed", client_id=ida,
        completed_date=date(2026, 3, 9), duration_minutes=None, price=Decimal("25.00"),
    )

    # Completed with price 0: a known value of 0.00
    insert_report_visit(
        cursor, worker_id, home_help, "completed", client_id=vera,
        completed_date=date(2026, 3, 10), duration_minutes=60, price=Decimal("0.00"),
    )

    # Planned and cancelled visits with a price: never counted
    insert_report_visit(
        cursor, worker_id, home_help, "planned", client_id=vera,
        planned_date=date(2026, 3, 11), planned_minutes=60, price=Decimal("40.00"),
    )
    insert_report_visit(
        cursor, worker_id, shopping, "cancelled", client_id=vera,
        planned_date=date(2026, 3, 12), duration_minutes=60, price=Decimal("40.00"),
    )

    # Completed before the period
    insert_report_visit(
        cursor, worker_id, home_help, "completed", client_id=vera,
        completed_date=date(2026, 2, 28), duration_minutes=60, price=Decimal("50.00"),
    )

    # Bert's completed visit with the largest stored price: 99999999.99
    insert_report_visit(
        cursor, other_id, home_help, "completed", client_id=pia,
        completed_date=date(2026, 3, 23), duration_minutes=60, price=Decimal("99999999.99"),
    )

    # 1 min at 10.00 per hour is 0.1666, rounded to 0.17; 1 min at 0.10 is 0.00
    insert_report_visit(
        cursor, worker_id, shopping, "completed", client_id=otto,
        completed_date=date(2026, 3, 13), duration_minutes=1, price=Decimal("10.00"),
    )
    insert_report_visit(
        cursor, worker_id, shopping, "completed", client_id=ida,
        completed_date=date(2026, 3, 14), duration_minutes=1, price=Decimal("0.10"),
    )

    return {
        "home_help": home_help,
        "shopping": shopping,
        "vera": vera,
        "otto": otto,
        "ida": ida,
        "pia": pia,
    }


def expected_revenue_admin(ids, user_ids):
    services = [
        make_group(
            "service_id", ids["home_help"], "Home help",
            make_revenue_totals(
                completed_visit_count=6,
                completed_visits_without_value=2,
                service_value="100000030.02",
            ),
        ),
        make_group(
            "service_id", ids["shopping"], "Shopping",
            make_revenue_totals(completed_visit_count=3, service_value="15.17"),
        ),
    ]
    clients = [
        make_group(
            "client_id", ids["vera"], "Vera Lind",
            make_revenue_totals(completed_visit_count=3, service_value="30.03"),
        ),
        make_group(
            "client_id", ids["otto"], "Otto Berg",
            make_revenue_totals(completed_visit_count=2, service_value="15.17"),
        ),
        make_group(
            "client_id", ids["ida"], "Ida Kall",
            make_revenue_totals(
                completed_visit_count=3,
                completed_visits_without_value=2,
                service_value="0.00",
            ),
        ),
        make_group(
            "client_id", ids["pia"], "Pia Nord",
            make_revenue_totals(completed_visit_count=1, service_value="99999999.99"),
        ),
    ]
    workers = [
        make_group(
            "user_id", user_ids["worker"], "Anna Test",
            make_revenue_totals(
                completed_visit_count=8,
                completed_visits_without_value=2,
                service_value="45.20",
            ),
        ),
        make_group(
            "user_id", user_ids["other_worker"], "Bert Test",
            make_revenue_totals(completed_visit_count=1, service_value="99999999.99"),
        ),
    ]
    totals = make_revenue_totals(
        completed_visit_count=9,
        completed_visits_without_value=2,
        service_value="100000045.19",
    )
    return make_revenue_report("2026-03-01", "2026-03-31", totals, services, clients, workers)


def expected_revenue_worker(ids, user_ids):
    services = [
        make_group(
            "service_id", ids["home_help"], "Home help",
            make_revenue_totals(
                completed_visit_count=5,
                completed_visits_without_value=2,
                service_value="30.03",
            ),
        ),
        make_group(
            "service_id", ids["shopping"], "Shopping",
            make_revenue_totals(completed_visit_count=3, service_value="15.17"),
        ),
    ]
    clients = [
        make_group(
            "client_id", ids["vera"], "Vera Lind",
            make_revenue_totals(completed_visit_count=3, service_value="30.03"),
        ),
        make_group(
            "client_id", ids["otto"], "Otto Berg",
            make_revenue_totals(completed_visit_count=2, service_value="15.17"),
        ),
        make_group(
            "client_id", ids["ida"], "Ida Kall",
            make_revenue_totals(
                completed_visit_count=3,
                completed_visits_without_value=2,
                service_value="0.00",
            ),
        ),
    ]
    workers = [
        make_group(
            "user_id", user_ids["worker"], "Anna Test",
            make_revenue_totals(
                completed_visit_count=8,
                completed_visits_without_value=2,
                service_value="45.20",
            ),
        ),
    ]
    totals = make_revenue_totals(
        completed_visit_count=8,
        completed_visits_without_value=2,
        service_value="45.20",
    )
    return make_revenue_report("2026-03-01", "2026-03-31", totals, services, clients, workers)


def test_revenue_admin_sees_all_groups(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    ids = insert_revenue_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_revenue(api_client, PERIOD)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == expected_revenue_admin(ids, user_ids)


def test_revenue_worker_sees_only_own_visits(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    ids = insert_revenue_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["worker"]):
        response = get_revenue(api_client, PERIOD)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == expected_revenue_worker(ids, user_ids)


def test_revenue_query_params_cannot_widen_access(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_revenue_scenario(migrated_cursor, user_ids)
    worker_params = {
        "start_date": "2026-03-01",
        "end_date": "2026-03-31",
        "user_id": user_ids["other_worker"],
        "actor_user_id": user_ids["admin"],
    }

    with as_user(user_ids["worker"]):
        response = get_revenue(api_client, worker_params)

    assert response.status_code == status.HTTP_200_OK
    assert response.json()["workers"][0]["user_id"] == user_ids["worker"]
    assert response.json()["clients"][0]["name"] == "Vera Lind"
    assert pick_revenue_totals(response.json()) == make_revenue_totals(
        completed_visit_count=8,
        completed_visits_without_value=2,
        service_value="45.20",
    )


@pytest.mark.parametrize("price, duration, expected_value", REVENUE_ROUNDING_CASES)
def test_revenue_rounds_each_visit_half_up(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor,
    price, duration, expected_value,
):
    worker_id = user_ids["worker"]
    service_id = insert_named_service(migrated_cursor, "Home help", worker_id)
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=date(2026, 3, 5), duration_minutes=duration, price=price,
    )

    with as_user(user_ids["admin"]):
        response = get_revenue(api_client, {"start_date": "2026-03-05", "end_date": "2026-03-05"})

    assert response.status_code == status.HTTP_200_OK
    assert pick_revenue_totals(response.json()) == make_revenue_totals(
        completed_visit_count=1,
        service_value=expected_value,
    )


def test_revenue_sums_rounded_visit_values(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    # Each 0.025 becomes 0.03 first, so the sum is 0.06 and not 0.05
    worker_id = user_ids["worker"]
    service_id = insert_named_service(migrated_cursor, "Home help", worker_id)

    for index in range(2):
        insert_report_visit(
            migrated_cursor, worker_id, service_id, "completed",
            completed_date=date(2026, 3, 5), duration_minutes=5, price=Decimal("0.30"),
        )

    with as_user(user_ids["admin"]):
        response = get_revenue(api_client, {"start_date": "2026-03-05", "end_date": "2026-03-05"})

    assert response.status_code == status.HTTP_200_OK
    assert pick_revenue_totals(response.json()) == make_revenue_totals(
        completed_visit_count=2,
        service_value="0.06",
    )


def test_revenue_uses_stored_visit_price_not_current_service_rate(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    ids = insert_revenue_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        before = get_revenue(api_client, PERIOD)

    migrated_cursor.execute(
        "UPDATE services SET default_hourly_rate = %s WHERE id IN (%s, %s)",
        (Decimal("999.00"), ids["home_help"], ids["shopping"]),
    )

    with as_user(user_ids["admin"]):
        after = get_revenue(api_client, PERIOD)

    assert before.status_code == status.HTTP_200_OK
    assert after.json() == before.json()


@pytest.mark.parametrize("visit_status, utc_time, local_day", MIDNIGHT_CASES)
def test_revenue_uses_helsinki_day_around_midnight(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor,
    visit_status, utc_time, local_day,
):
    # Arrange: 60 minutes at 60.00 per hour is 60.00 for a completed visit
    worker_id = user_ids["worker"]
    service_id = insert_named_service(migrated_cursor, "Home help", worker_id)

    if visit_status == "completed":
        insert_report_visit(
            migrated_cursor, worker_id, service_id, "completed",
            started_at=utc_time, duration_minutes=60, price=Decimal("60.00"),
        )
    else:
        insert_report_visit(
            migrated_cursor, worker_id, service_id, "planned",
            planned_at=utc_time, planned_minutes=60, price=Decimal("60.00"),
        )

    day_before = local_day - timedelta(days=1)

    # Act
    with as_user(user_ids["admin"]):
        on_day = get_revenue(
            api_client,
            {"start_date": local_day.isoformat(), "end_date": local_day.isoformat()},
        )
        before_day = get_revenue(
            api_client,
            {"start_date": day_before.isoformat(), "end_date": day_before.isoformat()},
        )

    # Assert
    if visit_status == "completed":
        expected = make_revenue_totals(completed_visit_count=1, service_value="60.00")
    else:
        expected = make_revenue_totals()

    assert on_day.status_code == status.HTTP_200_OK
    assert pick_revenue_totals(on_day.json()) == expected
    assert before_day.status_code == status.HTTP_200_OK
    assert pick_revenue_totals(before_day.json()) == make_revenue_totals()


def test_revenue_planned_and_cancelled_visits_are_excluded(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    # Planned (11 March) and cancelled (12 March) visits with a price
    insert_revenue_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_revenue(api_client, {"start_date": "2026-03-11", "end_date": "2026-03-12"})

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == make_revenue_report(
        "2026-03-11", "2026-03-12", make_revenue_totals(), [], [], [],
    )


def test_revenue_archived_client_visits_are_included(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    worker_id = user_ids["worker"]
    service_id = insert_named_service(migrated_cursor, "Home help", worker_id)
    visit_id = insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=date(2026, 3, 5), duration_minutes=60, price=Decimal("30.00"),
    )
    archive_visit_client(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = get_revenue(api_client, PERIOD)

    assert response.status_code == status.HTTP_200_OK
    assert pick_revenue_totals(response.json()) == make_revenue_totals(
        completed_visit_count=1,
        service_value="30.00",
    )


def test_revenue_group_sums_equal_totals(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_revenue_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_revenue(api_client, PERIOD)

    report = response.json()
    total = Decimal(report["service_value"])

    assert response.status_code == status.HTTP_200_OK
    assert sum_group_values(report["services"]) == total
    assert sum_group_values(report["clients"]) == total
    assert sum_group_values(report["workers"]) == total


def test_revenue_empty_period_returns_zeros_and_empty_lists(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_revenue_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_revenue(api_client, {"start_date": "2026-06-01", "end_date": "2026-06-30"})

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == make_revenue_report(
        "2026-06-01", "2026-06-30", make_revenue_totals(), [], [], [],
    )


def test_revenue_response_contains_only_approved_fields(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    # No VAT, invoice or paid fields are returned
    insert_revenue_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_revenue(api_client, PERIOD)

    assert response.status_code == status.HTTP_200_OK
    assert set(response.json()) == REVENUE_FIELDS

    for group in response.json()["services"]:
        assert set(group) == REVENUE_SERVICE_FIELDS

    for group in response.json()["clients"]:
        assert set(group) == REVENUE_CLIENT_FIELDS

    for group in response.json()["workers"]:
        assert set(group) == REVENUE_WORKER_FIELDS


@pytest.mark.parametrize("query", INVALID_QUERIES)
def test_revenue_rejects_invalid_or_missing_dates(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor, query
):
    insert_revenue_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_revenue(api_client, query)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


def test_revenue_unknown_user(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_revenue_scenario(migrated_cursor, user_ids)
    unknown_user_id = max(user_ids.values()) + 1

    with as_user(unknown_user_id):
        response = get_revenue(api_client, PERIOD)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_revenue_inactive_user(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_revenue_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["inactive"]):
        response = get_revenue(api_client, PERIOD)

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_revenue_unauthenticated(api_client, monkeypatch):
    def no_settings(path):
        return {}

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", no_settings)
    monkeypatch.setattr(
        "carelog.api.v1.routers.reports.get_revenue_report",
        unexpected_service_call,
    )

    response = get_revenue(api_client, PERIOD)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_revenue_reading_changes_nothing(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_revenue_scenario(migrated_cursor, user_ids)
    rows_before = read_visit_rows(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = get_revenue(api_client, PERIOD)

    rows_after = read_visit_rows(migrated_cursor)

    assert response.status_code == status.HTTP_200_OK
    assert len(rows_before) == 12
    assert rows_after == rows_before


def test_revenue_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()
    operation = document["paths"][REVENUE_URL]["get"]

    parameters = {}

    for parameter in operation["parameters"]:
        parameters[parameter["name"]] = parameter

    assert sorted(parameters) == ["end_date", "start_date"]

    for name in ["start_date", "end_date"]:
        assert parameters[name]["in"] == "query"
        assert parameters[name]["required"] is True

    responses = operation["responses"]

    success_schema = responses["200"]["content"]["application/json"]["schema"]
    assert success_schema["$ref"].endswith("/RevenueReport")

    schema_401 = responses["401"]["content"]["application/json"]["schema"]
    assert schema_401["$ref"].endswith("/AuthenticationRequiredResponse")

    schema_403 = responses["403"]["content"]["application/json"]["schema"]
    assert schema_403["$ref"].endswith("/ForbiddenResponse")

    schema_422 = responses["422"]["content"]["application/json"]["schema"]
    assert schema_422["$ref"].endswith("/InvalidInputResponse")

    schemas = document["components"]["schemas"]
    assert set(schemas["RevenueReport"]["properties"]) == REVENUE_FIELDS
    assert set(schemas["ServiceRevenue"]["properties"]) == REVENUE_SERVICE_FIELDS
    assert set(schemas["ClientRevenue"]["properties"]) == REVENUE_CLIENT_FIELDS
    assert set(schemas["WorkerRevenue"]["properties"]) == REVENUE_WORKER_FIELDS


# CLIENT REPORT TESTS

CLIENTS_URL = "/api/v1/reports/clients"

CLIENT_SUMMARY_FIELDS = {
    "client_id",
    "name",
    "archived",
    "planned_visit_count",
    "completed_visit_count",
    "cancelled_visit_count",
    "partial_week_planned_visit_count",
    "partial_week_cancelled_visit_count",
    "planned_minutes",
    "planned_visits_without_duration",
    "completed_minutes",
    "completed_visits_without_duration",
    "distance_km",
    "completed_visits_without_distance",
    "service_value",
    "completed_visits_without_value",
}


def make_client_summary(
    client_id,
    name,
    archived=False,
    planned_visit_count=0,
    completed_visit_count=0,
    cancelled_visit_count=0,
    partial_week_planned_visit_count=0,
    partial_week_cancelled_visit_count=0,
    planned_minutes=0,
    planned_visits_without_duration=0,
    completed_minutes=0,
    completed_visits_without_duration=0,
    distance_km="0.00",
    completed_visits_without_distance=0,
    service_value="0.00",
    completed_visits_without_value=0,
):
    return {
        "client_id": client_id,
        "name": name,
        "archived": archived,
        "planned_visit_count": planned_visit_count,
        "completed_visit_count": completed_visit_count,
        "cancelled_visit_count": cancelled_visit_count,
        "partial_week_planned_visit_count": partial_week_planned_visit_count,
        "partial_week_cancelled_visit_count": partial_week_cancelled_visit_count,
        "planned_minutes": planned_minutes,
        "planned_visits_without_duration": planned_visits_without_duration,
        "completed_minutes": completed_minutes,
        "completed_visits_without_duration": completed_visits_without_duration,
        "distance_km": distance_km,
        "completed_visits_without_distance": completed_visits_without_distance,
        "service_value": service_value,
        "completed_visits_without_value": completed_visits_without_value,
    }


def make_client_report(start_date, end_date, clients):
    return {"start_date": start_date, "end_date": end_date, "clients": clients}


def get_clients(api_client, params):
    return api_client.get(CLIENTS_URL, params=params)


def sum_int_field(items, field):
    total = 0

    for item in items:
        total += item[field]

    return total


def sum_decimal_field(items, field):
    total = Decimal("0.00")

    for item in items:
        total += Decimal(item[field])

    return total


def insert_client_scenario(cursor, user_ids):
    # Anna (worker), Bert (other worker) in March 2026. Clients are created in
    # the order of the expected report. Ruth has only a visit before the period.
    anna = user_ids["worker"]
    bert = user_ids["other_worker"]

    home_help = insert_named_service(cursor, "Home help", anna)
    set_display_name(cursor, anna, "Anna Test")
    set_display_name(cursor, bert, "Bert Test")

    vera = insert_client(cursor, anna)
    rename_client(cursor, vera, "Vera", "Lind")
    cursor.execute(
        "UPDATE clients SET phone = %s, email = %s, street_address = %s, "
        "postal_code = %s, city = %s, distance_from_home_km = %s WHERE id = %s",
        (
            "+358 40 555 0101",
            "vera.contact@example.com",
            "Testikuja 7",
            "00100",
            "Testikaupunki",
            Decimal("12.50"),
            vera,
        ),
    )
    otto = insert_client(cursor, anna)
    rename_client(cursor, otto, "Otto", "Berg")
    sara = insert_client(cursor, anna)
    rename_client(cursor, sara, "Sara", "Nord")
    pia = insert_client(cursor, bert)
    rename_client(cursor, pia, "Pia", "Strom")
    lea = insert_client(cursor, bert)
    rename_client(cursor, lea, "Lea", "Holm")
    ruth = insert_client(cursor, anna)
    rename_client(cursor, ruth, "Ruth", "Ek")

    # Vera: completed 60 min, 10.00 km, 30.00; planned 45 min; cancelled ignored
    insert_report_visit(
        cursor, anna, home_help, "completed", client_id=vera,
        completed_date=date(2026, 3, 5), duration_minutes=60,
        price=Decimal("30.00"), distance_km=Decimal("10.00"),
    )
    insert_report_visit(
        cursor, anna, home_help, "planned", client_id=vera,
        planned_date=date(2026, 3, 10), planned_minutes=45,
    )
    insert_report_visit(
        cursor, anna, home_help, "cancelled", client_id=vera,
        planned_date=date(2026, 3, 12), planned_minutes=30, duration_minutes=30,
        price=Decimal("20.00"), distance_km=Decimal("5.00"),
    )

    # Otto: planned in a whole week, and a partial week planned and cancelled
    insert_report_visit(
        cursor, anna, home_help, "planned", client_id=otto,
        planned_week=date(2026, 3, 16), planned_minutes=20,
    )
    otto_partial_visit_id = insert_report_visit(
        cursor, anna, home_help, "planned", client_id=otto,
        planned_week=date(2026, 3, 30), planned_minutes=25,
    )
    insert_report_visit(
        cursor, anna, home_help, "cancelled", client_id=otto,
        planned_week=date(2026, 3, 30), planned_minutes=25,
    )

    # Sara: Anna's completed visits (one of them with unknown values)
    insert_report_visit(
        cursor, anna, home_help, "completed", client_id=sara,
        completed_date=date(2026, 3, 7), duration_minutes=45,
        price=Decimal("40.00"), distance_km=Decimal("3.00"),
    )
    insert_report_visit(
        cursor, anna, home_help, "completed", client_id=sara,
        completed_date=date(2026, 3, 8),
    )

    # Ruth: only a completed visit before the period
    insert_report_visit(
        cursor, anna, home_help, "completed", client_id=ruth,
        completed_date=date(2026, 2, 20), duration_minutes=30,
        price=Decimal("10.00"), distance_km=Decimal("1.00"),
    )

    # Bert on Sara: completed 30 min, 2.00 km, 25.00; planned 15 min
    insert_report_visit(
        cursor, bert, home_help, "completed", client_id=sara,
        completed_date=date(2026, 3, 9), duration_minutes=30,
        price=Decimal("50.00"), distance_km=Decimal("2.00"),
    )
    insert_report_visit(
        cursor, bert, home_help, "planned", client_id=sara,
        planned_date=date(2026, 3, 18), planned_minutes=15,
    )

    # Bert on Pia: completed 90 min, 0.00 km (a known zero), 15.00
    insert_report_visit(
        cursor, bert, home_help, "completed", client_id=pia,
        completed_date=date(2026, 3, 20), duration_minutes=90,
        price=Decimal("10.00"), distance_km=Decimal("0.00"),
    )

    # Bert on Sara before the period
    insert_report_visit(
        cursor, bert, home_help, "completed", client_id=sara,
        completed_date=date(2026, 2, 27), duration_minutes=999,
        price=Decimal("1.00"), distance_km=Decimal("9.00"),
    )

    # Bert: only a cancelled visit for Lea, which is still counted
    insert_report_visit(
        cursor, bert, home_help, "cancelled", client_id=lea,
        planned_date=date(2026, 3, 25), planned_minutes=40,
    )

    # Otto's client is archived after its visits are saved
    archive_visit_client(cursor, otto_partial_visit_id)

    return {"vera": vera, "otto": otto, "sara": sara, "pia": pia, "lea": lea, "ruth": ruth}


def expected_clients_admin(ids):
    clients = [
        make_client_summary(
            ids["vera"], "Vera Lind",
            planned_visit_count=1, completed_visit_count=1, cancelled_visit_count=1,
            planned_minutes=45, completed_minutes=60,
            distance_km="10.00", service_value="30.00",
        ),
        make_client_summary(
            ids["otto"], "Otto Berg", archived=True,
            planned_visit_count=1, partial_week_planned_visit_count=1,
            partial_week_cancelled_visit_count=1, planned_minutes=20,
        ),
        make_client_summary(
            ids["sara"], "Sara Nord",
            planned_visit_count=1, completed_visit_count=3,
            planned_minutes=15, completed_minutes=75,
            completed_visits_without_duration=1,
            distance_km="5.00", completed_visits_without_distance=1,
            service_value="55.00", completed_visits_without_value=1,
        ),
        make_client_summary(
            ids["pia"], "Pia Strom",
            completed_visit_count=1, completed_minutes=90,
            distance_km="0.00", service_value="15.00",
        ),
        make_client_summary(
            ids["lea"], "Lea Holm", cancelled_visit_count=1,
        ),
    ]
    return make_client_report("2026-03-01", "2026-03-31", clients)


def expected_clients_worker(ids):
    clients = [
        make_client_summary(
            ids["vera"], "Vera Lind",
            planned_visit_count=1, completed_visit_count=1, cancelled_visit_count=1,
            planned_minutes=45, completed_minutes=60,
            distance_km="10.00", service_value="30.00",
        ),
        make_client_summary(
            ids["otto"], "Otto Berg", archived=True,
            planned_visit_count=1, partial_week_planned_visit_count=1,
            partial_week_cancelled_visit_count=1, planned_minutes=20,
        ),
        make_client_summary(
            ids["sara"], "Sara Nord",
            completed_visit_count=2, completed_minutes=45,
            completed_visits_without_duration=1,
            distance_km="3.00", completed_visits_without_distance=1,
            service_value="30.00", completed_visits_without_value=1,
        ),
    ]
    return make_client_report("2026-03-01", "2026-03-31", clients)


def expected_clients_other_worker(ids):
    clients = [
        make_client_summary(
            ids["sara"], "Sara Nord",
            planned_visit_count=1, completed_visit_count=1,
            planned_minutes=15, completed_minutes=30,
            distance_km="2.00", service_value="25.00",
        ),
        make_client_summary(
            ids["pia"], "Pia Strom",
            completed_visit_count=1, completed_minutes=90,
            distance_km="0.00", service_value="15.00",
        ),
        make_client_summary(
            ids["lea"], "Lea Holm", cancelled_visit_count=1,
        ),
    ]
    return make_client_report("2026-03-01", "2026-03-31", clients)


def test_clients_admin_sees_all_clients(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    ids = insert_client_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_clients(api_client, PERIOD)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == expected_clients_admin(ids)


def test_clients_worker_sees_only_own_clients_and_totals(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    ids = insert_client_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["worker"]):
        response = get_clients(api_client, PERIOD)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == expected_clients_worker(ids)


def test_clients_other_worker_sees_only_own_totals_on_shared_client(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    ids = insert_client_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["other_worker"]):
        response = get_clients(api_client, PERIOD)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == expected_clients_other_worker(ids)


def test_clients_query_params_cannot_widen_access(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    ids = insert_client_scenario(migrated_cursor, user_ids)
    worker_params = {
        "start_date": "2026-03-01",
        "end_date": "2026-03-31",
        "client_id": ids["pia"],
        "user_id": user_ids["other_worker"],
        "actor_user_id": user_ids["admin"],
    }
    admin_params = {
        "start_date": "2026-03-01",
        "end_date": "2026-03-31",
        "user_id": user_ids["worker"],
    }

    with as_user(user_ids["worker"]):
        worker_response = get_clients(api_client, worker_params)

    with as_user(user_ids["admin"]):
        admin_response = get_clients(api_client, admin_params)

    assert worker_response.status_code == status.HTTP_200_OK
    assert worker_response.json() == expected_clients_worker(ids)
    assert admin_response.status_code == status.HTTP_200_OK
    assert admin_response.json() == expected_clients_admin(ids)


def test_clients_archived_flag_is_set_for_archived_client(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    ids = insert_client_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_clients(api_client, PERIOD)

    archived_by_id = {}

    for client in response.json()["clients"]:
        archived_by_id[client["client_id"]] = client["archived"]

    assert archived_by_id[ids["otto"]] is True
    assert archived_by_id[ids["vera"]] is False


def test_clients_response_contains_no_contact_data(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_client_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_clients(api_client, PERIOD)

    assert response.status_code == status.HTTP_200_OK
    assert "+358 40 555 0101" not in response.text
    assert "vera.contact@example.com" not in response.text
    assert "Testikuja 7" not in response.text
    assert "Testikaupunki" not in response.text
    assert "00100" not in response.text
    assert set(response.json()) == {"start_date", "end_date", "clients"}

    for client in response.json()["clients"]:
        assert set(client) == CLIENT_SUMMARY_FIELDS


@pytest.mark.parametrize("role", ["admin", "worker", "other_worker"])
def test_clients_sums_match_other_reports(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor, role,
):
    # Arrange: the same period in every report, for the same role
    insert_client_scenario(migrated_cursor, user_ids)

    with as_user(user_ids[role]):
        clients = get_clients(api_client, PERIOD).json()["clients"]
        work = api_client.get("/api/v1/reports/work-hours", params=PERIOD).json()
        mileage = get_mileage(api_client, PERIOD).json()
        revenue = get_revenue(api_client, PERIOD).json()

    # Assert: the client rows add up to the totals of the other reports
    assert sum_int_field(clients, "completed_visit_count") == work["completed_visit_count"]
    assert sum_int_field(clients, "completed_visit_count") == mileage["completed_visit_count"]
    assert sum_int_field(clients, "completed_visit_count") == revenue["completed_visit_count"]
    assert sum_int_field(clients, "planned_visit_count") == work["planned_visit_count"]
    assert sum_int_field(clients, "completed_minutes") == work["completed_minutes"]
    assert sum_int_field(clients, "planned_minutes") == work["planned_minutes"]
    assert sum_int_field(clients, "completed_visits_without_duration") == work[
        "completed_visits_without_duration"
    ]
    assert sum_int_field(clients, "planned_visits_without_duration") == work[
        "planned_visits_without_duration"
    ]
    assert sum_int_field(clients, "partial_week_planned_visit_count") == work[
        "partial_week_planned_visit_count"
    ]
    assert sum_decimal_field(clients, "distance_km") == Decimal(mileage["distance_km"])
    assert sum_int_field(clients, "completed_visits_without_distance") == mileage[
        "completed_visits_without_distance"
    ]
    assert sum_decimal_field(clients, "service_value") == Decimal(revenue["service_value"])
    assert sum_int_field(clients, "completed_visits_without_value") == revenue[
        "completed_visits_without_value"
    ]


def test_clients_empty_period_returns_empty_list(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_client_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_clients(api_client, {"start_date": "2026-06-01", "end_date": "2026-06-30"})

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == make_client_report("2026-06-01", "2026-06-30", [])


@pytest.mark.parametrize("query", INVALID_QUERIES)
def test_clients_rejects_invalid_or_missing_dates(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor, query
):
    insert_client_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_clients(api_client, query)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


def test_clients_unknown_user(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_client_scenario(migrated_cursor, user_ids)
    unknown_user_id = max(user_ids.values()) + 1

    with as_user(unknown_user_id):
        response = get_clients(api_client, PERIOD)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_clients_inactive_user(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_client_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["inactive"]):
        response = get_clients(api_client, PERIOD)

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_clients_unauthenticated(api_client, monkeypatch):
    def no_settings(path):
        return {}

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", no_settings)
    monkeypatch.setattr(
        "carelog.api.v1.routers.reports.get_client_report",
        unexpected_service_call,
    )

    response = get_clients(api_client, PERIOD)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_clients_reading_changes_nothing(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_client_scenario(migrated_cursor, user_ids)
    rows_before = read_visit_rows(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = get_clients(api_client, PERIOD)

    rows_after = read_visit_rows(migrated_cursor)

    assert response.status_code == status.HTTP_200_OK
    assert len(rows_before) == 14
    assert rows_after == rows_before


def test_clients_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()
    operation = document["paths"][CLIENTS_URL]["get"]

    parameters = {}

    for parameter in operation["parameters"]:
        parameters[parameter["name"]] = parameter

    assert sorted(parameters) == ["end_date", "start_date"]

    for name in ["start_date", "end_date"]:
        assert parameters[name]["in"] == "query"
        assert parameters[name]["required"] is True

    responses = operation["responses"]

    success_schema = responses["200"]["content"]["application/json"]["schema"]
    assert success_schema["$ref"].endswith("/ClientReport")

    schema_401 = responses["401"]["content"]["application/json"]["schema"]
    assert schema_401["$ref"].endswith("/AuthenticationRequiredResponse")

    schema_403 = responses["403"]["content"]["application/json"]["schema"]
    assert schema_403["$ref"].endswith("/ForbiddenResponse")

    schema_422 = responses["422"]["content"]["application/json"]["schema"]
    assert schema_422["$ref"].endswith("/InvalidInputResponse")

    schemas = document["components"]["schemas"]
    assert set(schemas["ClientReport"]["properties"]) == {"start_date", "end_date", "clients"}
    assert set(schemas["ClientSummary"]["properties"]) == CLIENT_SUMMARY_FIELDS


# MONTHLY SUMMARY TESTS

MONTHLY_URL = "/api/v1/reports/monthly-summary"

MONTHLY_FIELDS = {
    "year",
    "month",
    "start_date",
    "end_date",
    "work_hours",
    "mileage",
    "expenses",
    "revenue",
}

# Each case: year, month, first day, last day
MONTH_LIMIT_CASES = [
    (2026, 1, "2026-01-01", "2026-01-31"),
    (2026, 2, "2026-02-01", "2026-02-28"),
    (2026, 4, "2026-04-01", "2026-04-30"),
    (2026, 12, "2026-12-01", "2026-12-31"),
    (2024, 2, "2024-02-01", "2024-02-29"),
    (2028, 2, "2028-02-01", "2028-02-29"),
    (2100, 2, "2100-02-01", "2100-02-28"),
    (2000, 2, "2000-02-01", "2000-02-29"),
    (1, 1, "0001-01-01", "0001-01-31"),
    (9999, 12, "9999-12-01", "9999-12-31"),
]

# Each case: year, month, completed visits in that Helsinki month
MONTH_BOUNDARY_CASES = [
    (2026, 2, 1),
    (2026, 3, 1),
    (2026, 7, 1),
    (2026, 8, 1),
    (2025, 12, 1),
    (2026, 1, 1),
    (2026, 6, 0),
]

MONTHLY_INVALID_QUERIES = [
    {"year": 0, "month": 1},
    {"year": 10000, "month": 1},
    {"year": 2026, "month": 0},
    {"year": 2026, "month": 13},
    {"year": "text", "month": 1},
    {"year": 2026, "month": "1.5"},
    {"year": 1.5, "month": 1},
    {"year": 2026},
    {"month": 3},
    {},
]


def get_monthly(api_client, year, month):
    return api_client.get(MONTHLY_URL, params={"year": year, "month": month})


def insert_monthly_scenario(cursor, user_ids):
    # The data of all the report scenarios, in March 2026
    insert_work_hours_scenario(cursor, user_ids)
    insert_mileage_scenario(cursor, user_ids)
    insert_expense_scenario(cursor, user_ids)
    insert_revenue_scenario(cursor, user_ids)
    insert_client_scenario(cursor, user_ids)


def insert_month_boundary_visits(cursor, user_ids):
    # Each visit is one completed visit, on the Helsinki day of its time
    worker_id = user_ids["worker"]
    service_id = insert_named_service(cursor, "Home help", worker_id)

    # 28 Feb 21:59 UTC is 23:59 Helsinki (Feb); 22:00 UTC is 00:00 on 1 March
    insert_report_visit(
        cursor, worker_id, service_id, "completed",
        started_at=datetime(2026, 2, 28, 21, 59), duration_minutes=30,
    )
    insert_report_visit(
        cursor, worker_id, service_id, "completed",
        started_at=datetime(2026, 2, 28, 22, 0), duration_minutes=30,
    )

    # Summer time: 31 July 20:59 UTC is 23:59 Helsinki (Jul); 21:00 UTC is 1 August
    insert_report_visit(
        cursor, worker_id, service_id, "completed",
        started_at=datetime(2026, 7, 31, 20, 59), duration_minutes=30,
    )
    insert_report_visit(
        cursor, worker_id, service_id, "completed",
        started_at=datetime(2026, 7, 31, 21, 0), duration_minutes=30,
    )

    # Year boundary: 31 December 2025 and 1 January 2026
    insert_report_visit(
        cursor, worker_id, service_id, "completed",
        completed_date=date(2025, 12, 31), duration_minutes=30,
    )
    insert_report_visit(
        cursor, worker_id, service_id, "completed",
        completed_date=date(2026, 1, 1), duration_minutes=30,
    )


@pytest.mark.parametrize("year, month, first_day, last_day", MONTH_LIMIT_CASES)
def test_monthly_summary_month_limits(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor,
    year, month, first_day, last_day,
):
    with as_user(user_ids["admin"]):
        response = get_monthly(api_client, year, month)

    assert response.status_code == status.HTTP_200_OK
    assert response.json()["year"] == year
    assert response.json()["month"] == month
    assert response.json()["start_date"] == first_day
    assert response.json()["end_date"] == last_day


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_monthly_summary_parts_equal_single_reports(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor, role
):
    insert_monthly_scenario(migrated_cursor, user_ids)

    with as_user(user_ids[role]):
        monthly_response = get_monthly(api_client, 2026, 3)
        work = api_client.get("/api/v1/reports/work-hours", params=PERIOD)
        mileage = get_mileage(api_client, PERIOD)
        expenses = get_expense_report(api_client, PERIOD)
        revenue = get_revenue(api_client, PERIOD)

    monthly = monthly_response.json()

    assert monthly_response.status_code == status.HTTP_200_OK
    assert monthly["start_date"] == "2026-03-01"
    assert monthly["end_date"] == "2026-03-31"
    assert monthly["work_hours"] == work.json()
    assert monthly["mileage"] == mileage.json()
    assert monthly["expenses"] == expenses.json()
    assert monthly["revenue"] == revenue.json()


@pytest.mark.parametrize("year, month, expected_count", MONTH_BOUNDARY_CASES)
def test_monthly_summary_uses_helsinki_month_at_boundaries(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor,
    year, month, expected_count,
):
    insert_month_boundary_visits(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_monthly(api_client, year, month)

    assert response.status_code == status.HTTP_200_OK
    assert response.json()["work_hours"]["completed_visit_count"] == expected_count


@pytest.mark.parametrize("year, leap_day", [(2024, date(2024, 2, 29)), (2028, date(2028, 2, 29))])
def test_monthly_summary_leap_day_is_in_february(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor, year, leap_day,
):
    worker_id = user_ids["worker"]
    service_id = insert_named_service(migrated_cursor, "Home help", worker_id)
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=leap_day, duration_minutes=30,
    )
    insert_expense_row(migrated_cursor, worker_id, leap_day, Decimal("7.00"), "company")

    with as_user(user_ids["admin"]):
        february = get_monthly(api_client, year, 2).json()
        march = get_monthly(api_client, year, 3).json()

    assert february["work_hours"]["completed_visit_count"] == 1
    assert february["expenses"]["expense_count"] == 1
    assert february["expenses"]["total_amount"] == "7.00"
    assert march["work_hours"]["completed_visit_count"] == 0
    assert march["expenses"]["expense_count"] == 0


def test_monthly_summary_extreme_years_work(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    worker_id = user_ids["worker"]
    service_id = insert_named_service(migrated_cursor, "Home help", worker_id)
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=date(1, 1, 1), duration_minutes=30,
    )
    insert_report_visit(
        migrated_cursor, worker_id, service_id, "completed",
        completed_date=date(9999, 12, 31), duration_minutes=45,
    )

    with as_user(user_ids["admin"]):
        first = get_monthly(api_client, 1, 1)
        last = get_monthly(api_client, 9999, 12)

    assert first.status_code == status.HTTP_200_OK
    assert first.json()["work_hours"]["completed_visit_count"] == 1
    assert last.status_code == status.HTTP_200_OK
    assert last.json()["work_hours"]["completed_visit_count"] == 1
    assert last.json()["work_hours"]["completed_minutes"] == 45


def test_monthly_summary_empty_month_returns_zeros_and_empty_lists(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    with as_user(user_ids["admin"]):
        response = get_monthly(api_client, 2026, 6)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {
        "year": 2026,
        "month": 6,
        "start_date": "2026-06-01",
        "end_date": "2026-06-30",
        "work_hours": make_report("2026-06-01", "2026-06-30", make_totals(), [], []),
        "mileage": make_mileage_report(
            "2026-06-01", "2026-06-30", make_mileage_totals(), [], [],
        ),
        "expenses": make_expense_report("2026-06-01", "2026-06-30", 0, "0.00", [], []),
        "revenue": make_revenue_report(
            "2026-06-01", "2026-06-30", make_revenue_totals(), [], [], [],
        ),
    }


def test_monthly_summary_worker_sees_only_own_data(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_monthly_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["worker"]):
        own = get_monthly(api_client, 2026, 3).json()
        same = get_monthly(api_client, 2026, 3)
        extra = api_client.get(
            MONTHLY_URL,
            params={
                "year": 2026,
                "month": 3,
                "user_id": user_ids["other_worker"],
                "actor_user_id": user_ids["admin"],
            },
        ).json()

    assert same.json() == own
    assert extra == own
    assert [worker["user_id"] for worker in own["work_hours"]["workers"]] == [user_ids["worker"]]
    assert [worker["user_id"] for worker in own["expenses"]["workers"]] == [user_ids["worker"]]


@pytest.mark.parametrize("query", MONTHLY_INVALID_QUERIES)
def test_monthly_summary_rejects_invalid_or_missing_year_and_month(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor, query
):
    with as_user(user_ids["admin"]):
        response = api_client.get(MONTHLY_URL, params=query)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


def test_monthly_summary_unknown_user(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    unknown_user_id = max(user_ids.values()) + 1

    with as_user(unknown_user_id):
        response = get_monthly(api_client, 2026, 3)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_monthly_summary_inactive_user(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    with as_user(user_ids["inactive"]):
        response = get_monthly(api_client, 2026, 3)

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_monthly_summary_unauthenticated(api_client, monkeypatch):
    def no_settings(path):
        return {}

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", no_settings)
    monkeypatch.setattr(
        "carelog.api.v1.routers.reports.get_monthly_summary",
        unexpected_service_call,
    )

    response = get_monthly(api_client, 2026, 3)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_monthly_summary_reading_changes_nothing(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_monthly_scenario(migrated_cursor, user_ids)
    visits_before = read_visit_rows(migrated_cursor)
    expenses_before = read_expense_rows(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = get_monthly(api_client, 2026, 3)

    assert response.status_code == status.HTTP_200_OK
    assert read_visit_rows(migrated_cursor) == visits_before
    assert read_expense_rows(migrated_cursor) == expenses_before


def test_monthly_summary_has_no_contact_data_descriptions_or_money_difference(
    api_client, as_user, reports_api_database, user_ids, migrated_cursor
):
    insert_monthly_scenario(migrated_cursor, user_ids)

    with as_user(user_ids["admin"]):
        response = get_monthly(api_client, 2026, 3)

    assert response.status_code == status.HTTP_200_OK
    assert set(response.json()) == MONTHLY_FIELDS
    assert "Secret parking note" not in response.text
    assert "+358 40 555 0101" not in response.text
    assert "vera.contact@example.com" not in response.text
    assert "difference" not in response.text
    assert "profit" not in response.text


def test_monthly_summary_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()
    operation = document["paths"][MONTHLY_URL]["get"]

    parameters = {}

    for parameter in operation["parameters"]:
        parameters[parameter["name"]] = parameter

    assert sorted(parameters) == ["month", "year"]

    for name in ["year", "month"]:
        assert parameters[name]["in"] == "query"
        assert parameters[name]["required"] is True

    responses = operation["responses"]

    success_schema = responses["200"]["content"]["application/json"]["schema"]
    assert success_schema["$ref"].endswith("/MonthlySummary")

    schema_401 = responses["401"]["content"]["application/json"]["schema"]
    assert schema_401["$ref"].endswith("/AuthenticationRequiredResponse")

    schema_403 = responses["403"]["content"]["application/json"]["schema"]
    assert schema_403["$ref"].endswith("/ForbiddenResponse")

    schema_422 = responses["422"]["content"]["application/json"]["schema"]
    assert schema_422["$ref"].endswith("/InvalidInputResponse")

    schemas = document["components"]["schemas"]
    assert set(schemas["MonthlySummary"]["properties"]) == MONTHLY_FIELDS
