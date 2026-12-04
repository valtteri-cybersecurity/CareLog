from datetime import date, datetime, timedelta, timezone
from decimal import Decimal

import pytest

from fastapi import status

from tests.postgres_helpers import insert_client, insert_service, insert_user


PLANNING_WEEK_URL = "/api/v1/planning/week"

EXPECTED_WEEK_VISIT_FIELDS = {
    "id",
    "client_id",
    "service_id",
    "status",
    "priority",
    "planned_week",
    "planned_date",
    "planned_at",
    "planned_duration_minutes",
    "description",
    "price",
    "completed_date",
    "duration_minutes",
    "started_at",
    "ended_at",
    "distance_km",
    "client_first_name",
    "client_last_name",
    "service_name",
    "user_id",
    "worker_display_name",
}

FORBIDDEN_WEEK_VISIT_FIELDS = [
    "phone",
    "email",
    "address",
    "password_hash",
    "role",
    "created_by_user_id",
    "updated_by_user_id",
    "created_at",
    "updated_at",
]


@pytest.fixture
def planning_api_database(migrated_cursor, connect_to_test_postgres, monkeypatch):
    database = migrated_cursor.connection.info.dbname

    def get_test_connection():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr("carelog.services.visits.get_postgres_connection", get_test_connection)


def block_week_plan_call(monkeypatch):
    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.v1.routers.planning.get_week_plan", unexpected_service_call)


def insert_visit_row(
    cursor,
    owner_id,
    status_value="planned",
    planned_week=None,
    planned_date=None,
    planned_at=None,
    priority=2,
    planned_duration_minutes=None,
    completed_date=None,
    started_at=None,
    duration_minutes=None,
    client_id=None,
    description=None,
    price=None,
):
    # Writes a visit row directly, so that every status and time can be set.
    # Times are stored in UTC, as the database does.
    if client_id is None:
        client_id = insert_client(cursor, owner_id)

    service_id = insert_service(cursor, owner_id)

    cursor.execute(
        """
        INSERT INTO visits (
            client_id, service_id, status, priority, planned_week, planned_date,
            planned_at, planned_duration_minutes, completed_date, started_at,
            duration_minutes, description, price, user_id, created_by_user_id
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            client_id,
            service_id,
            status_value,
            priority,
            planned_week,
            planned_date,
            planned_at,
            planned_duration_minutes,
            completed_date,
            started_at,
            duration_minutes,
            description,
            price,
            owner_id,
            owner_id,
        ),
    )

    return cursor.fetchone()[0]


def get_week(api_client, year, week):
    return api_client.get(PLANNING_WEEK_URL, params={"year": year, "week": week})


def visit_ids_of(visits):
    ids = []

    for visit in visits:
        ids.append(visit["id"])

    return ids


def day_visit_ids(body, index):
    return visit_ids_of(body["days"][index]["visits"])


def count_visits(cursor):
    cursor.execute("SELECT COUNT(*) FROM visits")
    return cursor.fetchone()[0]


# GET /planning/week


def test_week_response_shape_for_worker(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    insert_visit_row(
        migrated_cursor,
        user_ids["worker"],
        planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 9),
    )

    with as_user(user_ids["worker"]):
        response = get_week(api_client, 2026, 50)

    assert response.status_code == status.HTTP_200_OK

    body = response.json()

    assert set(body) == {"week_start", "week_end", "days", "unscheduled"}
    assert body["week_start"] == "2026-12-07"
    assert body["week_end"] == "2026-12-13"
    assert len(body["days"]) == 7
    assert len(body["unscheduled"]) == 0

    expected_date = date(2026, 12, 7)

    for day in body["days"]:
        assert set(day) == {"date", "visits"}
        assert day["date"] == expected_date.isoformat()
        expected_date = expected_date + timedelta(days=1)

    assert len(body["days"][2]["visits"]) == 1


def test_week_visit_field_set_has_only_approved_fields(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    insert_visit_row(
        migrated_cursor,
        user_ids["worker"],
        planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 9),
        planned_at=datetime(2026, 12, 9, 6, 0),
        planned_duration_minutes=60,
        description="Morning visit",
        price=Decimal("35.50"),
    )
    insert_visit_row(
        migrated_cursor,
        user_ids["worker"],
        status_value="completed",
        completed_date=date(2026, 12, 10),
        started_at=datetime(2026, 12, 10, 6, 0),
        duration_minutes=45,
        price=Decimal("20.00"),
    )

    with as_user(user_ids["worker"]):
        response = get_week(api_client, 2026, 50)

    assert response.status_code == status.HTTP_200_OK

    body = response.json()
    visits = body["days"][2]["visits"] + body["days"][3]["visits"]

    assert len(visits) == 2

    for visit in visits:
        assert set(visit) == EXPECTED_WEEK_VISIT_FIELDS

        for field_name in FORBIDDEN_WEEK_VISIT_FIELDS:
            assert field_name not in visit

    planned = body["days"][2]["visits"][0]

    assert planned["client_first_name"] == "Test"
    assert planned["client_last_name"] == "Client"
    assert planned["service_name"] == "Test service"
    assert planned["user_id"] == user_ids["worker"]
    assert planned["worker_display_name"] == "Test User"
    assert planned["price"] == "35.50"


@pytest.mark.parametrize(
    "year, week, expected_start, expected_end",
    [
        (2026, 53, "2026-12-28", "2027-01-03"),
        (2027, 1, "2027-01-04", "2027-01-10"),
        (2025, 1, "2024-12-30", "2025-01-05"),
        (2024, 13, "2024-03-25", "2024-03-31"),
        (2026, 50, "2026-12-07", "2026-12-13"),
    ],
    ids=["2026_week_53", "2027_week_1", "2025_week_1", "2024_dst_week", "2026_week_50"],
)
def test_week_start_and_end_for_iso_weeks(
    api_client, as_user, planning_api_database, user_ids, year, week, expected_start, expected_end
):
    with as_user(user_ids["admin"]):
        response = get_week(api_client, year, week)

    assert response.status_code == status.HTTP_200_OK

    body = response.json()

    assert body["week_start"] == expected_start
    assert body["week_end"] == expected_end
    assert body["days"][0]["date"] == expected_start
    assert body["days"][6]["date"] == expected_end


@pytest.mark.parametrize(
    "year, week, planned_date, expected_index",
    [
        (2025, 1, date(2024, 12, 30), 0),
        (2026, 53, date(2026, 12, 28), 0),
        (2026, 53, date(2027, 1, 3), 6),
        (2027, 1, date(2027, 1, 4), 0),
    ],
    ids=["2025_week_1_monday", "2026_week_53_monday", "2026_week_53_sunday_in_2027", "2027_week_1_monday"],
)
def test_year_boundary_visits_are_placed_in_their_iso_week(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids,
    year, week, planned_date, expected_index
):
    visit_id = insert_visit_row(
        migrated_cursor,
        user_ids["worker"],
        planned_week=planned_date - timedelta(days=planned_date.weekday()),
        planned_date=planned_date,
    )

    with as_user(user_ids["worker"]):
        response = get_week(api_client, year, week)

    assert response.status_code == status.HTTP_200_OK

    body = response.json()

    assert day_visit_ids(body, expected_index) == [visit_id]


def test_week_53_is_rejected_in_52_week_year(
    api_client, as_user, planning_api_database, user_ids
):
    with as_user(user_ids["worker"]):
        response = get_week(api_client, 2025, 53)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize(
    "params",
    [
        {"year": 2026, "week": 0},
        {"year": 2026, "week": 54},
        {"year": 2026, "week": 200},
        {"year": 2026, "week": -1},
        {"year": 2026, "week": 10**30},
        {"year": 1, "week": 1},
        {"year": 0, "week": 1},
        {"year": -5, "week": 1},
        {"year": 9999, "week": 1},
        {"year": 10**30, "week": 1},
        {"year": 2026, "week": "abc"},
        {"year": "abc", "week": 1},
        {"year": 2026, "week": "1.5"},
        {"week": 1},
        {"year": 2026},
        {},
    ],
    ids=[
        "week_zero", "week_54", "week_200", "week_negative", "week_huge",
        "year_1", "year_0", "year_negative", "year_9999", "year_huge",
        "week_text", "year_text", "week_decimal_text", "missing_year", "missing_week", "missing_both",
    ],
)
def test_week_invalid_parameters_are_rejected(
    api_client, as_user, planning_api_database, user_ids, params
):
    with as_user(user_ids["worker"]):
        response = api_client.get(PLANNING_WEEK_URL, params=params)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize("year, week", [(2, 52), (9998, 52)], ids=["year_2", "year_9998"])
def test_week_edge_years_work(
    api_client, as_user, planning_api_database, user_ids, year, week
):
    with as_user(user_ids["worker"]):
        response = get_week(api_client, year, week)

    assert response.status_code == status.HTTP_200_OK
    assert len(response.json()["days"]) == 7


def test_empty_week_has_seven_empty_days(
    api_client, as_user, planning_api_database, user_ids
):
    with as_user(user_ids["worker"]):
        response = get_week(api_client, 2030, 20)

    assert response.status_code == status.HTTP_200_OK

    body = response.json()

    assert body["week_start"] == "2030-05-13"
    assert body["week_end"] == "2030-05-19"
    assert len(body["days"]) == 7
    assert body["unscheduled"] == []

    for day in body["days"]:
        assert day["visits"] == []


def test_planned_visits_are_placed_on_day_or_unscheduled(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    day_visit_id = insert_visit_row(
        migrated_cursor,
        user_ids["worker"],
        planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8),
    )
    unscheduled_id = insert_visit_row(
        migrated_cursor,
        user_ids["worker"],
        planned_week=date(2026, 12, 7),
    )

    with as_user(user_ids["worker"]):
        response = get_week(api_client, 2026, 50)

    body = response.json()

    assert response.status_code == status.HTTP_200_OK
    assert day_visit_ids(body, 1) == [day_visit_id]
    assert visit_ids_of(body["unscheduled"]) == [unscheduled_id]


def test_completed_visit_is_placed_by_completion_day_not_plan(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    completed_id = insert_visit_row(
        migrated_cursor,
        user_ids["worker"],
        status_value="completed",
        planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 1),
        completed_date=date(2026, 12, 9),
    )

    with as_user(user_ids["worker"]):
        planned_week_response = get_week(api_client, 2026, 49)
        completion_week_response = get_week(api_client, 2026, 50)

    assert planned_week_response.json()["days"][1]["visits"] == []
    assert day_visit_ids(completion_week_response.json(), 2) == [completed_id]


def test_old_completed_row_with_only_started_at_uses_helsinki_day(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    # 2024 week 13 starts on Monday 2024-03-25. Helsinki changes to summer
    # time on 2024-03-31 at 01:00 UTC, so the week has 167 hours.
    # Helsinki time is UTC+2 before that and UTC+3 after it.
    monday_after_midnight = insert_visit_row(
        migrated_cursor,
        user_ids["worker"],
        status_value="completed",
        started_at=datetime(2024, 3, 24, 22, 30),
    )
    sunday_before_monday = insert_visit_row(
        migrated_cursor,
        user_ids["worker"],
        status_value="completed",
        started_at=datetime(2024, 3, 24, 21, 59),
    )
    sunday_last_minute = insert_visit_row(
        migrated_cursor,
        user_ids["worker"],
        status_value="completed",
        started_at=datetime(2024, 3, 31, 20, 59),
    )
    monday_next_week = insert_visit_row(
        migrated_cursor,
        user_ids["worker"],
        status_value="completed",
        started_at=datetime(2024, 3, 31, 21, 0),
    )

    with as_user(user_ids["worker"]):
        week_13 = get_week(api_client, 2024, 13).json()
        week_12 = get_week(api_client, 2024, 12).json()
        week_14 = get_week(api_client, 2024, 14).json()

    assert day_visit_ids(week_13, 0) == [monday_after_midnight]
    assert day_visit_ids(week_13, 6) == [sunday_last_minute]
    assert visit_ids_of(week_13["unscheduled"]) == []

    assert day_visit_ids(week_12, 6) == [sunday_before_monday]
    assert day_visit_ids(week_14, 0) == [monday_next_week]


def test_cancelled_visits_are_excluded(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    insert_visit_row(
        migrated_cursor,
        user_ids["worker"],
        status_value="cancelled",
        planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8),
    )

    with as_user(user_ids["worker"]):
        response = get_week(api_client, 2026, 50)

    body = response.json()

    assert response.status_code == status.HTTP_200_OK
    assert visit_ids_of(body["unscheduled"]) == []

    for index in range(7):
        assert day_visit_ids(body, index) == []


def test_visits_in_a_day_are_ordered_by_time_priority_and_id(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    # UTC values. 06:00 UTC is 08:00 in Helsinki.
    no_time_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8), priority=3,
    )
    early_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8), planned_at=datetime(2026, 12, 8, 5, 0), priority=3,
    )
    timed_urgent_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8), planned_at=datetime(2026, 12, 8, 6, 0), priority=1,
    )
    timed_normal_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8), planned_at=datetime(2026, 12, 8, 6, 0), priority=2,
    )
    timed_normal_later_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8), planned_at=datetime(2026, 12, 8, 6, 0), priority=2,
    )

    with as_user(user_ids["worker"]):
        response = get_week(api_client, 2026, 50)

    expected_ids = [
        no_time_id,
        early_id,
        timed_urgent_id,
        timed_normal_id,
        timed_normal_later_id,
    ]

    assert day_visit_ids(response.json(), 1) == expected_ids


def test_old_started_at_visit_is_ordered_by_time_within_day(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    # The planned visit is at 08:00 Helsinki and the old completed visit
    # started at 14:00 Helsinki, both on Tuesday 2026-12-08. The earlier
    # time must come first in the same day.
    planned_id = insert_visit_row(
        migrated_cursor,
        user_ids["worker"],
        planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8),
        planned_at=datetime(2026, 12, 8, 6, 0),
    )
    old_completed_id = insert_visit_row(
        migrated_cursor,
        user_ids["worker"],
        status_value="completed",
        started_at=datetime(2026, 12, 8, 12, 0),
    )

    with as_user(user_ids["worker"]):
        response = get_week(api_client, 2026, 50)

    assert day_visit_ids(response.json(), 1) == [planned_id, old_completed_id]


def test_worker_sees_only_own_visits(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    own_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8),
    )
    insert_visit_row(
        migrated_cursor, user_ids["other_worker"], planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8),
    )

    with as_user(user_ids["worker"]):
        response = get_week(api_client, 2026, 50)

    assert response.status_code == status.HTTP_200_OK
    assert day_visit_ids(response.json(), 1) == [own_id]


def test_admin_sees_all_workers_with_owner_and_display_name(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    migrated_cursor.execute(
        "UPDATE users SET display_name = %s WHERE id = %s",
        ("Worker Name", user_ids["worker"]),
    )
    worker_visit_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8),
    )
    other_visit_id = insert_visit_row(
        migrated_cursor, user_ids["other_worker"], planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8),
    )

    with as_user(user_ids["admin"]):
        response = get_week(api_client, 2026, 50)

    assert response.status_code == status.HTTP_200_OK

    visits = response.json()["days"][1]["visits"]

    assert visit_ids_of(visits) == [worker_visit_id, other_visit_id]
    assert visits[0]["user_id"] == user_ids["worker"]
    assert visits[0]["worker_display_name"] == "Worker Name"
    assert visits[1]["user_id"] == user_ids["other_worker"]
    assert visits[1]["worker_display_name"] == "Test User"


def test_user_id_query_parameter_cannot_widen_worker_access(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    own_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8),
    )
    insert_visit_row(
        migrated_cursor, user_ids["other_worker"], planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8),
    )

    with as_user(user_ids["worker"]):
        response = api_client.get(
            PLANNING_WEEK_URL,
            params={
                "year": 2026,
                "week": 50,
                "user_id": user_ids["other_worker"],
                "actor_user_id": user_ids["admin"],
                "role": "admin",
            },
        )

    assert response.status_code == status.HTTP_200_OK
    assert day_visit_ids(response.json(), 1) == [own_id]


def test_archived_client_visit_is_still_shown(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8),
    )
    migrated_cursor.execute(
        "UPDATE clients SET archived_at = NOW() "
        "WHERE id = (SELECT client_id FROM visits WHERE id = %s)",
        (visit_id,),
    )

    with as_user(user_ids["worker"]):
        response = get_week(api_client, 2026, 50)

    assert response.status_code == status.HTTP_200_OK
    assert day_visit_ids(response.json(), 1) == [visit_id]


def test_week_unknown_user(
    api_client, as_user, planning_api_database, user_ids
):
    unknown_user_id = max(user_ids.values()) + 1000

    with as_user(unknown_user_id):
        response = get_week(api_client, 2026, 50)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize(
    "settings",
    [{}, {"CARELOG_ENV": "production"}],
    ids=["no_settings", "not_development"],
)
def test_week_unauthenticated(api_client, monkeypatch, settings):
    def fixed_settings(path):
        return settings

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", fixed_settings)
    block_week_plan_call(monkeypatch)

    response = get_week(api_client, 2026, 50)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_week_inactive_user(
    api_client, as_user, planning_api_database, migrated_cursor, role
):
    inactive_id = insert_user(migrated_cursor, f"inactive.planning.week.{role}@example.com", role, False)

    with as_user(inactive_id):
        response = get_week(api_client, 2026, 50)

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_week_errors_do_not_echo_input(
    api_client, as_user, planning_api_database, user_ids
):
    with as_user(user_ids["worker"]):
        response = api_client.get(
            PLANNING_WEEK_URL,
            params={"year": "Secretyear", "week": "Secretweek"},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert "Secret" not in response.text


def test_week_does_not_change_visit_rows(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8),
    )
    visits_before = count_visits(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = get_week(api_client, 2026, 50)

    assert response.status_code == status.HTTP_200_OK
    assert count_visits(migrated_cursor) == visits_before


def test_week_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    operation = document["paths"][PLANNING_WEEK_URL]["get"]
    responses = operation["responses"]

    assert responses["200"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/WeekPlanResponse"
    }
    assert responses["401"]["description"] == "Authentication required"
    assert responses["403"]["description"] == "Forbidden"
    assert responses["422"]["description"] == "Invalid input"


# GET /planning/week/summary


SUMMARY_URL = "/api/v1/planning/week/summary"

SUMMARY_TOTAL_FIELDS = {
    "week_start",
    "week_end",
    "total_count",
    "planned_count",
    "completed_count",
    "cancelled_count",
    "planned_minutes",
    "completed_minutes",
    "planned_unknown_duration_count",
    "completed_unknown_duration_count",
    "urgent_planned_count",
    "days",
    "unscheduled",
    "priorities",
    "workers",
}

SUMMARY_WORKER_FIELDS = {
    "user_id",
    "display_name",
    "planned_count",
    "completed_count",
    "total_count",
    "cancelled_count",
    "planned_minutes",
    "completed_minutes",
    "planned_unknown_duration_count",
    "completed_unknown_duration_count",
    "urgent_planned_count",
}


def block_week_report_call(monkeypatch):
    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.v1.routers.planning.get_week_report", unexpected_service_call)


def get_summary(api_client, year, week):
    return api_client.get(SUMMARY_URL, params={"year": year, "week": week})


def count_status(visits, status_value):
    count = 0

    for visit in visits:
        if visit["status"] == status_value:
            count += 1

    return count


def set_display_name(cursor, user_id, display_name):
    cursor.execute("UPDATE users SET display_name = %s WHERE id = %s", (display_name, user_id))


def insert_mixed_week(cursor, worker_id):
    # Week 2026-W50, 2026-12-07 to 2026-12-13. Returns the expected values
    # of the rows that are not cancelled, as the ids of each group.
    ids = {}
    ids["planned_urgent"] = insert_visit_row(
        cursor, worker_id, planned_week=date(2026, 12, 7), planned_date=date(2026, 12, 8),
        priority=1, planned_duration_minutes=60,
    )
    ids["planned_unknown"] = insert_visit_row(
        cursor, worker_id, planned_week=date(2026, 12, 7), planned_date=date(2026, 12, 8),
        priority=2,
    )
    ids["planned_low"] = insert_visit_row(
        cursor, worker_id, planned_week=date(2026, 12, 7), planned_date=date(2026, 12, 10),
        priority=3, planned_duration_minutes=30,
    )
    ids["planned_unscheduled"] = insert_visit_row(
        cursor, worker_id, planned_week=date(2026, 12, 7), priority=2,
        planned_duration_minutes=45,
    )
    # The planned duration (120) is never used for the completed minutes.
    ids["completed_known"] = insert_visit_row(
        cursor, worker_id, status_value="completed", planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 9), completed_date=date(2026, 12, 9),
        priority=2, planned_duration_minutes=120, duration_minutes=90,
    )
    ids["completed_unknown"] = insert_visit_row(
        cursor, worker_id, status_value="completed", planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 11), completed_date=date(2026, 12, 11),
        priority=2, planned_duration_minutes=50,
    )
    ids["cancelled_urgent"] = insert_visit_row(
        cursor, worker_id, status_value="cancelled", planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8), priority=1, planned_duration_minutes=200,
    )
    ids["cancelled_unscheduled"] = insert_visit_row(
        cursor, worker_id, status_value="cancelled", planned_week=date(2026, 12, 7),
        priority=3,
    )
    return ids


def test_summary_response_field_sets(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    insert_mixed_week(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        response = get_summary(api_client, 2026, 50)

    assert response.status_code == status.HTTP_200_OK

    body = response.json()

    assert set(body) == SUMMARY_TOTAL_FIELDS
    assert len(body["days"]) == 7

    for day in body["days"]:
        assert set(day) == {"date", "planned_count", "completed_count", "total_count"}

    assert set(body["unscheduled"]) == {"planned_count", "completed_count", "total_count"}
    assert len(body["priorities"]) == 3

    for priority_row in body["priorities"]:
        assert set(priority_row) == {"priority", "planned_count", "completed_count", "total_count"}

    assert len(body["workers"]) == 1
    assert set(body["workers"][0]) == SUMMARY_WORKER_FIELDS

    # Client names, service names and contact data never appear.
    assert "Client" not in response.text
    assert "Test service" not in response.text
    assert "email" not in response.text


def test_summary_mixed_statuses_counts_and_minutes(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    insert_mixed_week(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        response = get_summary(api_client, 2026, 50)

    body = response.json()

    assert response.status_code == status.HTTP_200_OK
    assert body["week_start"] == "2026-12-07"
    assert body["week_end"] == "2026-12-13"

    # Cancelled visits are left out of the totals and counted apart.
    assert body["planned_count"] == 4
    assert body["completed_count"] == 2
    assert body["total_count"] == 6
    assert body["cancelled_count"] == 2

    # Known durations only: planned 60 + 30 + 45, completed 90.
    assert body["planned_minutes"] == 135
    assert body["completed_minutes"] == 90
    assert body["planned_unknown_duration_count"] == 1
    assert body["completed_unknown_duration_count"] == 1
    assert body["urgent_planned_count"] == 1

    days = body["days"]
    expected_dates = [
        "2026-12-07", "2026-12-08", "2026-12-09", "2026-12-10",
        "2026-12-11", "2026-12-12", "2026-12-13",
    ]
    expected_planned = [0, 2, 0, 1, 0, 0, 0]
    expected_completed = [0, 0, 1, 0, 1, 0, 0]

    for index in range(7):
        assert days[index]["date"] == expected_dates[index]
        assert days[index]["planned_count"] == expected_planned[index]
        assert days[index]["completed_count"] == expected_completed[index]
        assert days[index]["total_count"] == expected_planned[index] + expected_completed[index]

    assert body["unscheduled"] == {"planned_count": 1, "completed_count": 0, "total_count": 1}

    priorities = body["priorities"]

    assert priorities[0] == {"priority": 1, "planned_count": 1, "completed_count": 0, "total_count": 1}
    assert priorities[1] == {"priority": 2, "planned_count": 2, "completed_count": 2, "total_count": 4}
    assert priorities[2] == {"priority": 3, "planned_count": 1, "completed_count": 0, "total_count": 1}

    worker = body["workers"][0]

    assert worker["user_id"] == user_ids["worker"]
    assert worker["total_count"] == 6
    assert worker["cancelled_count"] == 2
    assert worker["planned_minutes"] == 135
    assert worker["completed_minutes"] == 90


def test_summary_is_consistent_with_week_plan(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    insert_mixed_week(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        summary = get_summary(api_client, 2026, 50).json()
        plan = get_week(api_client, 2026, 50).json()

    all_plan_visits = visit_ids_of(plan["unscheduled"])

    for day in plan["days"]:
        all_plan_visits = all_plan_visits + visit_ids_of(day["visits"])

    assert summary["total_count"] == len(all_plan_visits)
    assert summary["unscheduled"]["total_count"] == len(plan["unscheduled"])
    assert summary["unscheduled"]["planned_count"] == count_status(plan["unscheduled"], "planned")
    assert summary["unscheduled"]["completed_count"] == count_status(plan["unscheduled"], "completed")

    for index in range(7):
        day_visits = plan["days"][index]["visits"]
        day_summary = summary["days"][index]

        assert day_summary["date"] == plan["days"][index]["date"]
        assert day_summary["planned_count"] == count_status(day_visits, "planned")
        assert day_summary["completed_count"] == count_status(day_visits, "completed")
        assert day_summary["total_count"] == len(day_visits)


def test_summary_empty_week_is_all_zero(
    api_client, as_user, planning_api_database, user_ids
):
    with as_user(user_ids["worker"]):
        response = get_summary(api_client, 2030, 20)

    assert response.status_code == status.HTTP_200_OK

    body = response.json()

    assert body["week_start"] == "2030-05-13"
    assert body["week_end"] == "2030-05-19"

    for key in [
        "total_count", "planned_count", "completed_count", "cancelled_count",
        "planned_minutes", "completed_minutes", "planned_unknown_duration_count",
        "completed_unknown_duration_count", "urgent_planned_count",
    ]:
        assert body[key] == 0

    assert len(body["days"]) == 7

    for day in body["days"]:
        assert day["planned_count"] == 0
        assert day["completed_count"] == 0
        assert day["total_count"] == 0

    assert body["unscheduled"] == {"planned_count": 0, "completed_count": 0, "total_count": 0}
    priority_values = []

    for row in body["priorities"]:
        priority_values.append(row["priority"])
        assert row["total_count"] == 0

    assert priority_values == [1, 2, 3]

    assert body["workers"] == []


def test_summary_week_boundaries_2026_week_53(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    worker_id = user_ids["worker"]
    # In week 53: a planned visit and a visit completed on 2027-01-03.
    insert_visit_row(
        migrated_cursor, worker_id, planned_week=date(2026, 12, 28), planned_date=date(2026, 12, 29),
    )
    insert_visit_row(
        migrated_cursor, worker_id, status_value="completed", planned_week=date(2026, 11, 30),
        completed_date=date(2027, 1, 3), duration_minutes=40,
    )
    # Outside: week 52 and 2027 week 1.
    insert_visit_row(
        migrated_cursor, worker_id, planned_week=date(2026, 12, 21), planned_date=date(2026, 12, 22),
    )
    insert_visit_row(
        migrated_cursor, worker_id, planned_week=date(2027, 1, 4), planned_date=date(2027, 1, 5),
    )

    with as_user(worker_id):
        week_53 = get_summary(api_client, 2026, 53).json()
        week_52 = get_summary(api_client, 2026, 52).json()

    assert week_53["week_start"] == "2026-12-28"
    assert week_53["week_end"] == "2027-01-03"
    assert week_53["planned_count"] == 1
    assert week_53["completed_count"] == 1
    assert week_53["total_count"] == 2
    assert week_53["completed_minutes"] == 40
    assert week_53["days"][1]["planned_count"] == 1
    assert week_53["days"][6]["completed_count"] == 1

    assert week_52["planned_count"] == 1
    assert week_52["completed_count"] == 0
    assert week_52["total_count"] == 1


def test_summary_counts_completed_visit_in_completion_week(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    worker_id = user_ids["worker"]
    insert_visit_row(
        migrated_cursor, worker_id, status_value="completed", planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 1), completed_date=date(2026, 12, 9), duration_minutes=60,
    )
    insert_visit_row(
        migrated_cursor, worker_id, status_value="cancelled", planned_week=date(2026, 11, 30),
    )

    with as_user(worker_id):
        planned_week = get_summary(api_client, 2026, 49).json()
        completion_week = get_summary(api_client, 2026, 50).json()

    assert planned_week["total_count"] == 0
    assert planned_week["cancelled_count"] == 1
    assert completion_week["completed_count"] == 1
    assert completion_week["completed_minutes"] == 60
    assert completion_week["cancelled_count"] == 0
    assert completion_week["days"][2]["completed_count"] == 1


def test_summary_old_started_at_rows_use_helsinki_day(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    # 2024 week 13 starts on Monday 2024-03-25 and has 167 hours, because
    # Helsinki changes to summer time on 2024-03-31 at 01:00 UTC.
    worker_id = user_ids["worker"]
    insert_visit_row(
        migrated_cursor, worker_id, status_value="completed",
        started_at=datetime(2024, 3, 24, 22, 30), duration_minutes=30,
    )
    insert_visit_row(
        migrated_cursor, worker_id, status_value="completed",
        started_at=datetime(2024, 3, 24, 21, 59), duration_minutes=10,
    )
    insert_visit_row(
        migrated_cursor, worker_id, status_value="completed",
        started_at=datetime(2024, 3, 31, 20, 59), duration_minutes=45,
    )
    insert_visit_row(
        migrated_cursor, worker_id, status_value="completed",
        started_at=datetime(2024, 3, 31, 21, 0), duration_minutes=20,
    )

    with as_user(worker_id):
        week_13 = get_summary(api_client, 2024, 13).json()
        week_12 = get_summary(api_client, 2024, 12).json()
        week_14 = get_summary(api_client, 2024, 14).json()

    assert week_13["completed_count"] == 2
    assert week_13["completed_minutes"] == 75
    assert week_13["days"][0]["completed_count"] == 1
    assert week_13["days"][6]["completed_count"] == 1

    assert week_12["completed_count"] == 1
    assert week_12["days"][6]["completed_count"] == 1

    assert week_14["completed_count"] == 1
    assert week_14["days"][0]["completed_count"] == 1


def test_summary_worker_sees_only_own_and_user_id_cannot_widen(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    insert_mixed_week(migrated_cursor, user_ids["worker"])
    insert_visit_row(
        migrated_cursor, user_ids["other_worker"], planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8), planned_duration_minutes=999,
    )

    with as_user(user_ids["worker"]):
        own = get_summary(api_client, 2026, 50).json()
        widened = api_client.get(
            SUMMARY_URL,
            params={
                "year": 2026,
                "week": 50,
                "user_id": user_ids["other_worker"],
                "actor_user_id": user_ids["admin"],
                "role": "admin",
            },
        ).json()

    assert own["total_count"] == 6
    assert own["planned_minutes"] == 135
    assert len(own["workers"]) == 1
    assert own["workers"][0]["user_id"] == user_ids["worker"]
    assert widened == own


def test_summary_admin_workers_sum_to_totals_and_are_sorted(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    set_display_name(migrated_cursor, user_ids["worker"], "Zulu Name")
    set_display_name(migrated_cursor, user_ids["other_worker"], "Alpha Name")
    insert_mixed_week(migrated_cursor, user_ids["worker"])
    insert_visit_row(
        migrated_cursor, user_ids["other_worker"], planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8), planned_duration_minutes=25,
    )
    insert_visit_row(
        migrated_cursor, user_ids["other_worker"], status_value="cancelled",
        planned_week=date(2026, 12, 7), planned_date=date(2026, 12, 8),
    )

    with as_user(user_ids["admin"]):
        response = get_summary(api_client, 2026, 50)

    assert response.status_code == status.HTTP_200_OK

    body = response.json()
    workers = body["workers"]

    assert workers[0]["display_name"] == "Alpha Name"
    assert workers[1]["display_name"] == "Zulu Name"
    assert workers[0]["user_id"] == user_ids["other_worker"]
    assert workers[1]["user_id"] == user_ids["worker"]
    assert workers[0]["total_count"] == 1
    assert workers[0]["cancelled_count"] == 1
    assert workers[0]["planned_minutes"] == 25

    total_fields = ["total_count", "planned_count", "completed_count", "cancelled_count",
                    "planned_minutes", "completed_minutes", "urgent_planned_count"]

    for field_name in total_fields:
        worker_sum = 0

        for worker in workers:
            worker_sum += worker[field_name]

        assert worker_sum == body[field_name]

    assert body["total_count"] == 7
    assert body["cancelled_count"] == 3


def test_summary_worker_with_only_cancelled_visits_is_listed(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    set_display_name(migrated_cursor, user_ids["other_worker"], "Only Cancelled")
    insert_visit_row(
        migrated_cursor, user_ids["other_worker"], status_value="cancelled",
        planned_week=date(2026, 12, 7), planned_date=date(2026, 12, 8),
    )

    with as_user(user_ids["admin"]):
        body = get_summary(api_client, 2026, 50).json()

    assert body["total_count"] == 0
    assert body["cancelled_count"] == 1
    assert len(body["workers"]) == 1

    worker = body["workers"][0]

    assert worker["user_id"] == user_ids["other_worker"]
    assert worker["display_name"] == "Only Cancelled"
    assert worker["total_count"] == 0
    assert worker["cancelled_count"] == 1


@pytest.mark.parametrize(
    "params",
    [
        {"year": 2026, "week": 0},
        {"year": 2026, "week": 54},
        {"year": 2026, "week": 200},
        {"year": 2026, "week": -1},
        {"year": 2026, "week": 10**30},
        {"year": 1, "week": 1},
        {"year": 9999, "week": 1},
        {"year": 10**30, "week": 1},
        {"year": 2025, "week": 53},
        {"year": 2026, "week": "abc"},
        {"year": "abc", "week": 1},
        {"week": 1},
        {"year": 2026},
        {},
    ],
    ids=[
        "week_zero", "week_54", "week_200", "week_negative", "week_huge",
        "year_1", "year_9999", "year_huge", "week_53_in_52_week_year",
        "week_text", "year_text", "missing_year", "missing_week", "missing_both",
    ],
)
def test_summary_invalid_parameters_are_rejected(
    api_client, as_user, planning_api_database, user_ids, params
):
    with as_user(user_ids["worker"]):
        response = api_client.get(SUMMARY_URL, params=params)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize("year, week", [(2, 52), (9998, 52)], ids=["year_2", "year_9998"])
def test_summary_edge_years_work(
    api_client, as_user, planning_api_database, user_ids, year, week
):
    with as_user(user_ids["worker"]):
        response = get_summary(api_client, year, week)

    assert response.status_code == status.HTTP_200_OK
    assert len(response.json()["days"]) == 7


def test_summary_unknown_user(
    api_client, as_user, planning_api_database, user_ids
):
    unknown_user_id = max(user_ids.values()) + 1000

    with as_user(unknown_user_id):
        response = get_summary(api_client, 2026, 50)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize(
    "settings",
    [{}, {"CARELOG_ENV": "production"}],
    ids=["no_settings", "not_development"],
)
def test_summary_unauthenticated(api_client, monkeypatch, settings):
    def fixed_settings(path):
        return settings

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", fixed_settings)
    block_week_report_call(monkeypatch)

    response = get_summary(api_client, 2026, 50)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_summary_inactive_user(
    api_client, as_user, planning_api_database, migrated_cursor, role
):
    inactive_id = insert_user(migrated_cursor, f"inactive.planning.summary.{role}@example.com", role, False)

    with as_user(inactive_id):
        response = get_summary(api_client, 2026, 50)

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_summary_errors_do_not_echo_input(
    api_client, as_user, planning_api_database, user_ids
):
    with as_user(user_ids["worker"]):
        response = api_client.get(
            SUMMARY_URL,
            params={"year": "Secretyear", "week": "Secretweek"},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert "Secret" not in response.text


def test_summary_does_not_change_visit_rows(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids
):
    insert_mixed_week(migrated_cursor, user_ids["worker"])
    visits_before = count_visits(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = get_summary(api_client, 2026, 50)

    assert response.status_code == status.HTTP_200_OK
    assert count_visits(migrated_cursor) == visits_before


def test_summary_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    operation = document["paths"][SUMMARY_URL]["get"]
    responses = operation["responses"]

    assert responses["200"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/WeekSummaryResponse"
    }
    assert responses["401"]["description"] == "Authentication required"
    assert responses["403"]["description"] == "Forbidden"
    assert responses["422"]["description"] == "Invalid input"


# GET /planning/overdue


OVERDUE_URL = "/api/v1/planning/overdue"

# Fixed instants. Helsinki is UTC+2 in December, so the Helsinki midnight
# of a day is 22:00 UTC of the day before.
CLOCK_SATURDAY_MORNING = datetime(2026, 12, 5, 8, 0, tzinfo=timezone.utc)
# Saturday 2026-12-05 00:30 Helsinki, but still 2026-12-04 in UTC
CLOCK_HELSINKI_DATE_DIFFERS = datetime(2026, 12, 4, 22, 30, tzinfo=timezone.utc)
# Monday 2026-12-07 00:05 Helsinki, still Sunday 2026-12-06 in UTC
CLOCK_MONDAY_AFTER_MIDNIGHT = datetime(2026, 12, 6, 22, 5, tzinfo=timezone.utc)
# Sunday 2026-12-06 21:00 Helsinki
CLOCK_SUNDAY_EVENING = datetime(2026, 12, 6, 19, 0, tzinfo=timezone.utc)
# Wednesday 2026-12-09 12:00 Helsinki
CLOCK_MIDDAY_WEDNESDAY = datetime(2026, 12, 9, 10, 0, tzinfo=timezone.utc)
# Friday 2027-01-01 00:30 Helsinki, still 2026-12-31 in UTC
CLOCK_YEAR_BOUNDARY = datetime(2026, 12, 31, 22, 30, tzinfo=timezone.utc)


class RealDatetimeMeta(type):
    # The clock is replaced by a subclass of datetime. Its isinstance()
    # check is passed on to the real datetime class.
    def __instancecheck__(cls, instance):
        return isinstance(instance, datetime)


def make_fixed_clock(instant):
    # Returns a datetime class whose now() always gives the same instant.

    class FixedClockDatetime(datetime, metaclass=RealDatetimeMeta):

        @classmethod
        def now(cls, tz=None):
            if tz is None:
                return instant.replace(tzinfo=None)

            return instant.astimezone(tz)

    return FixedClockDatetime


@pytest.fixture
def set_overdue_clock(monkeypatch):

    def apply_clock(instant):
        monkeypatch.setattr("carelog.services.planning.datetime", make_fixed_clock(instant))

    return apply_clock


def block_overdue_service_call(monkeypatch):
    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr(
        "carelog.api.v1.routers.planning.get_overdue_planned_visits",
        unexpected_service_call,
    )


def get_overdue(api_client):
    return api_client.get(OVERDUE_URL)


def visits_by_id(visits):
    found = {}

    for visit in visits:
        found[visit["id"]] = visit

    return found


def test_overdue_visit_field_set_has_only_approved_fields(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids, set_overdue_clock
):
    set_overdue_clock(CLOCK_MIDDAY_WEDNESDAY)
    insert_visit_row(
        migrated_cursor,
        user_ids["worker"],
        planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 2),
        planned_at=datetime(2026, 12, 2, 6, 0),
        planned_duration_minutes=60,
        description="Late visit",
        price=Decimal("35.50"),
    )

    with as_user(user_ids["worker"]):
        response = get_overdue(api_client)

    assert response.status_code == status.HTTP_200_OK

    body = response.json()

    assert len(body) == 1

    visit = body[0]

    assert set(visit) == EXPECTED_WEEK_VISIT_FIELDS

    for field_name in FORBIDDEN_WEEK_VISIT_FIELDS:
        assert field_name not in visit

    assert visit["client_first_name"] == "Test"
    assert visit["client_last_name"] == "Client"
    assert visit["service_name"] == "Test service"
    assert visit["user_id"] == user_ids["worker"]
    assert visit["worker_display_name"] == "Test User"
    assert visit["price"] == "35.50"


def test_overdue_uses_helsinki_today_not_utc_date(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids, set_overdue_clock
):
    # Helsinki is already Saturday 2026-12-05, UTC is still Friday.
    set_overdue_clock(CLOCK_HELSINKI_DATE_DIFFERS)
    late_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 4),
    )
    insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 5),
    )
    insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 6),
    )

    with as_user(user_ids["worker"]):
        response = get_overdue(api_client)

    assert response.status_code == status.HTTP_200_OK
    assert visit_ids_of(response.json()) == [late_id]


def test_overdue_late_day_is_listed_and_future_day_is_not(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids, set_overdue_clock
):
    set_overdue_clock(CLOCK_MIDDAY_WEDNESDAY)
    late_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 2),
    )
    insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 10),
    )

    with as_user(user_ids["worker"]):
        response = get_overdue(api_client)

    assert response.status_code == status.HTTP_200_OK
    assert visit_ids_of(response.json()) == [late_id]


def test_overdue_visit_earlier_today_is_not_late(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids, set_overdue_clock
):
    # The clock is 10:00 in Helsinki. Visits at 08:00 and 09:30 are earlier
    # today, so they are not late. Times of day are not compared.
    set_overdue_clock(CLOCK_SATURDAY_MORNING)
    insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 5), planned_at=datetime(2026, 12, 5, 6, 0),
    )
    insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 5), planned_at=datetime(2026, 12, 5, 7, 30),
    )
    late_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 4),
    )

    with as_user(user_ids["worker"]):
        response = get_overdue(api_client)

    assert response.status_code == status.HTTP_200_OK
    assert visit_ids_of(response.json()) == [late_id]


def test_overdue_old_planned_at_uses_helsinki_day(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids, set_overdue_clock
):
    set_overdue_clock(CLOCK_SATURDAY_MORNING)
    # Stored in UTC. 21:59 UTC is 23:59 Friday in Helsinki, so it is late.
    # 22:00 UTC and 22:30 UTC are already Saturday in Helsinki, so they are not.
    late_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_at=datetime(2026, 12, 4, 21, 59),
    )
    insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_at=datetime(2026, 12, 4, 22, 0),
    )
    insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_at=datetime(2026, 12, 4, 22, 30),
    )

    with as_user(user_ids["worker"]):
        response = get_overdue(api_client)

    assert response.status_code == status.HTTP_200_OK
    assert visit_ids_of(response.json()) == [late_id]


def test_overdue_week_only_plan_is_late_after_monday_just_after_midnight(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids, set_overdue_clock
):
    # Helsinki is Monday 00:05, so the week of 2026-11-30 has ended. In UTC
    # it is still Sunday, so a UTC clock would not show this week as late.
    set_overdue_clock(CLOCK_MONDAY_AFTER_MIDNIGHT)
    earlier_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 23),
    )
    late_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
    )
    insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 12, 7),
    )

    with as_user(user_ids["worker"]):
        response = get_overdue(api_client)

    assert response.status_code == status.HTTP_200_OK
    assert visit_ids_of(response.json()) == [earlier_id, late_id]


def test_overdue_week_only_plan_is_not_late_on_sunday_evening(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids, set_overdue_clock
):
    # Sunday 21:00 in Helsinki: the Sunday of the week of 2026-11-30 has not
    # passed yet. The week of 2026-11-23 has passed, so it is late.
    set_overdue_clock(CLOCK_SUNDAY_EVENING)
    earlier_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 23),
    )
    insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
    )

    with as_user(user_ids["worker"]):
        response = get_overdue(api_client)

    assert response.status_code == status.HTTP_200_OK
    assert visit_ids_of(response.json()) == [earlier_id]


def test_overdue_exact_day_wins_over_week(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids, set_overdue_clock
):
    set_overdue_clock(CLOCK_MIDDAY_WEDNESDAY)
    # Week passed, but the day is in the future: not late.
    insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 10),
    )
    # Week is the current one, but the day has passed: late.
    current_week_day_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8),
    )
    # Week is the current one with no day: not late yet.
    insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 12, 7),
    )
    # Week and day have passed: late.
    past_day_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 2),
    )

    with as_user(user_ids["worker"]):
        response = get_overdue(api_client)

    assert response.status_code == status.HTTP_200_OK
    assert visit_ids_of(response.json()) == [past_day_id, current_week_day_id]


def test_overdue_year_boundary_in_helsinki(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids, set_overdue_clock
):
    # Helsinki is 2027-01-01 00:30, UTC is still 2026-12-31.
    set_overdue_clock(CLOCK_YEAR_BOUNDARY)
    # Week of 2026-12-21 ended on 2026-12-27: late.
    late_week_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 12, 21),
    )
    # Day 2026-12-31 has passed: late.
    late_day_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 12, 28),
        planned_date=date(2026, 12, 31),
    )
    # Week of 2026-12-28 ends on 2027-01-03: not late.
    insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 12, 28),
    )
    # 22:30 UTC on 2026-12-31 is already 2027-01-01 in Helsinki: not late.
    insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 12, 28),
        planned_at=datetime(2026, 12, 31, 22, 30),
    )
    # Today in Helsinki: not late.
    insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 12, 28),
        planned_date=date(2027, 1, 1),
    )

    with as_user(user_ids["worker"]):
        response = get_overdue(api_client)

    assert response.status_code == status.HTTP_200_OK
    assert visit_ids_of(response.json()) == [late_week_id, late_day_id]


def test_overdue_excludes_completed_and_cancelled(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids, set_overdue_clock
):
    set_overdue_clock(CLOCK_MIDDAY_WEDNESDAY)
    planned_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 2),
    )
    insert_visit_row(
        migrated_cursor, user_ids["worker"], status_value="completed",
        planned_week=date(2026, 11, 30), planned_date=date(2026, 12, 2),
        completed_date=date(2026, 12, 2),
    )
    insert_visit_row(
        migrated_cursor, user_ids["worker"], status_value="cancelled",
        planned_week=date(2026, 11, 23),
    )

    with as_user(user_ids["worker"]):
        response = get_overdue(api_client)

    assert response.status_code == status.HTTP_200_OK

    body = response.json()

    assert visit_ids_of(body) == [planned_id]
    assert body[0]["status"] == "planned"


def test_overdue_order_is_week_day_time_priority_and_id(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids, set_overdue_clock
):
    # Helsinki is Monday 2026-12-07 00:05. All these visits are late.
    set_overdue_clock(CLOCK_MONDAY_AFTER_MIDNIGHT)
    week_only_earlier_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 23), priority=2,
    )
    week_only_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30), priority=1,
    )
    day_only_week_start_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 11, 30), priority=2,
    )
    day_only_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 1), priority=3,
    )
    timed_urgent_first_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 1), planned_at=datetime(2026, 12, 1, 6, 0), priority=1,
    )
    timed_urgent_second_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 1), planned_at=datetime(2026, 12, 1, 6, 0), priority=1,
    )
    timed_normal_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 1), planned_at=datetime(2026, 12, 1, 6, 0), priority=2,
    )

    with as_user(user_ids["worker"]):
        response = get_overdue(api_client)

    assert response.status_code == status.HTTP_200_OK
    assert visit_ids_of(response.json()) == [
        week_only_earlier_id,
        week_only_id,
        day_only_week_start_id,
        day_only_id,
        timed_urgent_first_id,
        timed_urgent_second_id,
        timed_normal_id,
    ]


def test_overdue_worker_sees_only_own_visits(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids, set_overdue_clock
):
    set_overdue_clock(CLOCK_MIDDAY_WEDNESDAY)
    own_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 2),
    )
    insert_visit_row(
        migrated_cursor, user_ids["other_worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 2),
    )

    with as_user(user_ids["worker"]):
        response = get_overdue(api_client)

    assert response.status_code == status.HTTP_200_OK
    assert visit_ids_of(response.json()) == [own_id]


def test_overdue_admin_sees_all_workers_with_owner_and_display_name(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids, set_overdue_clock
):
    set_overdue_clock(CLOCK_MIDDAY_WEDNESDAY)
    set_display_name(migrated_cursor, user_ids["worker"], "Worker Name")
    worker_visit_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 2),
    )
    other_visit_id = insert_visit_row(
        migrated_cursor, user_ids["other_worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 2),
    )

    with as_user(user_ids["admin"]):
        response = get_overdue(api_client)

    assert response.status_code == status.HTTP_200_OK

    found = visits_by_id(response.json())

    assert set(found) == {worker_visit_id, other_visit_id}
    assert found[worker_visit_id]["user_id"] == user_ids["worker"]
    assert found[worker_visit_id]["worker_display_name"] == "Worker Name"
    assert found[other_visit_id]["user_id"] == user_ids["other_worker"]
    assert found[other_visit_id]["worker_display_name"] == "Test User"


def test_overdue_query_parameters_cannot_widen_worker_access(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids, set_overdue_clock
):
    set_overdue_clock(CLOCK_MIDDAY_WEDNESDAY)
    own_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 2),
    )
    insert_visit_row(
        migrated_cursor, user_ids["other_worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 2),
    )
    admin_id = user_ids["admin"]
    other_worker_id = user_ids["other_worker"]

    # The endpoint does not read these parameters, so the worker still gets
    # only their own visit.
    query_parameter_sets = [
        {"user_id": other_worker_id},
        {"actor_user_id": admin_id, "role": "admin"},
        {"user_id": "not-a-number"},
    ]

    for params in query_parameter_sets:
        with as_user(user_ids["worker"]):
            response = api_client.get(OVERDUE_URL, params=params)

        assert response.status_code == status.HTTP_200_OK
        assert visit_ids_of(response.json()) == [own_id]


def test_overdue_empty_list_is_returned_with_200(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids, set_overdue_clock
):
    set_overdue_clock(CLOCK_MIDDAY_WEDNESDAY)
    # Another worker has an overdue visit. The worker has none, so the worker
    # gets an empty list. The admin sees every worker's visits.
    other_visit_id = insert_visit_row(
        migrated_cursor, user_ids["other_worker"], planned_week=date(2026, 11, 30),
    )

    with as_user(user_ids["worker"]):
        worker_response = get_overdue(api_client)

    with as_user(user_ids["admin"]):
        admin_response = get_overdue(api_client)

    assert worker_response.status_code == status.HTTP_200_OK
    assert worker_response.json() == []

    assert admin_response.status_code == status.HTTP_200_OK
    assert visit_ids_of(admin_response.json()) == [other_visit_id]


def test_overdue_empty_database_returns_empty_list_for_admin(
    api_client, as_user, planning_api_database, user_ids, set_overdue_clock
):
    set_overdue_clock(CLOCK_MIDDAY_WEDNESDAY)

    with as_user(user_ids["admin"]):
        response = get_overdue(api_client)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == []


def test_overdue_week_only_plan_in_last_calendar_week_does_not_fail(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids, set_overdue_clock
):
    # The week of 9999-12-27 is in the future. Adding days to it would
    # overflow, so the difference is used instead.
    set_overdue_clock(CLOCK_MONDAY_AFTER_MIDNIGHT)
    overdue_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 2),
    )
    insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(9999, 12, 27),
    )

    with as_user(user_ids["worker"]):
        response = get_overdue(api_client)

    assert response.status_code == status.HTTP_200_OK
    assert visit_ids_of(response.json()) == [overdue_id]


def test_overdue_does_not_change_visit_rows(
    api_client, as_user, planning_api_database, migrated_cursor, user_ids, set_overdue_clock
):
    set_overdue_clock(CLOCK_MIDDAY_WEDNESDAY)
    insert_visit_row(
        migrated_cursor, user_ids["worker"], planned_week=date(2026, 11, 30),
        planned_date=date(2026, 12, 2),
    )
    visits_before = count_visits(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = get_overdue(api_client)

    assert response.status_code == status.HTTP_200_OK
    assert count_visits(migrated_cursor) == visits_before


def test_overdue_unknown_user(
    api_client, as_user, planning_api_database, user_ids
):
    unknown_user_id = max(user_ids.values()) + 1000

    with as_user(unknown_user_id):
        response = get_overdue(api_client)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize(
    "settings",
    [{}, {"CARELOG_ENV": "production"}],
    ids=["no_settings", "not_development"],
)
def test_overdue_unauthenticated(api_client, monkeypatch, settings):
    def fixed_settings(path):
        return settings

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", fixed_settings)
    block_overdue_service_call(monkeypatch)

    response = get_overdue(api_client)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_overdue_inactive_user(
    api_client, as_user, planning_api_database, migrated_cursor, role
):
    inactive_id = insert_user(migrated_cursor, f"inactive.planning.overdue.{role}@example.com", role, False)

    with as_user(inactive_id):
        response = get_overdue(api_client)

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_overdue_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    operation = document["paths"][OVERDUE_URL]["get"]
    responses = operation["responses"]

    schema = responses["200"]["content"]["application/json"]["schema"]

    assert schema["type"] == "array"
    assert schema["items"] == {"$ref": "#/components/schemas/PlanningVisitResponse"}
    assert responses["401"]["description"] == "Authentication required"
    assert responses["403"]["description"] == "Forbidden"
