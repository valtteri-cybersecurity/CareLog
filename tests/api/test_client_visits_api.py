from datetime import date, datetime

import pytest

from fastapi import status

from tests.postgres_helpers import insert_client, insert_service, insert_user


CLIENT_VISITS_PREFIX = "/api/v1/clients"

# Default creation time of the test rows. Ordering tests set their own.
DEFAULT_CREATED_AT = datetime(2026, 11, 1, 9, 0)

EXPECTED_CLIENT_VISIT_FIELDS = {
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
}

FORBIDDEN_CLIENT_VISIT_FIELDS = [
    "client_first_name",
    "client_last_name",
    "service_name",
    "worker_display_name",
    "user_id",
    "created_by_user_id",
    "updated_by_user_id",
    "created_at",
    "updated_at",
    "phone",
    "email",
    "address",
]


@pytest.fixture
def client_visits_database(migrated_cursor, connect_to_test_postgres, monkeypatch):
    database = migrated_cursor.connection.info.dbname

    def get_test_connection():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr("carelog.services.visits.get_postgres_connection", get_test_connection)


def block_client_visits_call(monkeypatch):
    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.v1.routers.visits.get_client_visits", unexpected_service_call)


def client_visits_url(client_id):
    return f"{CLIENT_VISITS_PREFIX}/{client_id}/visits"


def get_client_visits(api_client, client_id, params=None):
    return api_client.get(client_visits_url(client_id), params=params)


def list_ids(visits):
    ids = []

    for visit in visits:
        ids.append(visit["id"])

    return ids


def insert_visit_row(
    cursor,
    owner_id,
    client_id,
    status_value="planned",
    planned_week=None,
    planned_date=None,
    planned_at=None,
    started_at=None,
    completed_date=None,
    created_at=DEFAULT_CREATED_AT,
    priority=2,
):
    # Writes a visit row directly. Times are stored in UTC, as the database does.
    service_id = insert_service(cursor, owner_id)

    cursor.execute(
        """
        INSERT INTO visits (
            client_id, service_id, status, priority, planned_week, planned_date,
            planned_at, completed_date, started_at, created_at,
            user_id, created_by_user_id
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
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
            completed_date,
            started_at,
            created_at,
            owner_id,
            owner_id,
        ),
    )

    return cursor.fetchone()[0]


def count_visits(cursor):
    cursor.execute("SELECT COUNT(*) FROM visits")
    return cursor.fetchone()[0]


def build_filter_dataset(cursor, worker_id, client_id):
    # Rows of one client, used by the status and date filter tests.
    # The week of 2026-12-07 is Monday to Sunday 2026-12-13.
    ids = {}

    # Planned with an exact day.
    ids["planned_day"] = insert_visit_row(
        cursor, worker_id, client_id, planned_week=date(2026, 12, 7), planned_date=date(2026, 12, 7),
    )
    # Old row with only planned_at: 22:30 UTC is 00:30 on 2026-12-07 in Helsinki.
    ids["planned_at_next_day"] = insert_visit_row(
        cursor, worker_id, client_id, planned_week=date(2026, 12, 7),
        planned_at=datetime(2026, 12, 6, 22, 30),
    )
    # Old row with only planned_at: 21:59 UTC is 23:59 on 2026-12-06 in Helsinki.
    ids["planned_at_previous_day"] = insert_visit_row(
        cursor, worker_id, client_id, planned_week=date(2026, 11, 30),
        planned_at=datetime(2026, 12, 6, 21, 59),
    )
    # Planned only for the week of 2026-12-07.
    ids["week_only"] = insert_visit_row(
        cursor, worker_id, client_id, planned_week=date(2026, 12, 7),
    )
    # Completed on 2026-12-09.
    ids["completed_day"] = insert_visit_row(
        cursor, worker_id, client_id, status_value="completed", planned_week=date(2026, 12, 7),
        completed_date=date(2026, 12, 9),
    )
    # Completed with only started_at: 22:30 UTC on 12-08 is 00:30 on 12-09 in Helsinki.
    ids["completed_started"] = insert_visit_row(
        cursor, worker_id, client_id, status_value="completed", planned_week=date(2026, 12, 7),
        started_at=datetime(2026, 12, 8, 22, 30),
    )
    # Cancelled, planned for 2026-12-15.
    ids["cancelled"] = insert_visit_row(
        cursor, worker_id, client_id, status_value="cancelled", planned_week=date(2026, 12, 14),
        planned_date=date(2026, 12, 15),
    )
    # Completed without any day.
    ids["completed_no_day"] = insert_visit_row(
        cursor, worker_id, client_id, status_value="completed", planned_week=date(2026, 12, 7),
    )
    # Planned without week, day or time.
    ids["no_schedule"] = insert_visit_row(cursor, worker_id, client_id)

    return ids


# GET /clients/{client_id}/visits: response shape and access


def test_client_visits_response_has_only_approved_fields(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    insert_visit_row(
        migrated_cursor, user_ids["worker"], client_id,
        planned_week=date(2026, 12, 7), planned_date=date(2026, 12, 8),
    )
    insert_visit_row(
        migrated_cursor, user_ids["worker"], client_id, status_value="completed",
        planned_week=date(2026, 12, 7), completed_date=date(2026, 12, 9),
    )

    with as_user(user_ids["worker"]):
        response = get_client_visits(api_client, client_id)

    assert response.status_code == status.HTTP_200_OK

    body = response.json()

    assert len(body) == 2

    for visit in body:
        assert set(visit) == EXPECTED_CLIENT_VISIT_FIELDS

        for field_name in FORBIDDEN_CLIENT_VISIT_FIELDS:
            assert field_name not in visit


def test_client_visits_returns_all_statuses(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    ids = build_filter_dataset(migrated_cursor, user_ids["worker"], client_id)

    with as_user(user_ids["worker"]):
        response = get_client_visits(api_client, client_id)

    assert response.status_code == status.HTTP_200_OK

    returned = set(list_ids(response.json()))
    expected = set(ids.values())

    assert returned == expected


def test_worker_sees_only_own_visits_of_shared_client(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    own_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], client_id, planned_week=date(2026, 12, 7),
    )
    insert_visit_row(
        migrated_cursor, user_ids["other_worker"], client_id, planned_week=date(2026, 12, 7),
    )

    with as_user(user_ids["worker"]):
        response = get_client_visits(api_client, client_id)

    assert response.status_code == status.HTTP_200_OK
    assert list_ids(response.json()) == [own_id]


def test_other_active_user_can_read_shared_client_but_only_own_visits(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    insert_visit_row(
        migrated_cursor, user_ids["worker"], client_id, planned_week=date(2026, 12, 7),
    )

    with as_user(user_ids["other_worker"]):
        response = get_client_visits(api_client, client_id)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == []


def test_admin_sees_visits_of_every_worker(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    worker_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], client_id, planned_week=date(2026, 12, 7),
    )
    other_id = insert_visit_row(
        migrated_cursor, user_ids["other_worker"], client_id, planned_week=date(2026, 12, 7),
    )

    with as_user(user_ids["admin"]):
        response = get_client_visits(api_client, client_id)

    assert response.status_code == status.HTTP_200_OK
    assert sorted(list_ids(response.json())) == sorted([worker_id, other_id])


def test_client_visits_query_parameters_cannot_widen_worker_access(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    own_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], client_id, planned_week=date(2026, 12, 7),
    )
    insert_visit_row(
        migrated_cursor, user_ids["other_worker"], client_id, planned_week=date(2026, 12, 7),
    )
    admin_id = user_ids["admin"]
    other_worker_id = user_ids["other_worker"]

    # The endpoint does not read these parameters, so the worker still gets
    # only their own visit.
    query_parameter_sets = [
        {"user_id": other_worker_id},
        {"actor_user_id": admin_id, "role": "admin"},
        {"user_id": other_worker_id, "actor_user_id": admin_id, "role": "admin"},
    ]

    for params in query_parameter_sets:
        with as_user(user_ids["worker"]):
            response = get_client_visits(api_client, client_id, params=params)

        assert response.status_code == status.HTTP_200_OK
        assert list_ids(response.json()) == [own_id]


def test_client_visits_exclude_other_clients(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    other_client_id = insert_client(migrated_cursor, user_ids["worker"])
    own_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], client_id, planned_week=date(2026, 12, 7),
    )
    insert_visit_row(
        migrated_cursor, user_ids["worker"], other_client_id, planned_week=date(2026, 12, 7),
    )

    with as_user(user_ids["admin"]):
        response = get_client_visits(api_client, client_id)

    assert response.status_code == status.HTTP_200_OK
    assert list_ids(response.json()) == [own_id]


def test_unknown_client_returns_empty_list(
    api_client, as_user, client_visits_database, user_ids
):
    with as_user(user_ids["worker"]):
        response = get_client_visits(api_client, 999999)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == []


def test_client_without_visits_returns_empty_list(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["admin"]):
        response = get_client_visits(api_client, client_id)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == []


def test_archived_client_history_is_returned(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    visit_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], client_id, planned_week=date(2026, 12, 7),
    )
    migrated_cursor.execute("UPDATE clients SET archived_at = NOW() WHERE id = %s", (client_id,))

    with as_user(user_ids["worker"]):
        response = get_client_visits(api_client, client_id)

    assert response.status_code == status.HTTP_200_OK
    assert list_ids(response.json()) == [visit_id]


# GET /clients/{client_id}/visits: status filter


@pytest.mark.parametrize("status_value", ["planned", "completed", "cancelled"])
def test_status_filter_returns_only_matching_status(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids, status_value
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    ids = build_filter_dataset(migrated_cursor, user_ids["worker"], client_id)

    with as_user(user_ids["worker"]):
        response = get_client_visits(api_client, client_id, params={"status": status_value})

    assert response.status_code == status.HTTP_200_OK

    body = response.json()

    for visit in body:
        assert visit["status"] == status_value

    if status_value == "planned":
        assert set(list_ids(body)) == {
            ids["planned_day"], ids["planned_at_next_day"], ids["planned_at_previous_day"],
            ids["week_only"], ids["no_schedule"],
        }
    if status_value == "completed":
        assert set(list_ids(body)) == {
            ids["completed_day"], ids["completed_started"], ids["completed_no_day"],
        }
    if status_value == "cancelled":
        assert list_ids(body) == [ids["cancelled"]]


@pytest.mark.parametrize(
    "status_value",
    ["done", "PLANNED", "Completed", "planned,completed", "all"],
    ids=["unknown", "upper_case", "title_case", "list", "all"],
)
def test_invalid_status_filter_is_rejected(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids, status_value
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        response = get_client_visits(api_client, client_id, params={"status": status_value})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


# GET /clients/{client_id}/visits: date filters


def test_date_filter_is_inclusive_on_visit_day(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    ids = build_filter_dataset(migrated_cursor, user_ids["worker"], client_id)

    with as_user(user_ids["worker"]):
        response = get_client_visits(
            api_client, client_id,
            params={"start_date": "2026-12-07", "end_date": "2026-12-07"},
        )

    assert response.status_code == status.HTTP_200_OK
    assert set(list_ids(response.json())) == {
        ids["planned_day"], ids["planned_at_next_day"], ids["week_only"],
    }


def test_date_filter_uses_helsinki_day_of_old_planned_at(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    ids = build_filter_dataset(migrated_cursor, user_ids["worker"], client_id)

    with as_user(user_ids["worker"]):
        previous_day = get_client_visits(
            api_client, client_id, params={"start_date": "2026-12-06", "end_date": "2026-12-06"},
        )
        next_day = get_client_visits(
            api_client, client_id, params={"start_date": "2026-12-08", "end_date": "2026-12-08"},
        )

    assert previous_day.status_code == status.HTTP_200_OK
    assert list_ids(previous_day.json()) == [ids["planned_at_previous_day"]]
    # Only the week-only visit matches, because its week contains 2026-12-08.
    assert next_day.status_code == status.HTTP_200_OK
    assert list_ids(next_day.json()) == [ids["week_only"]]


def test_date_filter_uses_helsinki_day_of_started_at(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    ids = build_filter_dataset(migrated_cursor, user_ids["worker"], client_id)

    with as_user(user_ids["worker"]):
        response = get_client_visits(
            api_client, client_id,
            params={"start_date": "2026-12-09", "end_date": "2026-12-09", "status": "completed"},
        )

    assert response.status_code == status.HTTP_200_OK
    assert set(list_ids(response.json())) == {ids["completed_day"], ids["completed_started"]}


def test_week_only_visit_matches_when_any_day_of_week_is_in_range(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    ids = build_filter_dataset(migrated_cursor, user_ids["worker"], client_id)

    with as_user(user_ids["worker"]):
        sunday_only = get_client_visits(
            api_client, client_id,
            params={"start_date": "2026-12-13", "end_date": "2026-12-13", "status": "planned"},
        )
        after_week = get_client_visits(
            api_client, client_id,
            params={"start_date": "2026-12-14", "end_date": "2026-12-20", "status": "planned"},
        )

    assert sunday_only.status_code == status.HTTP_200_OK
    assert list_ids(sunday_only.json()) == [ids["week_only"]]
    assert after_week.status_code == status.HTTP_200_OK
    assert list_ids(after_week.json()) == []


def test_cancelled_visit_uses_planned_date_in_range(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    ids = build_filter_dataset(migrated_cursor, user_ids["worker"], client_id)

    with as_user(user_ids["worker"]):
        response = get_client_visits(
            api_client, client_id,
            params={"start_date": "2026-12-14", "end_date": "2026-12-20"},
        )

    assert response.status_code == status.HTTP_200_OK
    assert set(list_ids(response.json())) == {ids["cancelled"]}


def test_rows_without_day_or_week_are_excluded_only_with_date_filter(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    ids = build_filter_dataset(migrated_cursor, user_ids["worker"], client_id)

    with as_user(user_ids["worker"]):
        without_filter = get_client_visits(api_client, client_id)
        with_filter = get_client_visits(
            api_client, client_id,
            params={"start_date": "0001-01-01", "end_date": "9999-12-31"},
        )

    assert ids["no_schedule"] in list_ids(without_filter.json())
    assert ids["completed_no_day"] in list_ids(without_filter.json())

    assert with_filter.status_code == status.HTTP_200_OK
    assert ids["no_schedule"] not in list_ids(with_filter.json())
    assert ids["completed_no_day"] not in list_ids(with_filter.json())


def test_start_date_only_and_end_date_only_filters(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    ids = build_filter_dataset(migrated_cursor, user_ids["worker"], client_id)

    with as_user(user_ids["worker"]):
        from_start = get_client_visits(api_client, client_id, params={"start_date": "2026-12-10"})
        until_end = get_client_visits(api_client, client_id, params={"end_date": "2026-12-06"})

    assert from_start.status_code == status.HTTP_200_OK
    assert set(list_ids(from_start.json())) == {ids["week_only"], ids["cancelled"]}
    assert until_end.status_code == status.HTTP_200_OK
    assert list_ids(until_end.json()) == [ids["planned_at_previous_day"]]


def test_start_after_end_is_rejected(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        response = get_client_visits(
            api_client, client_id,
            params={"start_date": "2026-12-10", "end_date": "2026-12-09"},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize(
    "params",
    [
        {"start_date": "2026-02-30"},
        {"end_date": "2026/12/07"},
        {"start_date": "07.12.2026"},
        {"start_date": "abc"},
        {"end_date": "abc"},
    ],
    ids=["impossible_day", "slashes", "day_first", "text_start", "text_end"],
)
def test_malformed_date_filter_is_rejected(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids, params
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        response = get_client_visits(api_client, client_id, params=params)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


def test_week_across_year_change_is_matched_by_iso_week(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    # The week of 2026-12-28 ends on Sunday 2027-01-03.
    year_week_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], client_id, planned_week=date(2026, 12, 28),
    )

    with as_user(user_ids["worker"]):
        inside = get_client_visits(
            api_client, client_id,
            params={"start_date": "2027-01-02", "end_date": "2027-01-02"},
        )
        outside = get_client_visits(
            api_client, client_id,
            params={"start_date": "2027-01-04", "end_date": "2027-01-10"},
        )

    assert inside.status_code == status.HTTP_200_OK
    assert list_ids(inside.json()) == [year_week_id]
    assert outside.status_code == status.HTTP_200_OK
    assert outside.json() == []


def test_dst_day_boundary_for_filter_and_order(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    # Helsinki changes to summer time on 2026-03-29 at 01:00 UTC.
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    # 22:30 UTC on 03-28 is 00:30 on 03-29 in Helsinki, before the change.
    before_change_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], client_id, planned_week=date(2026, 3, 23),
        planned_at=datetime(2026, 3, 28, 22, 30),
    )
    # 21:30 UTC on 03-28 is 23:30 on 03-28 in Helsinki.
    previous_day_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], client_id, planned_week=date(2026, 3, 23),
        planned_at=datetime(2026, 3, 28, 21, 30),
    )
    # 00:30 UTC on 03-29 is 03:30 on 03-29 in Helsinki, after the change.
    after_change_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], client_id, planned_week=date(2026, 3, 23),
        planned_at=datetime(2026, 3, 29, 0, 30),
    )

    with as_user(user_ids["worker"]):
        day_filter = get_client_visits(
            api_client, client_id,
            params={"start_date": "2026-03-29", "end_date": "2026-03-29"},
        )
        full = get_client_visits(api_client, client_id)

    assert day_filter.status_code == status.HTTP_200_OK
    assert set(list_ids(day_filter.json())) == {before_change_id, after_change_id}
    assert full.status_code == status.HTTP_200_OK
    assert list_ids(full.json()) == [after_change_id, before_change_id, previous_day_id]


def test_full_calendar_range_and_week_9999_do_not_fail(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    first_day_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], client_id, planned_week=date(1, 1, 1),
        planned_date=date(1, 1, 1),
    )
    last_week_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], client_id, planned_week=date(9999, 12, 27),
    )

    with as_user(user_ids["worker"]):
        full_range = get_client_visits(
            api_client, client_id,
            params={"start_date": "0001-01-01", "end_date": "9999-12-31"},
        )
        last_week = get_client_visits(
            api_client, client_id,
            params={"start_date": "9999-12-27", "end_date": "9999-12-31"},
        )
        unfiltered = get_client_visits(api_client, client_id)

    assert full_range.status_code == status.HTTP_200_OK
    assert set(list_ids(full_range.json())) == {first_day_id, last_week_id}
    assert last_week.status_code == status.HTTP_200_OK
    assert list_ids(last_week.json()) == [last_week_id]
    assert unfiltered.status_code == status.HTTP_200_OK
    assert set(list_ids(unfiltered.json())) == {first_day_id, last_week_id}


# GET /clients/{client_id}/visits: order


def test_order_is_day_then_time_then_created_then_id_with_no_time_last(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    worker_id = user_ids["worker"]

    # All on 2026-12-07 unless stated otherwise.
    timed_latest_id = insert_visit_row(
        migrated_cursor, worker_id, client_id, planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 7), planned_at=datetime(2026, 12, 7, 10, 0),
        created_at=datetime(2026, 11, 1, 9, 0),
    )
    timed_same_time_newer_id = insert_visit_row(
        migrated_cursor, worker_id, client_id, planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 7), planned_at=datetime(2026, 12, 7, 6, 0),
        created_at=datetime(2026, 11, 6, 9, 0),
    )
    timed_same_time_older_id = insert_visit_row(
        migrated_cursor, worker_id, client_id, planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 7), planned_at=datetime(2026, 12, 7, 6, 0),
        created_at=datetime(2026, 11, 5, 9, 0),
    )
    week_only_id = insert_visit_row(
        migrated_cursor, worker_id, client_id, planned_week=date(2026, 12, 7),
        created_at=datetime(2026, 11, 20, 9, 0),
    )
    completed_no_time_id = insert_visit_row(
        migrated_cursor, worker_id, client_id, status_value="completed",
        planned_week=date(2026, 12, 7), completed_date=date(2026, 12, 7),
        created_at=datetime(2026, 11, 10, 9, 0),
    )
    no_time_older_id = insert_visit_row(
        migrated_cursor, worker_id, client_id, planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 7), created_at=datetime(2026, 11, 9, 9, 0),
    )
    # A later day comes first, whatever the time.
    later_day_id = insert_visit_row(
        migrated_cursor, worker_id, client_id, planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 8), created_at=datetime(2026, 11, 1, 9, 0),
    )

    with as_user(user_ids["worker"]):
        response = get_client_visits(api_client, client_id)

    assert response.status_code == status.HTTP_200_OK
    assert list_ids(response.json()) == [
        later_day_id,
        timed_latest_id,
        timed_same_time_newer_id,
        timed_same_time_older_id,
        week_only_id,
        completed_no_time_id,
        no_time_older_id,
    ]


def test_order_after_dst_change_uses_the_instant(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    previous_day_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], client_id, planned_week=date(2026, 3, 23),
        planned_at=datetime(2026, 3, 28, 21, 30),
    )
    early_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], client_id, planned_week=date(2026, 3, 23),
        planned_at=datetime(2026, 3, 28, 22, 30),
    )
    late_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], client_id, planned_week=date(2026, 3, 23),
        planned_at=datetime(2026, 3, 29, 0, 30),
    )

    with as_user(user_ids["worker"]):
        response = get_client_visits(api_client, client_id)

    assert response.status_code == status.HTTP_200_OK
    assert list_ids(response.json()) == [late_id, early_id, previous_day_id]


# GET /clients/{client_id}/visits: errors and security


@pytest.mark.parametrize("client_id_text", ["0", "-1", "2147483648", "abc"], ids=["zero", "negative", "above_int_max", "text"])
def test_invalid_client_id_is_rejected(
    api_client, as_user, client_visits_database, user_ids, monkeypatch, client_id_text
):
    block_client_visits_call(monkeypatch)

    with as_user(user_ids["worker"]):
        response = api_client.get(f"{CLIENT_VISITS_PREFIX}/{client_id_text}/visits")

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


def test_client_visits_errors_do_not_echo_input(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        response = get_client_visits(
            api_client, client_id,
            params={"status": "Secretstatus", "start_date": "Secretdate"},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert "Secret" not in response.text


def test_client_visits_do_not_change_rows(
    api_client, as_user, client_visits_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    build_filter_dataset(migrated_cursor, user_ids["worker"], client_id)
    rows_before = count_visits(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = get_client_visits(
            api_client, client_id,
            params={"start_date": "2026-12-07", "end_date": "2026-12-13"},
        )

    assert response.status_code == status.HTTP_200_OK
    assert count_visits(migrated_cursor) == rows_before


def test_client_visits_unknown_user(
    api_client, as_user, client_visits_database, user_ids
):
    unknown_user_id = max(user_ids.values()) + 1000

    with as_user(unknown_user_id):
        response = get_client_visits(api_client, 1)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize(
    "settings",
    [{}, {"CARELOG_ENV": "production"}],
    ids=["no_settings", "not_development"],
)
def test_client_visits_unauthenticated(api_client, monkeypatch, settings):
    def fixed_settings(path):
        return settings

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", fixed_settings)
    block_client_visits_call(monkeypatch)

    response = get_client_visits(api_client, 1)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_client_visits_inactive_user(
    api_client, as_user, client_visits_database, migrated_cursor, role
):
    inactive_id = insert_user(migrated_cursor, f"inactive.client.visits.{role}@example.com", role, False)

    with as_user(inactive_id):
        response = get_client_visits(api_client, 1)

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_client_visits_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    operation = document["paths"]["/api/v1/clients/{client_id}/visits"]["get"]
    responses = operation["responses"]

    schema = responses["200"]["content"]["application/json"]["schema"]

    assert schema["type"] == "array"
    assert schema["items"] == {"$ref": "#/components/schemas/VisitResponse"}
    assert responses["401"]["description"] == "Authentication required"
    assert responses["403"]["description"] == "Forbidden"
    assert responses["422"]["description"] == "Invalid input"

    parameter_names = set()

    for parameter in operation["parameters"]:
        parameter_names.add(parameter["name"])

    assert {"client_id", "status", "start_date", "end_date"} <= parameter_names
