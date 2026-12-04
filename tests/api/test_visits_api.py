import json
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal

import pytest

from fastapi import status

from carelog.database.repositories.cancel_visit import cancel_visit_record
from carelog.database.repositories.select_user import select_user as real_select_user
from carelog.database.repositories.update_visit_worker import update_visit_worker_record
from carelog.services.clients import archive_client
from carelog.services.visit_notes import get_visit_notes
from carelog.services.visits import add_completed_visit, add_planned_visit
from tests.postgres_helpers import insert_client, insert_service, insert_user


EXPECTED_PLANNED_VISIT_FIELDS = {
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
}

PLANNED_VISITS_URL = "/api/v1/visits/planned"


@pytest.fixture
def visits_api_database(migrated_cursor, connect_to_test_postgres, monkeypatch):
    database = migrated_cursor.connection.info.dbname

    def get_test_connection():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr("carelog.services.visits.get_postgres_connection", get_test_connection)


def block_service_call(monkeypatch):
    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr(
        "carelog.api.v1.routers.visits.get_planned_visits",
        unexpected_service_call,
    )


def insert_planned_visit_row(
    cursor,
    owner_id,
    description,
    status_value="planned",
    planned_week=None,
    planned_date=None,
    planned_at=None,
    priority=2,
    planned_duration_minutes=None,
    price=None,
):
    # Writes a visit row directly, so that every status and optional field
    # can be set. Returns the visit ID with the client and service IDs.
    client_id = insert_client(cursor, owner_id)
    service_id = insert_service(cursor, owner_id)

    cursor.execute(
        """
        INSERT INTO visits (
            client_id, service_id, status, priority, planned_week, planned_date,
            planned_at, planned_duration_minutes, description, price,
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
            planned_duration_minutes,
            description,
            price,
            owner_id,
            owner_id,
        ),
    )

    visit_id = cursor.fetchone()[0]

    return visit_id, client_id, service_id


def parse_utc_timestamp(text):
    # The timestamp must carry a UTC offset of zero.
    parsed = datetime.fromisoformat(text)

    if parsed.utcoffset() != timedelta(0):
        pytest.fail(f"Timestamp is not UTC: {text}")

    return parsed


def test_list_planned_visits_success_for_worker(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    # Arrange
    visit_id, client_id, service_id = insert_planned_visit_row(
        migrated_cursor,
        user_ids["worker"],
        "Morning visit",
        planned_week=datetime(2026, 12, 7).date(),
        planned_date=datetime(2026, 12, 9).date(),
        planned_at=datetime(2026, 12, 9, 8, 0),
        planned_duration_minutes=60,
        price=Decimal("35.50"),
    )

    # Act
    with as_user(user_ids["worker"]):
        response = api_client.get(PLANNED_VISITS_URL)

    # Assert
    assert response.status_code == status.HTTP_200_OK

    body = response.json()

    assert len(body) == 1
    assert body[0]["id"] == visit_id
    assert body[0]["client_id"] == client_id
    assert body[0]["service_id"] == service_id
    assert body[0]["status"] == "planned"
    assert body[0]["priority"] == 2
    assert body[0]["planned_week"] == "2026-12-07"
    assert body[0]["planned_date"] == "2026-12-09"
    assert body[0]["planned_duration_minutes"] == 60
    assert body[0]["description"] == "Morning visit"
    assert body[0]["price"] == "35.50"
    assert parse_utc_timestamp(body[0]["planned_at"]) == datetime(
        2026, 12, 9, 8, 0, tzinfo=timezone.utc
    )


def test_list_planned_visits_admin_sees_all_workers(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    worker_visit_id, _, _ = insert_planned_visit_row(
        migrated_cursor, user_ids["worker"], "Worker visit", planned_week=datetime(2026, 12, 7).date()
    )
    other_visit_id, _, _ = insert_planned_visit_row(
        migrated_cursor, user_ids["other_worker"], "Other visit", planned_week=datetime(2026, 12, 7).date()
    )
    admin_visit_id, _, _ = insert_planned_visit_row(
        migrated_cursor, user_ids["admin"], "Admin visit", planned_week=datetime(2026, 12, 7).date()
    )

    with as_user(user_ids["admin"]):
        response = api_client.get(PLANNED_VISITS_URL)

    assert response.status_code == status.HTTP_200_OK

    returned_ids = []

    for visit in response.json():
        returned_ids.append(visit["id"])

    assert sorted(returned_ids) == sorted([worker_visit_id, other_visit_id, admin_visit_id])


def test_list_planned_visits_worker_sees_only_own_visits(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    own_visit_id, _, _ = insert_planned_visit_row(
        migrated_cursor, user_ids["worker"], "Own visit", planned_week=datetime(2026, 12, 7).date()
    )
    insert_planned_visit_row(
        migrated_cursor, user_ids["other_worker"], "Other visit", planned_week=datetime(2026, 12, 7).date()
    )

    with as_user(user_ids["worker"]):
        response = api_client.get(PLANNED_VISITS_URL)

    assert response.status_code == status.HTTP_200_OK

    returned_ids = []

    for visit in response.json():
        returned_ids.append(visit["id"])

    assert returned_ids == [own_visit_id]


def test_list_planned_visits_query_parameters_do_not_widen_worker_access(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    own_visit_id, _, _ = insert_planned_visit_row(
        migrated_cursor, user_ids["worker"], "Own visit", planned_week=datetime(2026, 12, 7).date()
    )
    insert_planned_visit_row(
        migrated_cursor, user_ids["other_worker"], "Other visit", planned_week=datetime(2026, 12, 7).date()
    )
    admin_id = user_ids["admin"]
    other_worker_id = user_ids["other_worker"]

    # Each request tries to reach another worker's visits with query
    # parameters. The endpoint does not read them, so the worker still
    # gets only their own visit.
    query_parameter_sets = [
        {"user_id": other_worker_id},
        {"actor_user_id": admin_id, "role": "admin"},
        {"user_id": "not-a-number"},
    ]

    for params in query_parameter_sets:
        with as_user(user_ids["worker"]):
            response = api_client.get(PLANNED_VISITS_URL, params=params)

        assert response.status_code == status.HTTP_200_OK

        returned_ids = []

        for visit in response.json():
            returned_ids.append(visit["id"])

        assert returned_ids == [own_visit_id]


def test_list_planned_visits_empty_result(
    api_client, as_user, visits_api_database, user_ids
):
    with as_user(user_ids["admin"]):
        response = api_client.get(PLANNED_VISITS_URL)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == []


def test_list_planned_visits_worker_without_planned_visits_gets_empty_list(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    # The other worker has a planned visit, the worker has none.
    insert_planned_visit_row(
        migrated_cursor, user_ids["other_worker"], "Other visit", planned_week=datetime(2026, 12, 7).date()
    )

    with as_user(user_ids["worker"]):
        response = api_client.get(PLANNED_VISITS_URL)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == []


def test_list_planned_visits_excludes_completed_and_cancelled(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    planned_id, _, _ = insert_planned_visit_row(
        migrated_cursor, user_ids["worker"], "Planned", planned_week=datetime(2026, 12, 7).date()
    )
    insert_planned_visit_row(
        migrated_cursor,
        user_ids["worker"],
        "Completed",
        status_value="completed",
        planned_week=datetime(2026, 12, 7).date(),
    )
    insert_planned_visit_row(
        migrated_cursor,
        user_ids["worker"],
        "Cancelled",
        status_value="cancelled",
        planned_week=datetime(2026, 12, 7).date(),
    )

    with as_user(user_ids["worker"]):
        response = api_client.get(PLANNED_VISITS_URL)

    assert response.status_code == status.HTTP_200_OK

    returned_ids = []

    for visit in response.json():
        returned_ids.append(visit["id"])
        assert visit["status"] == "planned"

    assert returned_ids == [planned_id]


def test_list_planned_visits_ordering(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    # Inserted out of order on purpose. Expected order: week, then day
    # (week-only first), then time (day-only first), then priority, then ID.
    late_id, _, _ = insert_planned_visit_row(
        migrated_cursor,
        user_ids["worker"],
        "late",
        planned_week=datetime(2026, 12, 14).date(),
        planned_date=datetime(2026, 12, 16).date(),
        priority=1,
    )
    timed_low_id, _, _ = insert_planned_visit_row(
        migrated_cursor,
        user_ids["worker"],
        "timed_low",
        planned_week=datetime(2026, 12, 7).date(),
        planned_date=datetime(2026, 12, 9).date(),
        planned_at=datetime(2026, 12, 9, 8, 0),
        priority=3,
    )
    day_only_id, _, _ = insert_planned_visit_row(
        migrated_cursor,
        user_ids["worker"],
        "day_only",
        planned_week=datetime(2026, 12, 7).date(),
        planned_date=datetime(2026, 12, 9).date(),
        priority=2,
    )
    timed_id, _, _ = insert_planned_visit_row(
        migrated_cursor,
        user_ids["worker"],
        "timed",
        planned_week=datetime(2026, 12, 7).date(),
        planned_date=datetime(2026, 12, 9).date(),
        planned_at=datetime(2026, 12, 9, 8, 0),
        priority=2,
    )
    timed_high_id, _, _ = insert_planned_visit_row(
        migrated_cursor,
        user_ids["worker"],
        "timed_high",
        planned_week=datetime(2026, 12, 7).date(),
        planned_date=datetime(2026, 12, 9).date(),
        planned_at=datetime(2026, 12, 9, 8, 0),
        priority=1,
    )
    week_only_id, _, _ = insert_planned_visit_row(
        migrated_cursor,
        user_ids["worker"],
        "week_only",
        planned_week=datetime(2026, 12, 7).date(),
        priority=2,
    )

    with as_user(user_ids["worker"]):
        response = api_client.get(PLANNED_VISITS_URL)

    assert response.status_code == status.HTTP_200_OK

    returned_ids = []

    for visit in response.json():
        returned_ids.append(visit["id"])

    expected_ids = [
        week_only_id,
        day_only_id,
        timed_high_id,
        timed_id,
        timed_low_id,
        late_id,
    ]

    assert returned_ids == expected_ids


def test_list_planned_visits_returns_planned_at_as_utc(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    # A time given with +02:00 is stored in UTC and returned in UTC.
    # 10:30 at +02:00 is 08:30 UTC, and 10:30 Helsinki time on the same day.
    plus_two = timezone(timedelta(hours=2))
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])

    visit_id = add_planned_visit(
        user_ids["worker"],
        client_id,
        service_id,
        planned_at=datetime(2026, 12, 10, 10, 30, tzinfo=plus_two),
        price=Decimal("20.00"),
    )

    with as_user(user_ids["worker"]):
        response = api_client.get(PLANNED_VISITS_URL)

    assert response.status_code == status.HTTP_200_OK

    body = response.json()

    assert len(body) == 1
    assert body[0]["id"] == visit_id
    assert body[0]["planned_date"] == "2026-12-10"
    assert body[0]["planned_week"] == "2026-12-07"
    assert parse_utc_timestamp(body[0]["planned_at"]) == datetime(
        2026, 12, 10, 8, 30, tzinfo=timezone.utc
    )


@pytest.mark.parametrize(
    "price, expected",
    [
        (Decimal("1234.50"), "1234.50"),
        (Decimal("0"), "0.00"),
        (Decimal("99999999.99"), "99999999.99"),
        (None, None),
    ],
    ids=["decimal", "zero", "maximum", "null"],
)
def test_list_planned_visits_price_values(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, price, expected
):
    insert_planned_visit_row(
        migrated_cursor,
        user_ids["worker"],
        "Priced visit",
        planned_week=datetime(2026, 12, 7).date(),
        price=price,
    )

    with as_user(user_ids["worker"]):
        response = api_client.get(PLANNED_VISITS_URL)

    assert response.status_code == status.HTTP_200_OK
    assert response.json()[0]["price"] == expected


def test_list_planned_visits_null_optional_fields(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, client_id, service_id = insert_planned_visit_row(
        migrated_cursor,
        user_ids["worker"],
        None,
        planned_week=datetime(2026, 12, 7).date(),
    )

    with as_user(user_ids["worker"]):
        response = api_client.get(PLANNED_VISITS_URL)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == [
        {
            "id": visit_id,
            "client_id": client_id,
            "service_id": service_id,
            "status": "planned",
            "priority": 2,
            "planned_week": "2026-12-07",
            "planned_date": None,
            "planned_at": None,
            "planned_duration_minutes": None,
            "description": None,
            "price": None,
        }
    ]


def test_list_planned_visits_omits_internal_fields(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    insert_planned_visit_row(
        migrated_cursor,
        user_ids["worker"],
        "Visit",
        planned_week=datetime(2026, 12, 7).date(),
    )

    with as_user(user_ids["worker"]):
        response = api_client.get(PLANNED_VISITS_URL)

    assert response.status_code == status.HTTP_200_OK
    assert set(response.json()[0]) == EXPECTED_PLANNED_VISIT_FIELDS


def test_list_planned_visits_unknown_user(
    api_client, as_user, visits_api_database, user_ids
):
    unknown_user_id = max(user_ids.values()) + 1000

    with as_user(unknown_user_id):
        response = api_client.get(PLANNED_VISITS_URL)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize(
    "settings",
    [{}, {"CARELOG_ENV": "production"}],
    ids=["no_settings", "not_development"],
)
def test_list_planned_visits_unauthenticated(api_client, monkeypatch, settings):
    def fixed_settings(path):
        return settings

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", fixed_settings)
    block_service_call(monkeypatch)

    response = api_client.get(PLANNED_VISITS_URL)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_list_planned_visits_inactive_user(
    api_client, as_user, visits_api_database, migrated_cursor, role
):
    inactive_id = insert_user(migrated_cursor, f"inactive.planned.{role}@example.com", role, False)

    with as_user(inactive_id):
        response = api_client.get(PLANNED_VISITS_URL)

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_list_planned_visits_actor_id_cannot_be_overridden(
    api_client, as_user, visits_api_database, user_ids
):
    admin_id = user_ids["admin"]

    with as_user(user_ids["inactive"]):
        response = api_client.get(
            PLANNED_VISITS_URL,
            params={"actor_user_id": admin_id, "role": "admin"},
            headers={"X-User-Id": str(admin_id)},
        )

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_list_planned_visits_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    operation = document["paths"][PLANNED_VISITS_URL]["get"]
    responses = operation["responses"]

    assert responses["200"]["content"]["application/json"]["schema"]["items"] == {
        "$ref": "#/components/schemas/PlannedVisitResponse"
    }
    assert responses["401"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/AuthenticationRequiredResponse"
    }
    assert responses["403"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/ForbiddenResponse"
    }
    assert operation.get("parameters", []) == []


# POST /visits/planned


def base_body(client_id, service_id):
    return {"client_id": client_id, "service_id": service_id}


def valid_body(client_id, service_id):
    body = base_body(client_id, service_id)
    body["planned_week"] = "2026-12-07"
    return body


def count_visits(cursor):
    cursor.execute("SELECT COUNT(*) FROM visits")
    return cursor.fetchone()[0]


def count_visit_notes(cursor):
    cursor.execute("SELECT COUNT(*) FROM visit_notes")
    return cursor.fetchone()[0]


def fetch_visit_row(cursor, visit_id):
    cursor.execute(
        """
        SELECT
            client_id,
            service_id,
            status,
            priority,
            planned_week,
            planned_date,
            planned_at,
            planned_duration_minutes,
            description,
            price,
            user_id,
            created_by_user_id,
            updated_by_user_id,
            completed_date,
            started_at,
            ended_at,
            duration_minutes,
            distance_km
        FROM visits
        WHERE id = %s
        """,
        (visit_id,),
    )
    result = cursor.fetchone()
    visit = {}

    for index, column in enumerate(cursor.description):
        visit[column[0]] = result[index]

    return visit


def insert_service_with_rate(cursor, owner_id, default_hourly_rate):
    cursor.execute(
        "INSERT INTO services (name, default_hourly_rate, created_by_user_id) "
        "VALUES ('Rate service', %s, %s) RETURNING id",
        (default_hourly_rate, owner_id),
    )
    return cursor.fetchone()[0]


def block_create_call(monkeypatch):
    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr(
        "carelog.api.v1.routers.visits.add_planned_visit",
        unexpected_service_call,
    )


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_create_planned_visit_success(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, role
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = valid_body(client_id, service_id)

    with as_user(user_ids[role]):
        response = api_client.post(PLANNED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_201_CREATED
    assert set(response.json()) == {"id"}
    assert type(response.json()["id"]) is int

    visit = fetch_visit_row(migrated_cursor, response.json()["id"])

    assert visit["status"] == "planned"
    assert visit["user_id"] == user_ids[role]
    assert visit["created_by_user_id"] == user_ids[role]
    assert visit["updated_by_user_id"] is None


def test_create_planned_visit_stores_row_values(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = valid_body(client_id, service_id)
    body["planned_date"] = "2026-12-09"
    body["planned_duration_minutes"] = 60
    body["description"] = "Morning visit"
    body["price"] = "35.50"

    with as_user(user_ids["worker"]):
        response = api_client.post(PLANNED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_201_CREATED

    visit = fetch_visit_row(migrated_cursor, response.json()["id"])

    assert visit["client_id"] == client_id
    assert visit["service_id"] == service_id
    assert visit["status"] == "planned"
    assert visit["priority"] == 2
    assert visit["user_id"] == user_ids["worker"]
    assert visit["created_by_user_id"] == user_ids["worker"]
    assert visit["updated_by_user_id"] is None
    assert visit["planned_week"] == date(2026, 12, 7)
    assert visit["planned_date"] == date(2026, 12, 9)
    assert visit["planned_at"] is None
    assert visit["planned_duration_minutes"] == 60
    assert visit["description"] == "Morning visit"
    assert str(visit["price"]) == "35.50"


@pytest.mark.parametrize("priority", [1, 2, 3])
def test_create_planned_visit_accepts_priority_values(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, priority
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = valid_body(client_id, service_id)
    body["priority"] = priority

    with as_user(user_ids["worker"]):
        response = api_client.post(PLANNED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_201_CREATED

    visit = fetch_visit_row(migrated_cursor, response.json()["id"])

    assert visit["priority"] == priority


def test_create_planned_visit_copies_service_default_rate(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service_with_rate(migrated_cursor, user_ids["worker"], Decimal("42.00"))

    with as_user(user_ids["worker"]):
        response = api_client.post(PLANNED_VISITS_URL, json=valid_body(client_id, service_id))

    assert response.status_code == status.HTTP_201_CREATED

    visit = fetch_visit_row(migrated_cursor, response.json()["id"])

    assert str(visit["price"]) == "42.00"


def test_create_planned_visit_explicit_price_overrides_default_rate(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service_with_rate(migrated_cursor, user_ids["worker"], Decimal("42.00"))
    body = valid_body(client_id, service_id)
    body["price"] = "10.00"

    with as_user(user_ids["worker"]):
        response = api_client.post(PLANNED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_201_CREATED

    visit = fetch_visit_row(migrated_cursor, response.json()["id"])

    assert str(visit["price"]) == "10.00"


@pytest.mark.parametrize(
    "price_text, expected_text",
    [
        ("35.50", "35.50"),
        ("0", "0.00"),
        ("0.01", "0.01"),
        ("99999999.99", "99999999.99"),
    ],
    ids=["two_decimals", "zero", "one_cent", "maximum"],
)
def test_create_planned_visit_keeps_price_precision(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, price_text, expected_text
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = valid_body(client_id, service_id)
    body["price"] = price_text

    with as_user(user_ids["worker"]):
        response = api_client.post(PLANNED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_201_CREATED

    visit = fetch_visit_row(migrated_cursor, response.json()["id"])

    assert str(visit["price"]) == expected_text


@pytest.mark.parametrize(
    "planned_at_text, expected_utc, expected_date",
    [
        ("2026-12-10T00:30:00+02:00", datetime(2026, 12, 9, 22, 30), date(2026, 12, 10)),
        ("2026-12-09T23:30:00+00:00", datetime(2026, 12, 9, 23, 30), date(2026, 12, 10)),
        ("2026-12-10T10:30:00+02:00", datetime(2026, 12, 10, 8, 30), date(2026, 12, 10)),
    ],
    ids=["helsinki_midnight", "utc_before_helsinki_midnight", "daytime"],
)
def test_create_planned_visit_stores_planned_at_in_utc(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids,
    planned_at_text, expected_utc, expected_date
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = base_body(client_id, service_id)
    body["planned_at"] = planned_at_text

    with as_user(user_ids["worker"]):
        response = api_client.post(PLANNED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_201_CREATED

    visit = fetch_visit_row(migrated_cursor, response.json()["id"])

    # The database column holds UTC without a time zone. The local
    # Helsinki day gives the planned date, and its Monday the week.
    assert visit["planned_at"] == expected_utc
    assert visit["planned_date"] == expected_date
    assert visit["planned_week"] == date(2026, 12, 7)


def test_create_planned_visit_derives_week_from_date(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = base_body(client_id, service_id)
    body["planned_date"] = "2026-12-09"

    with as_user(user_ids["worker"]):
        response = api_client.post(PLANNED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_201_CREATED

    visit = fetch_visit_row(migrated_cursor, response.json()["id"])

    assert visit["planned_week"] == date(2026, 12, 7)
    assert visit["planned_date"] == date(2026, 12, 9)


def test_create_planned_visit_accepts_matching_week_date_and_time(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = valid_body(client_id, service_id)
    body["planned_date"] = "2026-12-10"
    body["planned_at"] = "2026-12-10T10:30:00+02:00"

    with as_user(user_ids["worker"]):
        response = api_client.post(PLANNED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_201_CREATED

    visit = fetch_visit_row(migrated_cursor, response.json()["id"])

    assert visit["planned_week"] == date(2026, 12, 7)
    assert visit["planned_date"] == date(2026, 12, 10)
    assert visit["planned_at"] == datetime(2026, 12, 10, 8, 30)


def test_create_planned_visit_stores_note_with_creator(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = valid_body(client_id, service_id)
    body["note"] = "  Visit note text  "

    with as_user(user_ids["worker"]):
        response = api_client.post(PLANNED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_201_CREATED

    visit_id = response.json()["id"]
    migrated_cursor.execute(
        "SELECT visit_id, content, created_by_user_id FROM visit_notes WHERE visit_id = %s",
        (visit_id,),
    )
    rows = migrated_cursor.fetchall()

    assert rows == [(visit_id, "Visit note text", user_ids["worker"])]


def test_create_planned_visit_whitespace_note_is_not_saved(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = valid_body(client_id, service_id)
    body["note"] = "   "

    with as_user(user_ids["worker"]):
        response = api_client.post(PLANNED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_201_CREATED
    assert count_visit_notes(migrated_cursor) == 0


def test_create_planned_visit_rolls_back_when_note_fails(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, monkeypatch
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = valid_body(client_id, service_id)
    body["note"] = "Visit note"
    visits_before = count_visits(migrated_cursor)

    def failing_note_insert(*args, **kwargs):
        raise RuntimeError("Simulated note failure")

    monkeypatch.setattr("carelog.services.visits.insert_visit_note", failing_note_insert)

    with as_user(user_ids["worker"]):
        with pytest.raises(RuntimeError):
            api_client.post(PLANNED_VISITS_URL, json=body)

    assert count_visits(migrated_cursor) == visits_before
    assert count_visit_notes(migrated_cursor) == 0


@pytest.mark.parametrize(
    "extra",
    [
        {},
        {"planned_week": "2026-12-08"},
        {"planned_week": "2026-12-07", "planned_date": "2026-12-15"},
        {"planned_week": "2026-12-14", "planned_at": "2026-12-10T10:30:00+02:00"},
        {"planned_date": "2026-12-11", "planned_at": "2026-12-10T10:30:00+02:00"},
        {"planned_at": "2026-12-10T08:30:00"},
        {"planned_at": "0001-01-01T00:00:00+14:00"},
        {"planned_at": "9999-12-31T23:59:00-14:00"},
    ],
    ids=[
        "no_schedule",
        "non_monday_week",
        "date_outside_week",
        "time_outside_week",
        "time_outside_date",
        "naive_time",
        "time_at_lower_year_edge",
        "time_at_upper_year_edge",
    ],
)
def test_create_planned_visit_rejects_invalid_schedule(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, extra
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = base_body(client_id, service_id)
    body.update(extra)
    visits_before = count_visits(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = api_client.post(PLANNED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_visits(migrated_cursor) == visits_before


INVALID_FIELD_CASES = [
    ("client_id", "1"),
    ("client_id", True),
    ("client_id", 0),
    ("client_id", -1),
    ("client_id", 2147483648),
    ("service_id", "1"),
    ("service_id", True),
    ("service_id", 0),
    ("service_id", 2147483648),
    ("priority", "2"),
    ("priority", True),
    ("priority", 0),
    ("priority", 4),
    ("planned_duration_minutes", "60"),
    ("planned_duration_minutes", True),
    ("planned_duration_minutes", 0),
    ("planned_duration_minutes", -5),
    ("planned_duration_minutes", 2147483648),
    ("price", "-1.00"),
    ("price", "10.125"),
    ("price", "100000000"),
    ("price", "NaN"),
    ("price", True),
    ("description", "Bad\u0000text"),
    ("note", "Bad\u0000note"),
    ("description", "a" * 65536),
    ("note", "a" * 65536),
    ("note", 123),
]

INVALID_FIELD_IDS = [
    "client_id_string",
    "client_id_bool",
    "client_id_zero",
    "client_id_negative",
    "client_id_above_int_max",
    "service_id_string",
    "service_id_bool",
    "service_id_zero",
    "service_id_above_int_max",
    "priority_string",
    "priority_bool",
    "priority_zero",
    "priority_above_range",
    "duration_string",
    "duration_bool",
    "duration_zero",
    "duration_negative",
    "duration_above_int_max",
    "price_negative",
    "price_three_decimals",
    "price_too_large",
    "price_nan",
    "price_bool",
    "description_null_character",
    "note_null_character",
    "description_too_long",
    "note_too_long",
    "note_not_string",
]


@pytest.mark.parametrize("field_name, value", INVALID_FIELD_CASES, ids=INVALID_FIELD_IDS)
def test_create_planned_visit_rejects_invalid_field(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, field_name, value
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = valid_body(client_id, service_id)
    body[field_name] = value
    visits_before = count_visits(migrated_cursor)
    notes_before = count_visit_notes(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = api_client.post(PLANNED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_visits(migrated_cursor) == visits_before
    assert count_visit_notes(migrated_cursor) == notes_before


@pytest.mark.parametrize("field_name", ["description", "note"])
def test_create_planned_visit_rejects_lone_surrogate(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, field_name
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = valid_body(client_id, service_id)
    body[field_name] = "\ud800"
    visits_before = count_visits(migrated_cursor)

    # json.dumps writes the lone surrogate as a JSON escape, so the raw
    # request content contains the escape text.
    with as_user(user_ids["worker"]):
        response = api_client.post(
            PLANNED_VISITS_URL,
            content=json.dumps(body),
            headers={"Content-Type": "application/json"},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_visits(migrated_cursor) == visits_before


@pytest.mark.parametrize(
    "field_name",
    ["user_id", "created_by_user_id", "updated_by_user_id", "status"],
)
def test_create_planned_visit_rejects_extra_fields(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, field_name
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    extra_values = {
        "user_id": user_ids["other_worker"],
        "created_by_user_id": user_ids["other_worker"],
        "updated_by_user_id": user_ids["admin"],
        "status": "completed",
    }
    body = valid_body(client_id, service_id)
    body[field_name] = extra_values[field_name]
    visits_before = count_visits(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = api_client.post(PLANNED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_visits(migrated_cursor) == visits_before


@pytest.mark.parametrize("client_id", [999999, 2147483647])
def test_create_planned_visit_nonexistent_client(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, client_id
):
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    visits_before = count_visits(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = api_client.post(PLANNED_VISITS_URL, json=valid_body(client_id, service_id))

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Client not found"}
    assert count_visits(migrated_cursor) == visits_before


@pytest.mark.parametrize(
    "price_text",
    ["10.00", None],
    ids=["with_price", "without_price"],
)
def test_create_planned_visit_nonexistent_service(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, price_text
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    body = valid_body(client_id, 999999)
    if price_text is not None:
        body["price"] = price_text
    visits_before = count_visits(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = api_client.post(PLANNED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Service not found"}
    assert count_visits(migrated_cursor) == visits_before


def test_create_planned_visit_rejects_archived_client(
    api_client, as_user, visits_api_database, migrated_cursor, connect_to_test_postgres,
    monkeypatch, user_ids
):
    database = migrated_cursor.connection.info.dbname

    def get_test_connection():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr("carelog.services.clients.get_postgres_connection", get_test_connection)

    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    assert archive_client(user_ids["admin"], client_id) is True
    visits_before = count_visits(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = api_client.post(PLANNED_VISITS_URL, json=valid_body(client_id, service_id))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_visits(migrated_cursor) == visits_before


def test_create_planned_visit_unknown_user(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    unknown_user_id = max(user_ids.values()) + 1000
    visits_before = count_visits(migrated_cursor)

    with as_user(unknown_user_id):
        response = api_client.post(PLANNED_VISITS_URL, json=valid_body(client_id, service_id))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}
    assert count_visits(migrated_cursor) == visits_before


@pytest.mark.parametrize(
    "settings",
    [{}, {"CARELOG_ENV": "production"}],
    ids=["no_settings", "not_development"],
)
def test_create_planned_visit_unauthenticated(api_client, monkeypatch, settings):
    def fixed_settings(path):
        return settings

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", fixed_settings)
    block_create_call(monkeypatch)

    response = api_client.post(PLANNED_VISITS_URL, json=base_body(1, 1))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_create_planned_visit_inactive_user(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, role
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    inactive_id = insert_user(migrated_cursor, f"inactive.create.{role}@example.com", role, False)
    visits_before = count_visits(migrated_cursor)

    with as_user(inactive_id):
        response = api_client.post(PLANNED_VISITS_URL, json=valid_body(client_id, service_id))

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}
    assert count_visits(migrated_cursor) == visits_before


def test_create_planned_visit_validation_error_does_not_echo_input(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = valid_body(client_id, service_id)
    body["priority"] = 9
    body["description"] = "Secret visit text"
    body["note"] = "Secret note text"

    with as_user(user_ids["worker"]):
        response = api_client.post(PLANNED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert "Secret" not in response.text


def test_create_planned_visit_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    responses = document["paths"][PLANNED_VISITS_URL]["post"]["responses"]

    assert responses["201"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/VisitCreateResponse"
    }
    assert responses["401"]["description"] == "Authentication required"
    assert responses["403"]["description"] == "Forbidden"
    assert responses["404"]["description"] == "Client or service not found"
    assert responses["422"]["description"] == "Invalid input"


# POST /visits/completed


COMPLETED_VISITS_URL = "/api/v1/visits/completed"

# Fixed past dates keep the tests independent of the current date.
# 2024-03-31 is the day daylight saving time starts in Helsinki.


def completed_body(client_id, service_id):
    body = base_body(client_id, service_id)
    body["completed_date"] = "2024-05-10"
    return body


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_create_completed_visit_success(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, role
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])

    with as_user(user_ids[role]):
        response = api_client.post(COMPLETED_VISITS_URL, json=completed_body(client_id, service_id))

    assert response.status_code == status.HTTP_201_CREATED
    assert set(response.json()) == {"id"}
    assert type(response.json()["id"]) is int

    visit = fetch_visit_row(migrated_cursor, response.json()["id"])

    assert visit["status"] == "completed"
    assert visit["user_id"] == user_ids[role]
    assert visit["created_by_user_id"] == user_ids[role]
    assert visit["updated_by_user_id"] is None


def test_create_completed_visit_stores_row_values(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = completed_body(client_id, service_id)
    body["description"] = "Shopping help"
    body["distance_km"] = "12.50"
    body["price"] = "35.50"

    with as_user(user_ids["worker"]):
        response = api_client.post(COMPLETED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_201_CREATED

    visit = fetch_visit_row(migrated_cursor, response.json()["id"])

    assert visit["client_id"] == client_id
    assert visit["service_id"] == service_id
    assert visit["status"] == "completed"
    assert visit["priority"] == 2
    assert visit["user_id"] == user_ids["worker"]
    assert visit["created_by_user_id"] == user_ids["worker"]
    assert visit["updated_by_user_id"] is None
    assert visit["planned_week"] is None
    assert visit["planned_date"] is None
    assert visit["planned_at"] is None
    assert visit["planned_duration_minutes"] is None
    assert visit["completed_date"] == date(2024, 5, 10)
    assert visit["started_at"] is None
    assert visit["ended_at"] is None
    assert visit["duration_minutes"] is None
    assert visit["description"] == "Shopping help"
    assert str(visit["distance_km"]) == "12.50"
    assert str(visit["price"]) == "35.50"


@pytest.mark.parametrize(
    "started_at_text, expected_utc, expected_date",
    [
        ("2024-05-10T08:30:45+03:00", datetime(2024, 5, 10, 5, 30), date(2024, 5, 10)),
        ("2024-05-09T22:30:00+00:00", datetime(2024, 5, 9, 22, 30), date(2024, 5, 10)),
    ],
    ids=["seconds_dropped", "helsinki_midnight"],
)
def test_create_completed_visit_stores_started_at_in_utc(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids,
    started_at_text, expected_utc, expected_date
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = base_body(client_id, service_id)
    body["started_at"] = started_at_text

    with as_user(user_ids["worker"]):
        response = api_client.post(COMPLETED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_201_CREATED

    visit = fetch_visit_row(migrated_cursor, response.json()["id"])

    # The day comes from the Helsinki time. The stored time is UTC, in
    # whole minutes.
    assert visit["completed_date"] == expected_date
    assert visit["started_at"] == expected_utc
    assert visit["ended_at"] is None
    assert visit["duration_minutes"] is None


def test_create_completed_visit_calculates_duration_from_start_and_end(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = base_body(client_id, service_id)
    body["started_at"] = "2024-05-10T08:00:00+03:00"
    body["ended_at"] = "2024-05-10T09:30:00+03:00"

    with as_user(user_ids["worker"]):
        response = api_client.post(COMPLETED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_201_CREATED

    visit = fetch_visit_row(migrated_cursor, response.json()["id"])

    assert visit["completed_date"] == date(2024, 5, 10)
    assert visit["started_at"] == datetime(2024, 5, 10, 5, 0)
    assert visit["ended_at"] == datetime(2024, 5, 10, 6, 30)
    assert visit["duration_minutes"] == 90


def test_create_completed_visit_accepts_matching_duration(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = base_body(client_id, service_id)
    body["started_at"] = "2024-05-10T08:00:00+03:00"
    body["ended_at"] = "2024-05-10T09:30:00+03:00"
    body["duration_minutes"] = 90

    with as_user(user_ids["worker"]):
        response = api_client.post(COMPLETED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_201_CREATED

    visit = fetch_visit_row(migrated_cursor, response.json()["id"])

    assert visit["duration_minutes"] == 90


def test_create_completed_visit_daylight_saving_change(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    # Helsinki moves its clock forward at 01:00 UTC on 2024-03-31. The wall
    # clock jumps from 02:30 to 03:30, but the real time between the two
    # times is one hour.
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = base_body(client_id, service_id)
    body["started_at"] = "2024-03-31T00:30:00+00:00"
    body["ended_at"] = "2024-03-31T01:30:00+00:00"

    with as_user(user_ids["worker"]):
        response = api_client.post(COMPLETED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_201_CREATED

    visit = fetch_visit_row(migrated_cursor, response.json()["id"])

    assert visit["completed_date"] == date(2024, 3, 31)
    assert visit["started_at"] == datetime(2024, 3, 31, 0, 30)
    assert visit["ended_at"] == datetime(2024, 3, 31, 1, 30)
    assert visit["duration_minutes"] == 60


INVALID_COMPLETED_TIME_CASES = [
    {},
    {"ended_at": "2024-05-10T09:00:00+03:00"},
    {"completed_date": "2024-05-11", "started_at": "2024-05-10T08:00:00+03:00"},
    {"started_at": "2024-05-10T08:00:00+03:00", "ended_at": "2024-05-10T08:00:00+03:00"},
    {"started_at": "2024-05-10T08:00:00+03:00", "ended_at": "2024-05-10T07:00:00+03:00"},
    {"completed_date": "2099-01-01"},
    {"started_at": "2099-01-01T08:00:00+02:00"},
    {"started_at": "2024-05-10T08:00:00+03:00", "ended_at": "2099-01-01T09:00:00+02:00"},
    {"started_at": "2024-05-10T08:00:00"},
    {"started_at": "2024-05-10T08:00:00+03:00", "ended_at": "2024-05-10T09:00:00"},
    {"started_at": "0001-01-01T00:00:00+14:00"},
    {"started_at": "9999-12-31T23:59:00-14:00"},
    {"started_at": "2024-05-10T08:00:00+03:00", "ended_at": "0001-01-01T00:00:00+14:00"},
    {"started_at": "2024-05-10T08:00:00+03:00", "ended_at": "9999-12-31T23:59:00-14:00"},
    {"started_at": "2024-05-10T08:00:00+03:00", "ended_at": "2024-05-10T09:30:00+03:00", "duration_minutes": 80},
    {"started_at": "2024-05-10T08:00:00+03:00", "duration_minutes": 0},
]

INVALID_COMPLETED_TIME_IDS = [
    "no_date_or_time",
    "end_without_start",
    "date_outside_start_day",
    "end_equal_to_start",
    "end_before_start",
    "future_date",
    "future_start",
    "future_end",
    "naive_start",
    "naive_end",
    "start_at_lower_year_edge",
    "start_at_upper_year_edge",
    "end_at_lower_year_edge",
    "end_at_upper_year_edge",
    "duration_mismatch",
    "zero_duration",
]


@pytest.mark.parametrize("extra", INVALID_COMPLETED_TIME_CASES, ids=INVALID_COMPLETED_TIME_IDS)
def test_create_completed_visit_rejects_invalid_times(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, extra
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = base_body(client_id, service_id)
    body.update(extra)
    visits_before = count_visits(migrated_cursor)
    notes_before = count_visit_notes(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = api_client.post(COMPLETED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_visits(migrated_cursor) == visits_before
    assert count_visit_notes(migrated_cursor) == notes_before


@pytest.mark.parametrize("field_name", ["client_id", "service_id"])
def test_create_completed_visit_rejects_missing_ids(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, field_name
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = completed_body(client_id, service_id)
    del body[field_name]
    visits_before = count_visits(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = api_client.post(COMPLETED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_visits(migrated_cursor) == visits_before


INVALID_COMPLETED_FIELD_CASES = [
    ("client_id", "1"),
    ("client_id", True),
    ("client_id", 0),
    ("client_id", 2147483648),
    ("service_id", "1"),
    ("service_id", True),
    ("service_id", 0),
    ("service_id", 2147483648),
    ("duration_minutes", "60"),
    ("duration_minutes", True),
    ("duration_minutes", 0),
    ("duration_minutes", -5),
    ("duration_minutes", 2147483648),
    ("distance_km", "-1.00"),
    ("distance_km", "1.125"),
    ("distance_km", "100000000"),
    ("distance_km", "NaN"),
    ("distance_km", True),
    ("price", "-1.00"),
    ("price", "10.125"),
    ("price", "100000000"),
    ("price", "NaN"),
    ("price", True),
    ("description", "Bad\u0000text"),
    ("note", "Bad\u0000note"),
    ("description", "a" * 65536),
    ("note", "a" * 65536),
    ("note", 123),
]

INVALID_COMPLETED_FIELD_IDS = [
    "client_id_string",
    "client_id_bool",
    "client_id_zero",
    "client_id_above_int_max",
    "service_id_string",
    "service_id_bool",
    "service_id_zero",
    "service_id_above_int_max",
    "duration_string",
    "duration_bool",
    "duration_zero",
    "duration_negative",
    "duration_above_int_max",
    "distance_negative",
    "distance_three_decimals",
    "distance_too_large",
    "distance_nan",
    "distance_bool",
    "price_negative",
    "price_three_decimals",
    "price_too_large",
    "price_nan",
    "price_bool",
    "description_null_character",
    "note_null_character",
    "description_too_long",
    "note_too_long",
    "note_not_string",
]


@pytest.mark.parametrize("field_name, value", INVALID_COMPLETED_FIELD_CASES, ids=INVALID_COMPLETED_FIELD_IDS)
def test_create_completed_visit_rejects_invalid_field(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, field_name, value
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = completed_body(client_id, service_id)
    body[field_name] = value
    visits_before = count_visits(migrated_cursor)
    notes_before = count_visit_notes(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = api_client.post(COMPLETED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_visits(migrated_cursor) == visits_before
    assert count_visit_notes(migrated_cursor) == notes_before


@pytest.mark.parametrize(
    "field_name, value, expected_text",
    [
        ("distance_km", "12.50", "12.50"),
        ("distance_km", "0", "0.00"),
        ("distance_km", "99999999.99", "99999999.99"),
        ("price", "35.50", "35.50"),
        ("price", "0.01", "0.01"),
        ("price", "99999999.99", "99999999.99"),
    ],
    ids=[
        "distance_two_decimals",
        "distance_zero",
        "distance_maximum",
        "price_two_decimals",
        "price_one_cent",
        "price_maximum",
    ],
)
def test_create_completed_visit_keeps_decimal_precision(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids,
    field_name, value, expected_text
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = completed_body(client_id, service_id)
    body[field_name] = value

    with as_user(user_ids["worker"]):
        response = api_client.post(COMPLETED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_201_CREATED

    visit = fetch_visit_row(migrated_cursor, response.json()["id"])

    assert str(visit[field_name]) == expected_text


def test_create_completed_visit_copies_service_default_rate(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service_with_rate(migrated_cursor, user_ids["worker"], Decimal("42.00"))

    with as_user(user_ids["worker"]):
        response = api_client.post(COMPLETED_VISITS_URL, json=completed_body(client_id, service_id))

    assert response.status_code == status.HTTP_201_CREATED

    visit = fetch_visit_row(migrated_cursor, response.json()["id"])

    assert str(visit["price"]) == "42.00"


def test_create_completed_visit_stores_note_with_creator(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = completed_body(client_id, service_id)
    body["note"] = "  Visit note text  "

    with as_user(user_ids["worker"]):
        response = api_client.post(COMPLETED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_201_CREATED

    visit_id = response.json()["id"]
    migrated_cursor.execute(
        "SELECT visit_id, content, created_by_user_id FROM visit_notes WHERE visit_id = %s",
        (visit_id,),
    )
    rows = migrated_cursor.fetchall()

    assert rows == [(visit_id, "Visit note text", user_ids["worker"])]


def test_create_completed_visit_whitespace_note_is_not_saved(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = completed_body(client_id, service_id)
    body["note"] = "   "

    with as_user(user_ids["worker"]):
        response = api_client.post(COMPLETED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_201_CREATED
    assert count_visit_notes(migrated_cursor) == 0


def test_create_completed_visit_rolls_back_when_note_fails(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, monkeypatch
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = completed_body(client_id, service_id)
    body["note"] = "Visit note"
    visits_before = count_visits(migrated_cursor)

    def failing_note_insert(*args, **kwargs):
        raise RuntimeError("Simulated note failure")

    monkeypatch.setattr("carelog.services.visits.insert_visit_note", failing_note_insert)

    with as_user(user_ids["worker"]):
        with pytest.raises(RuntimeError):
            api_client.post(COMPLETED_VISITS_URL, json=body)

    assert count_visits(migrated_cursor) == visits_before
    assert count_visit_notes(migrated_cursor) == 0


@pytest.mark.parametrize("field_name", ["description", "note"])
def test_create_completed_visit_rejects_lone_surrogate(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, field_name
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = completed_body(client_id, service_id)
    body[field_name] = "\ud800"
    visits_before = count_visits(migrated_cursor)

    # json.dumps writes the lone surrogate as a JSON escape, so the raw
    # request content contains the escape text.
    with as_user(user_ids["worker"]):
        response = api_client.post(
            COMPLETED_VISITS_URL,
            content=json.dumps(body),
            headers={"Content-Type": "application/json"},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_visits(migrated_cursor) == visits_before


@pytest.mark.parametrize(
    "field_name",
    [
        "user_id",
        "created_by_user_id",
        "updated_by_user_id",
        "status",
        "priority",
        "planned_date",
        "legs",
    ],
)
def test_create_completed_visit_rejects_extra_fields(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, field_name
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    extra_values = {
        "user_id": user_ids["other_worker"],
        "created_by_user_id": user_ids["other_worker"],
        "updated_by_user_id": user_ids["admin"],
        "status": "planned",
        "priority": 1,
        "planned_date": "2024-05-10",
        "legs": [{"distance_km": "1.00"}],
    }
    body = completed_body(client_id, service_id)
    body[field_name] = extra_values[field_name]
    visits_before = count_visits(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = api_client.post(COMPLETED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_visits(migrated_cursor) == visits_before


@pytest.mark.parametrize("client_id", [999999, 2147483647])
def test_create_completed_visit_nonexistent_client(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, client_id
):
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    visits_before = count_visits(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = api_client.post(COMPLETED_VISITS_URL, json=completed_body(client_id, service_id))

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Client not found"}
    assert count_visits(migrated_cursor) == visits_before


@pytest.mark.parametrize(
    "price_text",
    ["10.00", None],
    ids=["with_price", "without_price"],
)
def test_create_completed_visit_nonexistent_service(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, price_text
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    body = completed_body(client_id, 999999)
    if price_text is not None:
        body["price"] = price_text
    visits_before = count_visits(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = api_client.post(COMPLETED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Service not found"}
    assert count_visits(migrated_cursor) == visits_before


def test_create_completed_visit_rejects_archived_client(
    api_client, as_user, visits_api_database, migrated_cursor, connect_to_test_postgres,
    monkeypatch, user_ids
):
    database = migrated_cursor.connection.info.dbname

    def get_test_connection():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr("carelog.services.clients.get_postgres_connection", get_test_connection)

    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    assert archive_client(user_ids["admin"], client_id) is True
    visits_before = count_visits(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = api_client.post(COMPLETED_VISITS_URL, json=completed_body(client_id, service_id))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_visits(migrated_cursor) == visits_before


def test_create_completed_visit_unknown_user(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    unknown_user_id = max(user_ids.values()) + 1000
    visits_before = count_visits(migrated_cursor)

    with as_user(unknown_user_id):
        response = api_client.post(COMPLETED_VISITS_URL, json=completed_body(client_id, service_id))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}
    assert count_visits(migrated_cursor) == visits_before


@pytest.mark.parametrize(
    "settings",
    [{}, {"CARELOG_ENV": "production"}],
    ids=["no_settings", "not_development"],
)
def test_create_completed_visit_unauthenticated(api_client, monkeypatch, settings):
    def fixed_settings(path):
        return settings

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", fixed_settings)
    monkeypatch.setattr("carelog.api.v1.routers.visits.add_completed_visit", unexpected_service_call)

    response = api_client.post(COMPLETED_VISITS_URL, json=completed_body(1, 1))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_create_completed_visit_inactive_user(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, role
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    inactive_id = insert_user(migrated_cursor, f"inactive.completed.{role}@example.com", role, False)
    visits_before = count_visits(migrated_cursor)

    with as_user(inactive_id):
        response = api_client.post(COMPLETED_VISITS_URL, json=completed_body(client_id, service_id))

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}
    assert count_visits(migrated_cursor) == visits_before


def test_create_completed_visit_validation_error_does_not_echo_input(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = completed_body(client_id, service_id)
    body["duration_minutes"] = 0
    body["description"] = "Secret visit text"
    body["note"] = "Secret note text"

    with as_user(user_ids["worker"]):
        response = api_client.post(COMPLETED_VISITS_URL, json=body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert "Secret" not in response.text


def test_created_completed_visit_is_not_listed_as_planned(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    planned_id, _, _ = insert_planned_visit_row(
        migrated_cursor, user_ids["worker"], "Planned", planned_week=date(2024, 5, 6)
    )
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        create_response = api_client.post(COMPLETED_VISITS_URL, json=completed_body(client_id, service_id))
        list_response = api_client.get(PLANNED_VISITS_URL)

    assert create_response.status_code == status.HTTP_201_CREATED
    assert list_response.status_code == status.HTTP_200_OK

    returned_ids = []

    for visit in list_response.json():
        returned_ids.append(visit["id"])

    assert returned_ids == [planned_id]
    assert create_response.json()["id"] not in returned_ids


def test_create_completed_visit_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    responses = document["paths"][COMPLETED_VISITS_URL]["post"]["responses"]

    assert responses["201"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/VisitCreateResponse"
    }
    assert responses["401"]["description"] == "Authentication required"
    assert responses["403"]["description"] == "Forbidden"
    assert responses["404"]["description"] == "Client or service not found"
    assert responses["422"]["description"] == "Invalid input"


# GET /visits/{visit_id}


EXPECTED_VISIT_FIELDS = {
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


def visit_url(visit_id):
    return f"/api/v1/visits/{visit_id}"


def block_get_visit_call(monkeypatch):
    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.v1.routers.visits.get_visit", unexpected_service_call)


def test_get_visit_planned_success_for_worker(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    # Arrange
    visit_id, client_id, service_id = insert_planned_visit_row(
        migrated_cursor,
        user_ids["worker"],
        "Morning visit",
        planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 9),
        planned_at=datetime(2026, 12, 9, 8, 0),
        planned_duration_minutes=60,
        price=Decimal("35.50"),
    )

    # Act
    with as_user(user_ids["worker"]):
        response = api_client.get(visit_url(visit_id))

    # Assert
    assert response.status_code == status.HTTP_200_OK

    body = response.json()

    assert body["id"] == visit_id
    assert body["client_id"] == client_id
    assert body["service_id"] == service_id
    assert body["status"] == "planned"
    assert body["priority"] == 2
    assert body["planned_week"] == "2026-12-07"
    assert body["planned_date"] == "2026-12-09"
    assert parse_utc_timestamp(body["planned_at"]) == datetime(2026, 12, 9, 8, 0, tzinfo=timezone.utc)
    assert body["planned_duration_minutes"] == 60
    assert body["description"] == "Morning visit"
    assert body["price"] == "35.50"
    assert body["completed_date"] is None
    assert body["duration_minutes"] is None
    assert body["started_at"] is None
    assert body["ended_at"] is None
    assert body["distance_km"] is None


def test_get_visit_completed_success_for_worker(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    # Arrange
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    plus_three = timezone(timedelta(hours=3))
    visit_id = add_completed_visit(
        user_ids["worker"],
        client_id,
        service_id,
        started_at=datetime(2024, 5, 10, 8, 0, tzinfo=plus_three),
        ended_at=datetime(2024, 5, 10, 9, 30, tzinfo=plus_three),
        description="Shopping help",
        distance_km=Decimal("12.50"),
        price=Decimal("35.50"),
    )

    # Act
    with as_user(user_ids["worker"]):
        response = api_client.get(visit_url(visit_id))

    # Assert
    assert response.status_code == status.HTTP_200_OK

    body = response.json()

    assert body["id"] == visit_id
    assert body["client_id"] == client_id
    assert body["service_id"] == service_id
    assert body["status"] == "completed"
    assert body["planned_week"] is None
    assert body["planned_date"] is None
    assert body["planned_at"] is None
    assert body["planned_duration_minutes"] is None
    assert body["completed_date"] == "2024-05-10"
    assert body["duration_minutes"] == 90
    assert body["description"] == "Shopping help"
    assert body["distance_km"] == "12.50"
    assert body["price"] == "35.50"


def test_get_visit_cancelled_success_for_worker(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, client_id, service_id = insert_planned_visit_row(
        migrated_cursor,
        user_ids["worker"],
        "Cancelled visit",
        status_value="cancelled",
        planned_week=date(2026, 12, 7),
        price=Decimal("20.00"),
    )

    with as_user(user_ids["worker"]):
        response = api_client.get(visit_url(visit_id))

    assert response.status_code == status.HTTP_200_OK

    body = response.json()

    assert body["id"] == visit_id
    assert body["client_id"] == client_id
    assert body["service_id"] == service_id
    assert body["status"] == "cancelled"
    assert body["planned_week"] == "2026-12-07"
    assert body["price"] == "20.00"


def test_get_visit_admin_sees_any_worker_visit(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    other_planned_id, _, _ = insert_planned_visit_row(
        migrated_cursor, user_ids["other_worker"], "Other planned", planned_week=date(2026, 12, 7)
    )
    other_completed_id = add_completed_visit(
        user_ids["other_worker"],
        insert_client(migrated_cursor, user_ids["other_worker"]),
        insert_service(migrated_cursor, user_ids["other_worker"]),
        completed_date=date(2024, 5, 10),
    )

    with as_user(user_ids["admin"]):
        planned_response = api_client.get(visit_url(other_planned_id))
        completed_response = api_client.get(visit_url(other_completed_id))

    assert planned_response.status_code == status.HTTP_200_OK
    assert planned_response.json()["id"] == other_planned_id
    assert planned_response.json()["status"] == "planned"
    assert completed_response.status_code == status.HTTP_200_OK
    assert completed_response.json()["id"] == other_completed_id
    assert completed_response.json()["status"] == "completed"


def test_get_visit_response_has_only_approved_fields(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    planned_id, _, _ = insert_planned_visit_row(
        migrated_cursor, user_ids["worker"], "Planned", planned_week=date(2026, 12, 7)
    )
    completed_id = add_completed_visit(
        user_ids["worker"],
        insert_client(migrated_cursor, user_ids["worker"]),
        insert_service(migrated_cursor, user_ids["worker"]),
        completed_date=date(2024, 5, 10),
    )

    with as_user(user_ids["worker"]):
        planned_response = api_client.get(visit_url(planned_id))
        completed_response = api_client.get(visit_url(completed_id))

    assert planned_response.status_code == status.HTTP_200_OK
    assert completed_response.status_code == status.HTTP_200_OK
    assert set(planned_response.json()) == EXPECTED_VISIT_FIELDS
    assert set(completed_response.json()) == EXPECTED_VISIT_FIELDS


def test_get_visit_returns_utc_timestamps(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    # 10:30 at +02:00 is 08:30 UTC for a planned time.
    # 08:00 at +03:00 is 05:00 UTC for an actual start time.
    plus_two = timezone(timedelta(hours=2))
    plus_three = timezone(timedelta(hours=3))
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])

    planned_id = add_planned_visit(
        user_ids["worker"],
        client_id,
        service_id,
        planned_at=datetime(2026, 12, 10, 10, 30, tzinfo=plus_two),
    )
    completed_id = add_completed_visit(
        user_ids["worker"],
        client_id,
        service_id,
        started_at=datetime(2024, 5, 10, 8, 0, tzinfo=plus_three),
        ended_at=datetime(2024, 5, 10, 9, 30, tzinfo=plus_three),
    )

    with as_user(user_ids["worker"]):
        planned_response = api_client.get(visit_url(planned_id))
        completed_response = api_client.get(visit_url(completed_id))

    planned_body = planned_response.json()
    completed_body = completed_response.json()

    assert parse_utc_timestamp(planned_body["planned_at"]) == datetime(
        2026, 12, 10, 8, 30, tzinfo=timezone.utc
    )
    assert parse_utc_timestamp(completed_body["started_at"]) == datetime(
        2024, 5, 10, 5, 0, tzinfo=timezone.utc
    )
    assert parse_utc_timestamp(completed_body["ended_at"]) == datetime(
        2024, 5, 10, 6, 30, tzinfo=timezone.utc
    )


def test_get_visit_returns_decimals_as_strings(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    visit_id = add_completed_visit(
        user_ids["worker"],
        client_id,
        service_id,
        completed_date=date(2024, 5, 10),
        distance_km=Decimal("12.50"),
        price=Decimal("0.01"),
    )

    with as_user(user_ids["worker"]):
        response = api_client.get(visit_url(visit_id))

    assert response.status_code == status.HTTP_200_OK

    body = response.json()

    assert type(body["distance_km"]) is str
    assert type(body["price"]) is str
    assert body["distance_km"] == "12.50"
    assert body["price"] == "0.01"


@pytest.mark.parametrize(
    "visit_id_text",
    ["0", "-1", "2147483648", "abc"],
    ids=["zero", "negative", "above_int_max", "text"],
)
def test_get_visit_rejects_invalid_id(
    api_client, as_user, visits_api_database, user_ids, monkeypatch, visit_id_text
):
    block_get_visit_call(monkeypatch)

    with as_user(user_ids["worker"]):
        response = api_client.get(visit_url(visit_id_text))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize("visit_id", [999999, 2147483647])
def test_get_visit_missing_returns_404(
    api_client, as_user, visits_api_database, user_ids, visit_id
):
    with as_user(user_ids["worker"]):
        response = api_client.get(visit_url(visit_id))

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Visit not found"}


def test_get_visit_other_worker_gets_same_404_as_missing(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    other_visit_id, _, _ = insert_planned_visit_row(
        migrated_cursor, user_ids["other_worker"], "Other visit", planned_week=date(2026, 12, 7)
    )
    admin_id = user_ids["admin"]
    other_worker_id = user_ids["other_worker"]

    with as_user(user_ids["worker"]):
        other_response = api_client.get(visit_url(other_visit_id))
        missing_response = api_client.get(visit_url(999999))
        overridden_response = api_client.get(
            visit_url(other_visit_id),
            params={"actor_user_id": admin_id, "user_id": other_worker_id, "role": "admin"},
        )

    assert other_response.status_code == status.HTTP_404_NOT_FOUND
    assert other_response.json() == {"detail": "Visit not found"}
    assert other_response.status_code == missing_response.status_code
    assert other_response.text == missing_response.text
    assert overridden_response.status_code == status.HTTP_404_NOT_FOUND
    assert overridden_response.text == missing_response.text


def test_get_visit_does_not_shadow_planned_list(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    planned_id, _, _ = insert_planned_visit_row(
        migrated_cursor, user_ids["worker"], "Planned", planned_week=date(2026, 12, 7)
    )

    with as_user(user_ids["worker"]):
        response = api_client.get(PLANNED_VISITS_URL)

    assert response.status_code == status.HTTP_200_OK

    body = response.json()

    assert type(body) is list

    returned_ids = []

    for visit in body:
        returned_ids.append(visit["id"])

    assert returned_ids == [planned_id]


def test_get_visit_unknown_user(
    api_client, as_user, visits_api_database, user_ids
):
    unknown_user_id = max(user_ids.values()) + 1000

    with as_user(unknown_user_id):
        response = api_client.get(visit_url(1))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize(
    "settings",
    [{}, {"CARELOG_ENV": "production"}],
    ids=["no_settings", "not_development"],
)
def test_get_visit_unauthenticated(api_client, monkeypatch, settings):
    def fixed_settings(path):
        return settings

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", fixed_settings)
    block_get_visit_call(monkeypatch)

    response = api_client.get(visit_url(1))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_get_visit_inactive_user(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, role
):
    inactive_id = insert_user(migrated_cursor, f"inactive.get.visit.{role}@example.com", role, False)

    with as_user(inactive_id):
        response = api_client.get(visit_url(1))

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_get_visit_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    operation = document["paths"]["/api/v1/visits/{visit_id}"]["get"]
    responses = operation["responses"]

    assert responses["200"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/VisitResponse"
    }
    assert responses["401"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/AuthenticationRequiredResponse"
    }
    assert responses["403"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/ForbiddenResponse"
    }
    assert responses["404"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/VisitNotFoundResponse"
    }
    assert responses["422"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/InvalidInputResponse"
    }


# PATCH /visits/{visit_id}


def block_update_visit_call(monkeypatch):
    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.v1.routers.visits.update_visit", unexpected_service_call)


def scheduled_planned_visit(cursor, owner_id):
    # A planned visit with a day, a time, a duration and a price.
    # The time 08:00 UTC is 10:00 in Helsinki on the planned day.
    return insert_planned_visit_row(
        cursor,
        owner_id,
        "Scheduled visit",
        planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 9),
        planned_at=datetime(2026, 12, 9, 8, 0),
        planned_duration_minutes=60,
        price=Decimal("35.50"),
    )


def test_update_visit_single_field_for_worker(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.patch(visit_url(visit_id), json={"priority": 1})

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert response.content == b""

    after = fetch_visit_row(migrated_cursor, visit_id)
    expected = dict(before)
    expected.update({"priority": 1, "updated_by_user_id": user_ids["worker"]})

    assert after == expected


def test_update_visit_multiple_fields_for_worker(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    new_service_id = insert_service(migrated_cursor, user_ids["worker"])
    body = {
        "service_id": new_service_id,
        "priority": 1,
        "planned_at": "2026-12-14T10:30:00+02:00",
        "planned_duration_minutes": 45,
        "description": "  New text  ",
    }

    with as_user(user_ids["worker"]):
        response = api_client.patch(visit_url(visit_id), json=body)

    assert response.status_code == status.HTTP_204_NO_CONTENT

    after = fetch_visit_row(migrated_cursor, visit_id)

    assert after["service_id"] == new_service_id
    assert after["priority"] == 1
    assert after["planned_at"] == datetime(2026, 12, 14, 8, 30)
    assert after["planned_date"] == date(2026, 12, 14)
    assert after["planned_week"] == date(2026, 12, 14)
    assert after["planned_duration_minutes"] == 45
    assert after["description"] == "New text"
    assert str(after["price"]) == "35.50"
    assert after["user_id"] == user_ids["worker"]
    assert after["created_by_user_id"] == user_ids["worker"]
    assert after["updated_by_user_id"] == user_ids["worker"]


def test_update_visit_admin_updates_other_worker_visit(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["other_worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["admin"]):
        response = api_client.patch(
            visit_url(visit_id),
            json={"priority": 3, "description": "Admin change"},
        )

    assert response.status_code == status.HTTP_204_NO_CONTENT

    after = fetch_visit_row(migrated_cursor, visit_id)
    expected = dict(before)
    expected.update({
        "priority": 3,
        "description": "Admin change",
        "updated_by_user_id": user_ids["admin"],
    })

    assert after == expected
    assert after["user_id"] == user_ids["other_worker"]
    assert after["created_by_user_id"] == user_ids["other_worker"]


def test_update_visit_omitted_fields_keep_values(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    # Planned visits have no distance in the API. A value is set directly
    # in the row, to check that the update does not touch it.
    migrated_cursor.execute(
        "UPDATE visits SET distance_km = %s WHERE id = %s",
        (Decimal("12.50"), visit_id),
    )
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.patch(visit_url(visit_id), json={"description": "Only text"})

    assert response.status_code == status.HTTP_204_NO_CONTENT

    after = fetch_visit_row(migrated_cursor, visit_id)
    expected = dict(before)
    expected.update({"description": "Only text", "updated_by_user_id": user_ids["worker"]})

    assert after == expected
    assert str(after["price"]) == "35.50"
    assert str(after["distance_km"]) == "12.50"
    assert after["planned_at"] == datetime(2026, 12, 9, 8, 0)
    assert after["planned_date"] == date(2026, 12, 9)
    assert after["planned_week"] == date(2026, 12, 7)


def test_update_visit_null_clears_description_duration_and_time(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.patch(
            visit_url(visit_id),
            json={"description": None, "planned_duration_minutes": None, "planned_at": None},
        )

    assert response.status_code == status.HTTP_204_NO_CONTENT

    after = fetch_visit_row(migrated_cursor, visit_id)
    expected = dict(before)
    expected.update({
        "description": None,
        "planned_duration_minutes": None,
        "planned_at": None,
        "updated_by_user_id": user_ids["worker"],
    })

    assert after == expected


def test_update_visit_null_clears_date_and_time(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        response = api_client.patch(
            visit_url(visit_id),
            json={"planned_date": None, "planned_at": None},
        )

    assert response.status_code == status.HTTP_204_NO_CONTENT

    after = fetch_visit_row(migrated_cursor, visit_id)

    assert after["planned_date"] is None
    assert after["planned_at"] is None
    assert after["planned_week"] == date(2026, 12, 7)


def test_update_planned_at_moves_day_and_week(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        response = api_client.patch(
            visit_url(visit_id),
            json={"planned_at": "2026-12-14T10:30:00+02:00"},
        )

    assert response.status_code == status.HTTP_204_NO_CONTENT

    after = fetch_visit_row(migrated_cursor, visit_id)

    # 10:30 at +02:00 is 08:30 UTC, and the Helsinki day is 2026-12-14.
    assert after["planned_at"] == datetime(2026, 12, 14, 8, 30)
    assert after["planned_date"] == date(2026, 12, 14)
    assert after["planned_week"] == date(2026, 12, 14)


def test_update_planned_at_uses_helsinki_day_at_midnight(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        response = api_client.patch(
            visit_url(visit_id),
            json={"planned_at": "2026-12-10T00:30:00+02:00"},
        )

    assert response.status_code == status.HTTP_204_NO_CONTENT

    after = fetch_visit_row(migrated_cursor, visit_id)

    # 00:30 in Helsinki on 2026-12-10 is 22:30 UTC on the day before.
    assert after["planned_at"] == datetime(2026, 12, 9, 22, 30)
    assert after["planned_date"] == date(2026, 12, 10)
    assert after["planned_week"] == date(2026, 12, 7)


def test_update_planned_date_moves_week(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = insert_planned_visit_row(
        migrated_cursor,
        user_ids["worker"],
        "Day only",
        planned_week=date(2026, 12, 7),
        planned_date=date(2026, 12, 9),
    )

    with as_user(user_ids["worker"]):
        response = api_client.patch(visit_url(visit_id), json={"planned_date": "2026-12-14"})

    assert response.status_code == status.HTTP_204_NO_CONTENT

    after = fetch_visit_row(migrated_cursor, visit_id)

    assert after["planned_date"] == date(2026, 12, 14)
    assert after["planned_week"] == date(2026, 12, 14)


def test_update_planned_date_with_cleared_time_moves_day(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        response = api_client.patch(
            visit_url(visit_id),
            json={"planned_date": "2026-12-10", "planned_at": None},
        )

    assert response.status_code == status.HTTP_204_NO_CONTENT

    after = fetch_visit_row(migrated_cursor, visit_id)

    assert after["planned_date"] == date(2026, 12, 10)
    assert after["planned_at"] is None
    assert after["planned_week"] == date(2026, 12, 7)


def test_update_planned_week_alone_on_week_only_visit(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = insert_planned_visit_row(
        migrated_cursor, user_ids["worker"], "Week only", planned_week=date(2026, 12, 7)
    )

    with as_user(user_ids["worker"]):
        response = api_client.patch(visit_url(visit_id), json={"planned_week": "2026-12-14"})

    assert response.status_code == status.HTTP_204_NO_CONTENT

    after = fetch_visit_row(migrated_cursor, visit_id)

    assert after["planned_week"] == date(2026, 12, 14)
    assert after["planned_date"] is None


def test_update_clear_time_keeps_day(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        response = api_client.patch(visit_url(visit_id), json={"planned_at": None})

    assert response.status_code == status.HTTP_204_NO_CONTENT

    after = fetch_visit_row(migrated_cursor, visit_id)

    assert after["planned_at"] is None
    assert after["planned_date"] == date(2026, 12, 9)
    assert after["planned_week"] == date(2026, 12, 7)


@pytest.mark.parametrize(
    "body",
    [
        {"planned_date": "2026-12-10"},
        {"planned_week": "2026-12-08"},
        {"planned_week": "2026-12-14"},
        {"planned_date": "2026-12-15", "planned_week": "2026-12-07"},
        {"planned_at": "2026-12-10T10:30:00+02:00", "planned_date": "2026-12-11"},
        {"planned_at": "2026-12-10T10:30:00+02:00", "planned_week": "2026-12-14"},
        {"planned_date": None},
        {"planned_week": None},
        {"planned_week": None, "planned_date": None, "planned_at": None},
        {"planned_at": "2026-12-10T10:30:00"},
        {"planned_at": "0001-01-01T00:00:00+14:00"},
        {"planned_at": "9999-12-31T23:59:00-14:00"},
        {"planned_week": "not-a-date"},
    ],
    ids=[
        "date_change_keeps_old_time",
        "non_monday_week",
        "week_conflicts_with_date",
        "date_conflicts_with_week",
        "time_conflicts_with_date",
        "time_conflicts_with_week",
        "clear_date_keeps_time",
        "clear_week_keeps_date",
        "clear_whole_schedule",
        "naive_time",
        "time_at_lower_year_edge",
        "time_at_upper_year_edge",
        "invalid_week_text",
    ],
)
def test_update_visit_rejects_invalid_schedule(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, body
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.patch(visit_url(visit_id), json=body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


UPDATE_INVALID_FIELD_CASES = [
    ("service_id", None),
    ("service_id", 0),
    ("service_id", -1),
    ("service_id", 2147483648),
    ("service_id", "1"),
    ("service_id", True),
    ("priority", None),
    ("priority", 0),
    ("priority", 4),
    ("priority", "2"),
    ("priority", True),
    ("planned_duration_minutes", 0),
    ("planned_duration_minutes", -5),
    ("planned_duration_minutes", 2147483648),
    ("planned_duration_minutes", "60"),
    ("planned_duration_minutes", True),
    ("description", "Bad\u0000text"),
    ("description", "a" * 65536),
    ("description", 123),
]

UPDATE_INVALID_FIELD_IDS = [
    "service_id_null",
    "service_id_zero",
    "service_id_negative",
    "service_id_above_int_max",
    "service_id_string",
    "service_id_bool",
    "priority_null",
    "priority_zero",
    "priority_above_range",
    "priority_string",
    "priority_bool",
    "duration_zero",
    "duration_negative",
    "duration_above_int_max",
    "duration_string",
    "duration_bool",
    "description_null_character",
    "description_too_long",
    "description_not_string",
]


@pytest.mark.parametrize("field_name, value", UPDATE_INVALID_FIELD_CASES, ids=UPDATE_INVALID_FIELD_IDS)
def test_update_visit_rejects_invalid_field(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, field_name, value
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.patch(visit_url(visit_id), json={field_name: value})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


def test_update_visit_rejects_lone_surrogate_description(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    # json.dumps writes the lone surrogate as a JSON escape, so the raw
    # request content contains the escape text.
    with as_user(user_ids["worker"]):
        response = api_client.patch(
            visit_url(visit_id),
            content=json.dumps({"description": "\ud800"}),
            headers={"Content-Type": "application/json"},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


@pytest.mark.parametrize(
    "field_name",
    [
        "client_id",
        "status",
        "user_id",
        "created_by_user_id",
        "updated_by_user_id",
        "price",
        "distance_km",
        "completed_date",
        "note",
    ],
)
def test_update_visit_rejects_protected_fields(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, field_name
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)
    extra_values = {
        "client_id": 1,
        "status": "completed",
        "user_id": user_ids["other_worker"],
        "created_by_user_id": user_ids["other_worker"],
        "updated_by_user_id": user_ids["admin"],
        "price": "10.00",
        "distance_km": "1.00",
        "completed_date": "2024-05-10",
        "note": "Visit note",
    }

    with as_user(user_ids["worker"]):
        response = api_client.patch(visit_url(visit_id), json={field_name: extra_values[field_name]})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


def test_update_visit_rejects_empty_body(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.patch(visit_url(visit_id), json={})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


def test_update_visit_validation_error_does_not_echo_input(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        response = api_client.patch(
            visit_url(visit_id),
            json={"priority": 9, "description": "Secret visit text"},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert "Secret" not in response.text


def test_update_completed_visit_is_rejected(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    visit_id = add_completed_visit(
        user_ids["worker"],
        client_id,
        service_id,
        completed_date=date(2024, 5, 10),
    )
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.patch(visit_url(visit_id), json={"priority": 1})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


def test_update_cancelled_visit_is_rejected(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = insert_planned_visit_row(
        migrated_cursor,
        user_ids["worker"],
        "Cancelled",
        status_value="cancelled",
        planned_week=date(2026, 12, 7),
    )
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.patch(visit_url(visit_id), json={"priority": 1})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


def test_update_visit_nonexistent_service_rolls_back(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    # The description is in the same request, so it must not be saved either.
    with as_user(user_ids["worker"]):
        response = api_client.patch(
            visit_url(visit_id),
            json={"service_id": 999999, "description": "Changed"},
        )

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Service not found"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


@pytest.mark.parametrize("visit_id", [999999, 2147483647])
def test_update_visit_missing_returns_404(
    api_client, as_user, visits_api_database, user_ids, visit_id
):
    with as_user(user_ids["worker"]):
        response = api_client.patch(visit_url(visit_id), json={"priority": 1})

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Visit not found"}


def test_update_visit_other_worker_gets_same_404_and_row_is_unchanged(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    other_visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["other_worker"])
    before = fetch_visit_row(migrated_cursor, other_visit_id)
    admin_id = user_ids["admin"]
    other_worker_id = user_ids["other_worker"]

    with as_user(user_ids["worker"]):
        other_response = api_client.patch(visit_url(other_visit_id), json={"priority": 1})
        missing_response = api_client.patch(visit_url(999999), json={"priority": 1})
        overridden_response = api_client.patch(
            visit_url(other_visit_id),
            json={"priority": 1},
            params={"actor_user_id": admin_id, "user_id": other_worker_id, "role": "admin"},
        )

    assert other_response.status_code == status.HTTP_404_NOT_FOUND
    assert other_response.json() == {"detail": "Visit not found"}
    assert other_response.status_code == missing_response.status_code
    assert other_response.text == missing_response.text
    assert overridden_response.text == missing_response.text
    assert fetch_visit_row(migrated_cursor, other_visit_id) == before


@pytest.mark.parametrize("visit_id_text", ["0", "-1", "2147483648", "abc"], ids=["zero", "negative", "above_int_max", "text"])
def test_update_visit_rejects_invalid_id(
    api_client, as_user, visits_api_database, user_ids, monkeypatch, visit_id_text
):
    block_update_visit_call(monkeypatch)

    with as_user(user_ids["worker"]):
        response = api_client.patch(visit_url(visit_id_text), json={"priority": 1})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


def test_update_visit_planned_path_is_not_a_visit_id(
    api_client, as_user, visits_api_database, user_ids, monkeypatch
):
    block_update_visit_call(monkeypatch)

    with as_user(user_ids["worker"]):
        response = api_client.patch(PLANNED_VISITS_URL, json={"priority": 1})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


def test_update_visit_does_not_affect_create_routes(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        planned_response = api_client.post(PLANNED_VISITS_URL, json=valid_body(client_id, service_id))
        completed_response = api_client.post(COMPLETED_VISITS_URL, json=completed_body(client_id, service_id))

    assert planned_response.status_code == status.HTTP_201_CREATED
    assert completed_response.status_code == status.HTTP_201_CREATED


def test_update_visit_unknown_user(
    api_client, as_user, visits_api_database, user_ids
):
    unknown_user_id = max(user_ids.values()) + 1000

    with as_user(unknown_user_id):
        response = api_client.patch(visit_url(1), json={"priority": 1})

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize(
    "settings",
    [{}, {"CARELOG_ENV": "production"}],
    ids=["no_settings", "not_development"],
)
def test_update_visit_unauthenticated(api_client, monkeypatch, settings):
    def fixed_settings(path):
        return settings

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", fixed_settings)
    block_update_visit_call(monkeypatch)

    response = api_client.patch(visit_url(1), json={"priority": 1})

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_update_visit_inactive_user(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, role
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)
    inactive_id = insert_user(migrated_cursor, f"inactive.update.visit.{role}@example.com", role, False)

    with as_user(inactive_id):
        response = api_client.patch(visit_url(visit_id), json={"priority": 1})

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


def test_update_visit_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    operation = document["paths"]["/api/v1/visits/{visit_id}"]["patch"]
    responses = operation["responses"]

    assert operation["requestBody"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/VisitUpdate"
    }
    assert "204" in responses
    assert "content" not in responses["204"]
    assert responses["401"]["description"] == "Authentication required"
    assert responses["403"]["description"] == "Forbidden"
    assert responses["404"]["description"] == "Visit or service not found"
    assert responses["422"]["description"] == "Invalid input"


# POST /visits/{visit_id}/complete


def complete_url(visit_id):
    return f"/api/v1/visits/{visit_id}/complete"


def block_complete_visit_call(monkeypatch):
    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.v1.routers.visits.complete_visit", unexpected_service_call)


def fetch_visit_notes(cursor, visit_id):
    cursor.execute(
        "SELECT visit_id, content, created_by_user_id FROM visit_notes WHERE visit_id = %s",
        (visit_id,),
    )
    return cursor.fetchall()


def past_planned_visit(cursor, owner_id):
    # A planned visit of the week of 2024-05-06, for 2024-05-10 at 08:30
    # Helsinki time, which is 05:30 UTC. It has a price and a duration.
    return insert_planned_visit_row(
        cursor,
        owner_id,
        "Past visit",
        planned_week=date(2024, 5, 6),
        planned_date=date(2024, 5, 10),
        planned_at=datetime(2024, 5, 10, 5, 30),
        planned_duration_minutes=60,
        price=Decimal("35.50"),
    )


def test_complete_visit_with_empty_body_uses_planned_date(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.post(complete_url(visit_id), json={})

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert response.content == b""

    after = fetch_visit_row(migrated_cursor, visit_id)
    expected = dict(before)
    expected.update({
        "status": "completed",
        "completed_date": date(2024, 5, 10),
        "updated_by_user_id": user_ids["worker"],
    })

    # Actual times and duration stay unknown.
    assert after == expected
    assert after["started_at"] is None
    assert after["ended_at"] is None
    assert after["duration_minutes"] is None


def test_complete_visit_default_day_from_planned_at_in_helsinki(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    # 2024-05-09 21:30 UTC is 2024-05-10 00:30 in Helsinki, so the day is the 10th.
    visit_id, _, _ = insert_planned_visit_row(
        migrated_cursor,
        user_ids["worker"],
        "Time only",
        planned_week=date(2024, 5, 6),
        planned_at=datetime(2024, 5, 9, 21, 30),
    )

    with as_user(user_ids["worker"]):
        response = api_client.post(complete_url(visit_id), json={})

    assert response.status_code == status.HTTP_204_NO_CONTENT

    after = fetch_visit_row(migrated_cursor, visit_id)

    assert after["status"] == "completed"
    assert after["completed_date"] == date(2024, 5, 10)
    assert after["started_at"] is None
    assert after["ended_at"] is None
    assert after["duration_minutes"] is None


# 2026-12-04 22:30 UTC is 2026-12-05 00:30 in Helsinki, so the UTC date
# and the Helsinki date differ. The clock is fixed to this instant.
FIXED_CLOCK_INSTANT = datetime(2026, 12, 4, 22, 30, tzinfo=timezone.utc)


class RealDatetimeMeta(type):
    # The service checks isinstance(value, datetime). A subclass alone
    # would reject real datetime objects, so the check is passed on to
    # the real datetime class.
    def __instancecheck__(cls, instance):
        return isinstance(instance, datetime)


class FixedClockDatetime(datetime, metaclass=RealDatetimeMeta):

    @classmethod
    def now(cls, tz=None):
        if tz is None:
            return FIXED_CLOCK_INSTANT.replace(tzinfo=None)

        return FIXED_CLOCK_INSTANT.astimezone(tz)


@pytest.fixture
def fixed_clock(monkeypatch):
    monkeypatch.setattr("carelog.services.visits.datetime", FixedClockDatetime)


def test_complete_visit_week_only_plan_uses_today(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, fixed_clock
):
    visit_id, _, _ = insert_planned_visit_row(
        migrated_cursor, user_ids["worker"], "Week only", planned_week=date(2024, 5, 6)
    )

    with as_user(user_ids["worker"]):
        response = api_client.post(complete_url(visit_id), json={})

    assert response.status_code == status.HTTP_204_NO_CONTENT

    after = fetch_visit_row(migrated_cursor, visit_id)

    # Helsinki date of the fixed instant, not the UTC date (2026-12-04).
    assert after["status"] == "completed"
    assert after["completed_date"] == date(2026, 12, 5)
    assert after["duration_minutes"] is None


def test_complete_visit_keeps_plan_price_and_distance(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, client_id, service_id = past_planned_visit(migrated_cursor, user_ids["worker"])
    # Planned visits have no distance in the API. A value is set directly
    # in the row, to check that completion does not touch it.
    migrated_cursor.execute(
        "UPDATE visits SET distance_km = %s WHERE id = %s",
        (Decimal("12.50"), visit_id),
    )
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.post(complete_url(visit_id), json={})

    assert response.status_code == status.HTTP_204_NO_CONTENT

    after = fetch_visit_row(migrated_cursor, visit_id)

    assert after["client_id"] == client_id
    assert after["service_id"] == service_id
    assert after["user_id"] == user_ids["worker"]
    assert after["created_by_user_id"] == user_ids["worker"]
    assert after["planned_week"] == date(2024, 5, 6)
    assert after["planned_date"] == date(2024, 5, 10)
    assert after["planned_duration_minutes"] == 60
    assert str(after["price"]) == "35.50"
    assert str(after["distance_km"]) == "12.50"
    expected = dict(before)
    expected.update({
        "status": "completed",
        "completed_date": date(2024, 5, 10),
        "updated_by_user_id": user_ids["worker"],
    })

    assert after == expected


def test_complete_visit_with_own_times_and_note(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)
    body = {
        "started_at": "2024-05-10T08:00:00+03:00",
        "ended_at": "2024-05-10T09:30:00+03:00",
        "note": "  Visit note text  ",
    }

    with as_user(user_ids["worker"]):
        response = api_client.post(complete_url(visit_id), json=body)

    assert response.status_code == status.HTTP_204_NO_CONTENT

    after = fetch_visit_row(migrated_cursor, visit_id)
    expected = dict(before)
    expected.update({
        "status": "completed",
        "completed_date": date(2024, 5, 10),
        # 08:00 and 09:30 at +03:00 are stored as UTC.
        "started_at": datetime(2024, 5, 10, 5, 0),
        "ended_at": datetime(2024, 5, 10, 6, 30),
        "duration_minutes": 90,
        "updated_by_user_id": user_ids["worker"],
    })

    assert after == expected
    assert fetch_visit_notes(migrated_cursor, visit_id) == [
        (visit_id, "Visit note text", user_ids["worker"]),
    ]


def test_complete_visit_with_own_date_and_duration(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.post(
            complete_url(visit_id),
            json={"completed_date": "2024-05-11", "duration_minutes": 45},
        )

    assert response.status_code == status.HTTP_204_NO_CONTENT

    after = fetch_visit_row(migrated_cursor, visit_id)
    expected = dict(before)
    expected.update({
        "status": "completed",
        "completed_date": date(2024, 5, 11),
        "duration_minutes": 45,
        "updated_by_user_id": user_ids["worker"],
    })

    assert after == expected


def test_complete_visit_admin_keeps_worker_owner(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["other_worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["admin"]):
        response = api_client.post(complete_url(visit_id), json={})

    assert response.status_code == status.HTTP_204_NO_CONTENT

    after = fetch_visit_row(migrated_cursor, visit_id)
    expected = dict(before)
    expected.update({
        "status": "completed",
        "completed_date": date(2024, 5, 10),
        "updated_by_user_id": user_ids["admin"],
    })

    assert after == expected
    assert after["user_id"] == user_ids["other_worker"]
    assert after["created_by_user_id"] == user_ids["other_worker"]


def test_complete_visit_second_completion_is_rejected(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        first_response = api_client.post(complete_url(visit_id), json={"note": "First note"})

    assert first_response.status_code == status.HTTP_204_NO_CONTENT

    after_first = fetch_visit_row(migrated_cursor, visit_id)
    notes_after_first = fetch_visit_notes(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        second_response = api_client.post(
            complete_url(visit_id),
            json={"note": "Second note", "duration_minutes": 30},
        )

    assert second_response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert second_response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == after_first
    assert fetch_visit_notes(migrated_cursor, visit_id) == notes_after_first


def test_complete_visit_rejects_completed_visit(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    visit_id = add_completed_visit(
        user_ids["worker"],
        client_id,
        service_id,
        completed_date=date(2024, 5, 10),
    )
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.post(complete_url(visit_id), json={"note": "Late note"})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before
    assert fetch_visit_notes(migrated_cursor, visit_id) == []


def test_complete_visit_rejects_cancelled_visit(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = insert_planned_visit_row(
        migrated_cursor,
        user_ids["worker"],
        "Cancelled",
        status_value="cancelled",
        planned_week=date(2024, 5, 6),
        planned_date=date(2024, 5, 10),
    )
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.post(complete_url(visit_id), json={})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


def test_complete_visit_rejects_future_planned_date(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = insert_planned_visit_row(
        migrated_cursor,
        user_ids["worker"],
        "Future",
        planned_week=date(2098, 12, 28),
        planned_date=date(2099, 1, 1),
    )
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.post(complete_url(visit_id), json={})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


COMPLETE_INVALID_TIME_CASES = [
    {"started_at": "2024-05-10T08:00:00"},
    {"started_at": "2024-05-10T08:00:00+03:00", "ended_at": "2024-05-10T09:00:00"},
    {"started_at": "0001-01-01T00:00:00+14:00"},
    {"started_at": "9999-12-31T23:59:00-14:00"},
    {"started_at": "2024-05-10T08:00:00+03:00", "ended_at": "0001-01-01T00:00:00+14:00"},
    {"started_at": "2024-05-10T08:00:00+03:00", "ended_at": "9999-12-31T23:59:00-14:00"},
    {"ended_at": "2024-05-10T09:00:00+03:00"},
    {"started_at": "2024-05-10T09:00:00+03:00", "ended_at": "2024-05-10T08:00:00+03:00"},
    {"started_at": "2024-05-10T08:00:00+03:00", "ended_at": "2024-05-10T08:00:00+03:00"},
    {"started_at": "2099-01-01T08:00:00+02:00"},
    {"started_at": "2024-05-10T08:00:00+03:00", "ended_at": "2099-01-01T09:00:00+02:00"},
    {"completed_date": "2099-01-01"},
    {"completed_date": "2024-05-11", "started_at": "2024-05-10T08:00:00+03:00"},
    {"started_at": "2024-05-10T08:00:00+03:00", "ended_at": "2024-05-10T09:30:00+03:00", "duration_minutes": 80},
]

COMPLETE_INVALID_TIME_IDS = [
    "naive_start",
    "naive_end",
    "start_at_lower_year_edge",
    "start_at_upper_year_edge",
    "end_at_lower_year_edge",
    "end_at_upper_year_edge",
    "end_without_start",
    "end_before_start",
    "end_equal_to_start",
    "future_start",
    "future_end",
    "future_date",
    "date_outside_start_day",
    "duration_mismatch",
]


@pytest.mark.parametrize("body", COMPLETE_INVALID_TIME_CASES, ids=COMPLETE_INVALID_TIME_IDS)
def test_complete_visit_rejects_invalid_times(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, body
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.post(complete_url(visit_id), json=body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before
    assert fetch_visit_notes(migrated_cursor, visit_id) == []


@pytest.mark.parametrize(
    "duration_minutes",
    [0, -5, 2147483648, "60", True],
    ids=["zero", "negative", "above_int_max", "string", "bool"],
)
def test_complete_visit_rejects_invalid_duration(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, duration_minutes
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.post(complete_url(visit_id), json={"duration_minutes": duration_minutes})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


COMPLETE_INVALID_NOTE_CASES = [
    ("note", "Bad\u0000note"),
    ("note", "a" * 65536),
    ("note", 123),
]

COMPLETE_INVALID_NOTE_IDS = ["null_character", "too_long", "not_string"]


@pytest.mark.parametrize("field_name, value", COMPLETE_INVALID_NOTE_CASES, ids=COMPLETE_INVALID_NOTE_IDS)
def test_complete_visit_rejects_invalid_note(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, field_name, value
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.post(complete_url(visit_id), json={field_name: value})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before
    assert fetch_visit_notes(migrated_cursor, visit_id) == []


def test_complete_visit_rejects_lone_surrogate_note(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    # json.dumps writes the lone surrogate as a JSON escape, so the raw
    # request content contains the escape text.
    with as_user(user_ids["worker"]):
        response = api_client.post(
            complete_url(visit_id),
            content=json.dumps({"note": "\ud800"}),
            headers={"Content-Type": "application/json"},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


@pytest.mark.parametrize(
    "field_name",
    ["user_id", "updated_by_user_id", "status", "price", "distance_km", "client_id"],
)
def test_complete_visit_rejects_extra_fields(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, field_name
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)
    extra_values = {
        "user_id": user_ids["other_worker"],
        "updated_by_user_id": user_ids["admin"],
        "status": "cancelled",
        "price": "10.00",
        "distance_km": "1.00",
        "client_id": 1,
    }

    with as_user(user_ids["worker"]):
        response = api_client.post(complete_url(visit_id), json={field_name: extra_values[field_name]})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


def test_complete_visit_rejects_missing_body(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.post(complete_url(visit_id))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


def test_complete_visit_validation_error_does_not_echo_input(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        response = api_client.post(
            complete_url(visit_id),
            json={"duration_minutes": 0, "note": "Secret note text"},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert "Secret" not in response.text


@pytest.mark.parametrize("visit_id", [999999, 2147483647])
def test_complete_visit_missing_returns_404(
    api_client, as_user, visits_api_database, user_ids, visit_id
):
    with as_user(user_ids["worker"]):
        response = api_client.post(complete_url(visit_id), json={})

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Visit not found"}


def test_complete_visit_other_worker_gets_same_404_and_row_is_unchanged(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    other_visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["other_worker"])
    before = fetch_visit_row(migrated_cursor, other_visit_id)
    admin_id = user_ids["admin"]
    other_worker_id = user_ids["other_worker"]

    with as_user(user_ids["worker"]):
        other_response = api_client.post(complete_url(other_visit_id), json={"note": "Stolen note"})
        missing_response = api_client.post(complete_url(999999), json={"note": "Stolen note"})
        overridden_response = api_client.post(
            complete_url(other_visit_id),
            json={"note": "Stolen note"},
            params={"actor_user_id": admin_id, "user_id": other_worker_id, "role": "admin"},
        )

    assert other_response.status_code == status.HTTP_404_NOT_FOUND
    assert other_response.json() == {"detail": "Visit not found"}
    assert other_response.status_code == missing_response.status_code
    assert other_response.text == missing_response.text
    assert overridden_response.text == missing_response.text
    assert fetch_visit_row(migrated_cursor, other_visit_id) == before
    assert fetch_visit_notes(migrated_cursor, other_visit_id) == []


@pytest.mark.parametrize("visit_id_text", ["0", "-1", "2147483648", "abc"], ids=["zero", "negative", "above_int_max", "text"])
def test_complete_visit_rejects_invalid_id(
    api_client, as_user, visits_api_database, user_ids, monkeypatch, visit_id_text
):
    block_complete_visit_call(monkeypatch)

    with as_user(user_ids["worker"]):
        response = api_client.post(complete_url(visit_id_text), json={})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


def test_complete_visit_rolls_back_when_note_insert_fails(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, monkeypatch
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    def failing_note_insert(*args, **kwargs):
        raise RuntimeError("Simulated note failure")

    monkeypatch.setattr("carelog.services.visits.insert_visit_note", failing_note_insert)

    with as_user(user_ids["worker"]):
        with pytest.raises(RuntimeError):
            api_client.post(complete_url(visit_id), json={"note": "Visit note"})

    assert fetch_visit_row(migrated_cursor, visit_id) == before
    assert fetch_visit_notes(migrated_cursor, visit_id) == []


def test_complete_visit_unknown_user(
    api_client, as_user, visits_api_database, user_ids
):
    unknown_user_id = max(user_ids.values()) + 1000

    with as_user(unknown_user_id):
        response = api_client.post(complete_url(1), json={})

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize(
    "settings",
    [{}, {"CARELOG_ENV": "production"}],
    ids=["no_settings", "not_development"],
)
def test_complete_visit_unauthenticated(api_client, monkeypatch, settings):
    def fixed_settings(path):
        return settings

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", fixed_settings)
    block_complete_visit_call(monkeypatch)

    response = api_client.post(complete_url(1), json={})

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_complete_visit_inactive_user(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, role
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)
    inactive_id = insert_user(migrated_cursor, f"inactive.complete.visit.{role}@example.com", role, False)

    with as_user(inactive_id):
        response = api_client.post(complete_url(visit_id), json={})

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


def test_completed_visit_leaves_planned_list_and_is_shown_by_id(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        complete_response = api_client.post(complete_url(visit_id), json={})
        planned_response = api_client.get(PLANNED_VISITS_URL)
        detail_response = api_client.get(visit_url(visit_id))

    assert complete_response.status_code == status.HTTP_204_NO_CONTENT
    assert planned_response.status_code == status.HTTP_200_OK
    assert planned_response.json() == []
    assert detail_response.status_code == status.HTTP_200_OK

    body = detail_response.json()

    assert body["id"] == visit_id
    assert body["status"] == "completed"
    assert body["completed_date"] == "2024-05-10"
    assert body["duration_minutes"] is None
    assert body["started_at"] is None
    assert body["ended_at"] is None


def test_complete_visit_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    operation = document["paths"]["/api/v1/visits/{visit_id}/complete"]["post"]
    responses = operation["responses"]

    assert operation["requestBody"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/VisitComplete"
    }
    assert "204" in responses
    assert "content" not in responses["204"]
    assert responses["401"]["description"] == "Authentication required"
    assert responses["403"]["description"] == "Forbidden"
    assert responses["404"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/VisitNotFoundResponse"
    }
    assert responses["422"]["description"] == "Invalid input"


# POST /visits/{visit_id}/cancel


def cancel_url(visit_id):
    return f"/api/v1/visits/{visit_id}/cancel"


def block_cancel_visit_call(monkeypatch):
    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.v1.routers.visits.cancel_visit", unexpected_service_call)


def test_cancel_visit_worker_cancels_own_planned_visit(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.post(cancel_url(visit_id), json={})

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert response.content == b""

    after = fetch_visit_row(migrated_cursor, visit_id)
    expected = dict(before)
    expected.update({
        "status": "cancelled",
        "updated_by_user_id": user_ids["worker"],
    })

    # The row stays. Only the status and the editor change.
    assert after == expected
    assert after["user_id"] == user_ids["worker"]
    assert after["created_by_user_id"] == user_ids["worker"]
    assert str(after["price"]) == "35.50"
    assert after["planned_week"] == date(2024, 5, 6)
    assert after["planned_date"] == date(2024, 5, 10)


def test_cancel_visit_admin_cancels_any_worker_visit(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["other_worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["admin"]):
        response = api_client.post(cancel_url(visit_id), json={})

    assert response.status_code == status.HTTP_204_NO_CONTENT

    after = fetch_visit_row(migrated_cursor, visit_id)
    expected = dict(before)
    expected.update({
        "status": "cancelled",
        "updated_by_user_id": user_ids["admin"],
    })

    assert after == expected
    assert after["user_id"] == user_ids["other_worker"]
    assert after["created_by_user_id"] == user_ids["other_worker"]


@pytest.mark.parametrize(
    "request_kwargs",
    [{"json": {}}, {}],
    ids=["empty_object", "no_body"],
)
def test_cancel_visit_accepts_empty_or_missing_body(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, request_kwargs
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        response = api_client.post(cancel_url(visit_id), **request_kwargs)

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert fetch_visit_row(migrated_cursor, visit_id)["status"] == "cancelled"


def test_cancel_visit_keeps_notes(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    visit_id = add_planned_visit(
        user_ids["worker"],
        client_id,
        service_id,
        planned_week=date(2024, 5, 6),
        note="Keep this note",
    )
    notes_before = fetch_visit_notes(migrated_cursor, visit_id)

    assert len(notes_before) == 1

    with as_user(user_ids["worker"]):
        response = api_client.post(cancel_url(visit_id), json={})

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert fetch_visit_notes(migrated_cursor, visit_id) == notes_before


def test_cancel_visit_second_cancel_is_rejected(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        first_response = api_client.post(cancel_url(visit_id), json={})

    assert first_response.status_code == status.HTTP_204_NO_CONTENT

    after_first = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        second_response = api_client.post(cancel_url(visit_id), json={})

    assert second_response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert second_response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == after_first


def test_cancel_visit_rejects_completed_visit(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    visit_id = add_completed_visit(
        user_ids["worker"],
        client_id,
        service_id,
        completed_date=date(2024, 5, 10),
    )
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.post(cancel_url(visit_id), json={})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


@pytest.mark.parametrize("visit_id", [999999, 2147483647])
def test_cancel_visit_missing_returns_404(
    api_client, as_user, visits_api_database, user_ids, visit_id
):
    with as_user(user_ids["worker"]):
        response = api_client.post(cancel_url(visit_id), json={})

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Visit not found"}


def test_cancel_visit_other_worker_gets_same_404_and_row_is_unchanged(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    other_visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["other_worker"])
    before = fetch_visit_row(migrated_cursor, other_visit_id)
    admin_id = user_ids["admin"]
    other_worker_id = user_ids["other_worker"]

    with as_user(user_ids["worker"]):
        other_response = api_client.post(cancel_url(other_visit_id), json={})
        missing_response = api_client.post(cancel_url(999999), json={})
        overridden_response = api_client.post(
            cancel_url(other_visit_id),
            json={},
            params={"actor_user_id": admin_id, "user_id": other_worker_id, "role": "admin"},
        )

    assert other_response.status_code == status.HTTP_404_NOT_FOUND
    assert other_response.json() == {"detail": "Visit not found"}
    assert other_response.status_code == missing_response.status_code
    assert other_response.text == missing_response.text
    assert overridden_response.text == missing_response.text
    assert fetch_visit_row(migrated_cursor, other_visit_id) == before


@pytest.mark.parametrize("visit_id_text", ["0", "-1", "2147483648", "abc"], ids=["zero", "negative", "above_int_max", "text"])
def test_cancel_visit_rejects_invalid_id(
    api_client, as_user, visits_api_database, user_ids, monkeypatch, visit_id_text
):
    block_cancel_visit_call(monkeypatch)

    with as_user(user_ids["worker"]):
        response = api_client.post(cancel_url(visit_id_text), json={})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize(
    "field_name",
    ["user_id", "status", "reason"],
)
def test_cancel_visit_rejects_extra_fields(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, field_name
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])
    extra_values = {
        "user_id": user_ids["other_worker"],
        "status": "completed",
        "reason": "Client is ill",
    }
    body = {field_name: extra_values[field_name]}
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.post(cancel_url(visit_id), json=body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


def test_cancel_visit_rolls_back_when_record_fails_after_update(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, monkeypatch
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    # The real record function runs first, so the status is changed in the
    # transaction. Then it fails, and the service must roll back.
    def failing_record(*args, **kwargs):
        cancel_visit_record(*args, **kwargs)
        raise RuntimeError("Simulated failure after update")

    monkeypatch.setattr("carelog.services.visits.cancel_visit_record", failing_record)

    with as_user(user_ids["worker"]):
        with pytest.raises(RuntimeError):
            api_client.post(cancel_url(visit_id), json={})

    assert fetch_visit_row(migrated_cursor, visit_id) == before


def test_cancel_visit_unknown_user(
    api_client, as_user, visits_api_database, user_ids
):
    unknown_user_id = max(user_ids.values()) + 1000

    with as_user(unknown_user_id):
        response = api_client.post(cancel_url(1), json={})

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize(
    "settings",
    [{}, {"CARELOG_ENV": "production"}],
    ids=["no_settings", "not_development"],
)
def test_cancel_visit_unauthenticated(api_client, monkeypatch, settings):
    def fixed_settings(path):
        return settings

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", fixed_settings)
    block_cancel_visit_call(monkeypatch)

    response = api_client.post(cancel_url(1), json={})

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_cancel_visit_inactive_user(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, role
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)
    inactive_id = insert_user(migrated_cursor, f"inactive.cancel.visit.{role}@example.com", role, False)

    with as_user(inactive_id):
        response = api_client.post(cancel_url(visit_id), json={})

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


def test_cancelled_visit_cannot_be_updated_or_completed(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        cancel_response = api_client.post(cancel_url(visit_id), json={})

    assert cancel_response.status_code == status.HTTP_204_NO_CONTENT

    after_cancel = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        update_response = api_client.patch(visit_url(visit_id), json={"priority": 1})
        complete_response = api_client.post(complete_url(visit_id), json={})

    assert update_response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert update_response.json() == {"detail": "Invalid input"}
    assert complete_response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert complete_response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == after_cancel


def test_cancelled_visit_leaves_planned_list_and_is_shown_by_id(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = past_planned_visit(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        cancel_response = api_client.post(cancel_url(visit_id), json={})
        planned_response = api_client.get(PLANNED_VISITS_URL)
        detail_response = api_client.get(visit_url(visit_id))

    assert cancel_response.status_code == status.HTTP_204_NO_CONTENT
    assert planned_response.status_code == status.HTTP_200_OK
    assert planned_response.json() == []
    assert detail_response.status_code == status.HTTP_200_OK

    body = detail_response.json()

    assert body["id"] == visit_id
    assert body["status"] == "cancelled"
    assert body["completed_date"] is None
    assert body["started_at"] is None
    assert body["ended_at"] is None
    assert body["duration_minutes"] is None


def test_cancel_visit_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    operation = document["paths"]["/api/v1/visits/{visit_id}/cancel"]["post"]
    responses = operation["responses"]

    # The body is optional.
    assert operation.get("requestBody", {}).get("required", False) is False
    assert "204" in responses
    assert "content" not in responses["204"]
    assert responses["401"]["description"] == "Authentication required"
    assert responses["403"]["description"] == "Forbidden"
    assert responses["404"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/VisitNotFoundResponse"
    }
    assert responses["422"]["description"] == "Invalid input"


# PATCH /visits/{visit_id}/worker


def worker_url(visit_id):
    return f"/api/v1/visits/{visit_id}/worker"


def change_worker(api_client, visit_id, body):
    return api_client.patch(worker_url(visit_id), json=body)


def block_change_worker_call(monkeypatch):
    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.v1.routers.visits.change_visit_worker", unexpected_service_call)


@pytest.fixture
def visit_notes_database(migrated_cursor, connect_to_test_postgres, monkeypatch):
    database = migrated_cursor.connection.info.dbname

    def get_test_connection():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr("carelog.services.visit_notes.get_postgres_connection", get_test_connection)


def patch_target_role(monkeypatch, target_id, role):
    # The database constraint allows only admin and worker. A role that is
    # not allowed is simulated for the target user only; other users are read
    # from the database as usual.
    def select_user_with_role(cursor, user_id):
        user = real_select_user(cursor, user_id)

        if user is not None and user_id == target_id:
            user = dict(user)
            user["role"] = role

        return user

    monkeypatch.setattr("carelog.services.user_validation.select_user", select_user_with_role)


def insert_visit_note(cursor, visit_id, content, author_id):
    cursor.execute(
        "INSERT INTO visit_notes (visit_id, content, created_by_user_id) VALUES (%s, %s, %s)",
        (visit_id, content, author_id),
    )


def test_change_worker_admin_changes_only_owner_fields(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["admin"]):
        response = change_worker(api_client, visit_id, {"user_id": user_ids["other_worker"]})

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert response.content == b""

    expected = dict(before)
    expected["user_id"] = user_ids["other_worker"]
    expected["updated_by_user_id"] = user_ids["admin"]

    assert fetch_visit_row(migrated_cursor, visit_id) == expected


def test_change_worker_to_admin_target_is_allowed(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["admin"]):
        response = change_worker(api_client, visit_id, {"user_id": user_ids["admin"]})

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert fetch_visit_row(migrated_cursor, visit_id)["user_id"] == user_ids["admin"]


def test_change_worker_to_same_worker_is_allowed_and_sets_updated_by(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["admin"]):
        response = change_worker(api_client, visit_id, {"user_id": user_ids["worker"]})

    assert response.status_code == status.HTTP_204_NO_CONTENT

    expected = dict(before)
    expected["updated_by_user_id"] = user_ids["admin"]

    assert fetch_visit_row(migrated_cursor, visit_id) == expected


def list_ids(visits):
    ids = []

    for visit in visits:
        ids.append(visit["id"])

    return ids


def test_change_worker_moves_access_to_new_worker(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["admin"]):
        response = change_worker(api_client, visit_id, {"user_id": user_ids["other_worker"]})

    assert response.status_code == status.HTTP_204_NO_CONTENT

    with as_user(user_ids["other_worker"]):
        new_detail = api_client.get(visit_url(visit_id))
        new_planned = api_client.get(PLANNED_VISITS_URL)

    with as_user(user_ids["worker"]):
        old_detail = api_client.get(visit_url(visit_id))
        old_planned = api_client.get(PLANNED_VISITS_URL)

    assert new_detail.status_code == status.HTTP_200_OK
    assert visit_id in list_ids(new_planned.json())

    assert old_detail.status_code == status.HTTP_404_NOT_FOUND
    assert old_detail.json() == {"detail": "Visit not found"}
    assert visit_id not in list_ids(old_planned.json())


@pytest.mark.parametrize("target", ["own", "other", "missing"], ids=["own_visit", "other_visit", "missing_visit"])
def test_change_worker_by_worker_is_forbidden(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, target
):
    own_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    other_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["other_worker"])
    own_before = fetch_visit_row(migrated_cursor, own_id)
    other_before = fetch_visit_row(migrated_cursor, other_id)

    visit_id = 999999
    if target == "own":
        visit_id = own_id
    if target == "other":
        visit_id = other_id

    with as_user(user_ids["worker"]):
        response = change_worker(api_client, visit_id, {"user_id": user_ids["worker"]})

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}
    assert fetch_visit_row(migrated_cursor, own_id) == own_before
    assert fetch_visit_row(migrated_cursor, other_id) == other_before


@pytest.mark.parametrize("case", ["nonexistent", "inactive", "invalid_role"], ids=["nonexistent", "inactive", "invalid_role"])
def test_change_worker_rejects_invalid_target(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, monkeypatch, case
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    target_id = max(user_ids.values()) + 1000
    if case == "inactive":
        target_id = insert_user(migrated_cursor, "inactive.change.worker@example.com", "worker", False)
    if case == "invalid_role":
        target_id = user_ids["other_worker"]
        patch_target_role(monkeypatch, target_id, "viewer")

    with as_user(user_ids["admin"]):
        response = change_worker(api_client, visit_id, {"user_id": target_id})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


@pytest.mark.parametrize("case", ["completed", "cancelled"], ids=["completed", "cancelled"])
def test_change_worker_rejects_non_planned_visit(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, case
):
    if case == "completed":
        client_id = insert_client(migrated_cursor, user_ids["worker"])
        service_id = insert_service(migrated_cursor, user_ids["worker"])
        visit_id = add_completed_visit(
            user_ids["worker"], client_id, service_id, completed_date=date(2024, 5, 10),
        )
    if case == "cancelled":
        visit_id, _, _ = insert_planned_visit_row(
            migrated_cursor, user_ids["worker"], "Cancelled", status_value="cancelled",
            planned_week=date(2026, 12, 7),
        )

    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["admin"]):
        response = change_worker(api_client, visit_id, {"user_id": user_ids["other_worker"]})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


def test_change_worker_missing_visit_returns_404(
    api_client, as_user, visits_api_database, user_ids
):
    with as_user(user_ids["admin"]):
        response = change_worker(api_client, 999999, {"user_id": user_ids["other_worker"]})

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Visit not found"}


INVALID_WORKER_BODIES = [
    ({}, "empty_object"),
    ({"user_id": None}, "null"),
    ({"user_id": "2"}, "string"),
    ({"user_id": True}, "true"),
    ({"user_id": False}, "false"),
    ({"user_id": 0}, "zero"),
    ({"user_id": -1}, "negative"),
    ({"user_id": 2147483648}, "above_int_max"),
    ({"user_id": 1.0}, "float"),
    ({"user_id": 1.5}, "decimal"),
    ({"user_id": [2]}, "list"),
    ({"user_id": 2, "role": "admin"}, "extra_role"),
    ({"user_id": 2, "actor_user_id": 1}, "extra_actor"),
    ({"user_id": 2, "updated_by_user_id": 1}, "extra_updated_by"),
    ("2", "json_string"),
    ([2], "json_list"),
]


@pytest.mark.parametrize("body, case_id", INVALID_WORKER_BODIES)
def test_change_worker_rejects_invalid_body(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, monkeypatch, body, case_id
):
    block_change_worker_call(monkeypatch)
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["admin"]):
        response = change_worker(api_client, visit_id, body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


def test_change_worker_missing_body_is_rejected(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, monkeypatch
):
    block_change_worker_call(monkeypatch)
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    with as_user(user_ids["admin"]):
        response = api_client.patch(worker_url(visit_id))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


@pytest.mark.parametrize("visit_id_text", ["0", "-1", "2147483648", "abc"], ids=["zero", "negative", "above_int_max", "text"])
def test_change_worker_rejects_invalid_path_id(
    api_client, as_user, visits_api_database, user_ids, monkeypatch, visit_id_text
):
    block_change_worker_call(monkeypatch)

    with as_user(user_ids["admin"]):
        response = api_client.patch(
            f"/api/v1/visits/{visit_id_text}/worker",
            json={"user_id": user_ids["other_worker"]},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


def test_change_worker_unknown_user(
    api_client, as_user, visits_api_database, user_ids
):
    unknown_user_id = max(user_ids.values()) + 1000

    with as_user(unknown_user_id):
        response = change_worker(api_client, 1, {"user_id": user_ids["other_worker"]})

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize(
    "settings",
    [{}, {"CARELOG_ENV": "production"}],
    ids=["no_settings", "not_development"],
)
def test_change_worker_unauthenticated(api_client, monkeypatch, settings):
    def fixed_settings(path):
        return settings

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", fixed_settings)
    block_change_worker_call(monkeypatch)

    response = change_worker(api_client, 1, {"user_id": 2})

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_change_worker_inactive_actor(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, role
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)
    inactive_id = insert_user(migrated_cursor, f"inactive.change.worker.{role}@example.com", role, False)

    with as_user(inactive_id):
        response = change_worker(api_client, visit_id, {"user_id": user_ids["other_worker"]})

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}
    assert fetch_visit_row(migrated_cursor, visit_id) == before


def test_change_worker_rolls_back_when_record_fails_after_update(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids, monkeypatch
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    before = fetch_visit_row(migrated_cursor, visit_id)

    # The real record function runs first, so the worker is changed in the
    # transaction. Then it fails, and the service must roll back.
    def failing_record(*args, **kwargs):
        update_visit_worker_record(*args, **kwargs)
        raise RuntimeError("Simulated failure after update")

    monkeypatch.setattr("carelog.services.visits.update_visit_worker_record", failing_record)

    with as_user(user_ids["admin"]):
        with pytest.raises(RuntimeError):
            change_worker(api_client, visit_id, {"user_id": user_ids["other_worker"]})

    assert fetch_visit_row(migrated_cursor, visit_id) == before


def test_change_worker_moves_note_visibility_to_new_worker(
    api_client, as_user, visits_api_database, visit_notes_database, migrated_cursor, user_ids
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    insert_visit_note(migrated_cursor, visit_id, "Note of the first worker", user_ids["worker"])

    with as_user(user_ids["admin"]):
        response = change_worker(api_client, visit_id, {"user_id": user_ids["other_worker"]})

    assert response.status_code == status.HTTP_204_NO_CONTENT

    new_notes = get_visit_notes(user_ids["other_worker"], visit_id)
    old_notes = get_visit_notes(user_ids["worker"], visit_id)

    assert [note["content"] for note in new_notes] == ["Note of the first worker"]
    assert old_notes == []


def test_change_worker_keeps_expenses_and_trip_legs(
    api_client, as_user, visits_api_database, migrated_cursor, user_ids
):
    visit_id, _, _ = scheduled_planned_visit(migrated_cursor, user_ids["worker"])
    migrated_cursor.execute(
        """
        INSERT INTO expenses (visit_id, expense_date, amount, category, description, user_id, created_by_user_id)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (visit_id, date(2026, 12, 9), Decimal("10.00"), "company", "Parking", user_ids["worker"], user_ids["worker"]),
    )
    expense_id = migrated_cursor.fetchone()[0]
    migrated_cursor.execute(
        """
        INSERT INTO visit_trip_legs (visit_id, position, start_location, destination, distance_km, created_by_user_id)
        VALUES (%s, %s, %s, %s, %s, %s)
        """,
        (visit_id, 1, "Home", "Client", Decimal("12.50"), user_ids["worker"]),
    )

    expense_query = "SELECT id, visit_id, user_id, created_by_user_id, amount FROM expenses WHERE id = %s"
    leg_query = (
        "SELECT visit_id, position, start_location, destination, distance_km, created_by_user_id "
        "FROM visit_trip_legs WHERE visit_id = %s ORDER BY position"
    )

    migrated_cursor.execute(expense_query, (expense_id,))
    expense_before = migrated_cursor.fetchall()
    migrated_cursor.execute(leg_query, (visit_id,))
    legs_before = migrated_cursor.fetchall()

    with as_user(user_ids["admin"]):
        response = change_worker(api_client, visit_id, {"user_id": user_ids["other_worker"]})

    assert response.status_code == status.HTTP_204_NO_CONTENT

    migrated_cursor.execute(expense_query, (expense_id,))
    expense_after = migrated_cursor.fetchall()
    migrated_cursor.execute(leg_query, (visit_id,))
    legs_after = migrated_cursor.fetchall()

    assert expense_after == expense_before
    assert expense_after[0][2] == user_ids["worker"]
    assert legs_after == legs_before


def test_change_worker_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    operation = document["paths"]["/api/v1/visits/{visit_id}/worker"]["patch"]
    responses = operation["responses"]

    assert operation["requestBody"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/VisitWorkerUpdate"
    }
    assert "204" in responses
    assert "content" not in responses["204"]
    assert responses["401"]["description"] == "Authentication required"
    assert responses["403"]["description"] == "Forbidden"
    assert responses["404"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/VisitNotFoundResponse"
    }
    assert responses["422"]["description"] == "Invalid input"

    component = document["components"]["schemas"]["VisitWorkerUpdate"]

    assert component["required"] == ["user_id"]
    assert component["additionalProperties"] is False
