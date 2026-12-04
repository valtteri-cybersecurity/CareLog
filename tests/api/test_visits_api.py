import json
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal

import pytest

from fastapi import status

from carelog.services.clients import archive_client
from carelog.services.visits import add_planned_visit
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
