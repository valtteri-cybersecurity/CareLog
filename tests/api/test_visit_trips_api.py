import json
from datetime import date
from decimal import Decimal

import pytest

from fastapi import status

from carelog.database.repositories.insert_visit_trip_leg import (
    insert_visit_trip_leg as real_insert_visit_trip_leg,
)
from carelog.services.trips import add_trip
from carelog.services.visit_trips import save_visit_trip
from tests.postgres_helpers import insert_client, insert_service, insert_user


EXPECTED_TRIP_FIELDS = {"visit_id", "distance_km", "legs"}

EXPECTED_LEG_FIELDS = {"position", "start_location", "destination", "distance_km"}

VISIT_NOT_FOUND_BODY = {"detail": "Visit not found"}


def trip_url(visit_id):
    return f"/api/v1/visits/{visit_id}/trip"


@pytest.fixture
def visit_trips_api_database(migrated_cursor, connect_to_test_postgres, monkeypatch):
    database = migrated_cursor.connection.info.dbname

    def get_test_connection():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr("carelog.services.visit_trips.get_postgres_connection", get_test_connection)
    monkeypatch.setattr("carelog.services.visits.get_postgres_connection", get_test_connection)
    monkeypatch.setattr("carelog.services.trips.get_postgres_connection", get_test_connection)


def block_service_call(monkeypatch):
    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr(
        "carelog.api.v1.routers.visits.get_visit_trip_details",
        unexpected_service_call,
    )


def insert_visit_row(cursor, owner_id, status_value="planned", distance_km=None):
    # Writes a visit row directly, so that the manual total can be set
    # without legs. Returns the visit ID.
    client_id = insert_client(cursor, owner_id)
    service_id = insert_service(cursor, owner_id)
    planned_week = None
    completed_date = None

    if status_value == "completed":
        completed_date = date(2026, 12, 1)

    if status_value != "completed":
        planned_week = date(2026, 12, 7)

    cursor.execute(
        """
        INSERT INTO visits (
            client_id, service_id, status, planned_week, completed_date,
            distance_km, user_id, created_by_user_id
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            client_id,
            service_id,
            status_value,
            planned_week,
            completed_date,
            distance_km,
            owner_id,
            owner_id,
        ),
    )

    return cursor.fetchone()[0]


def insert_leg_row(cursor, owner_id, visit_id, position, start_location, destination, distance_km):
    # Writes a leg directly, so that the legs can be given in any order
    # and with a status that the service would not accept.
    cursor.execute(
        """
        INSERT INTO visit_trip_legs (
            visit_id, position, start_location, destination, distance_km,
            created_by_user_id
        )
        VALUES (%s, %s, %s, %s, %s, %s)
        """,
        (visit_id, position, start_location, destination, distance_km, owner_id),
    )


def make_leg(distance_km, start_location="Home", destination="Shop"):
    return {
        "start_location": start_location,
        "destination": destination,
        "distance_km": distance_km,
    }


def read_trip(api_client, as_user, user_id, visit_id):
    with as_user(user_id):
        return api_client.get(trip_url(visit_id))


def read_table_rows(cursor):
    # Full rows of the tables that the endpoint could change.
    cursor.execute("SELECT * FROM visits ORDER BY id")
    visits = cursor.fetchall()
    cursor.execute("SELECT * FROM visit_trip_legs ORDER BY id")
    legs = cursor.fetchall()
    return visits, legs


def test_get_visit_trip_success_for_worker(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    # Arrange
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    save_visit_trip(
        user_ids["worker"],
        visit_id,
        [
            make_leg(Decimal("12.50"), "Home", "Pharmacy"),
            make_leg(Decimal("3.25"), "Pharmacy", "Home"),
        ],
    )

    # Act
    response = read_trip(api_client, as_user, user_ids["worker"], visit_id)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {
        "visit_id": visit_id,
        "distance_km": "15.75",
        "legs": [
            {
                "position": 1,
                "start_location": "Home",
                "destination": "Pharmacy",
                "distance_km": "12.50",
            },
            {
                "position": 2,
                "start_location": "Pharmacy",
                "destination": "Home",
                "distance_km": "3.25",
            },
        ],
    }


def test_get_visit_trip_admin_reads_any_worker_visit(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    save_visit_trip(user_ids["worker"], visit_id, [make_leg(Decimal("4.00"))])

    response = read_trip(api_client, as_user, user_ids["admin"], visit_id)

    assert response.status_code == status.HTTP_200_OK
    assert response.json()["visit_id"] == visit_id
    assert response.json()["distance_km"] == "4.00"
    assert len(response.json()["legs"]) == 1


@pytest.mark.parametrize("status_value", ["planned", "completed", "cancelled"])
def test_get_visit_trip_readable_for_every_status(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids, status_value
):
    visit_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], status_value=status_value, distance_km=Decimal("7.00")
    )
    insert_leg_row(migrated_cursor, user_ids["worker"], visit_id, 1, "Home", "Shop", Decimal("7.00"))

    response = read_trip(api_client, as_user, user_ids["worker"], visit_id)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {
        "visit_id": visit_id,
        "distance_km": "7.00",
        "legs": [
            {
                "position": 1,
                "start_location": "Home",
                "destination": "Shop",
                "distance_km": "7.00",
            }
        ],
    }


def test_get_visit_trip_legs_ordered_by_position(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    # Inserted out of order on purpose. Expected order: position 1, 2, 3.
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"], distance_km=Decimal("6.00"))
    insert_leg_row(migrated_cursor, user_ids["worker"], visit_id, 3, "C", "D", Decimal("1.00"))
    insert_leg_row(migrated_cursor, user_ids["worker"], visit_id, 1, "A", "B", Decimal("2.00"))
    insert_leg_row(migrated_cursor, user_ids["worker"], visit_id, 2, "B", "C", Decimal("3.00"))

    response = read_trip(api_client, as_user, user_ids["worker"], visit_id)

    assert response.status_code == status.HTTP_200_OK

    positions = []

    for leg in response.json()["legs"]:
        positions.append(leg["position"])

    assert positions == [1, 2, 3]
    assert response.json()["legs"][0]["start_location"] == "A"
    assert response.json()["legs"][2]["start_location"] == "C"


def test_get_visit_trip_visit_without_legs_gives_empty_list(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])

    response = read_trip(api_client, as_user, user_ids["worker"], visit_id)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {"visit_id": visit_id, "distance_km": None, "legs": []}


def test_get_visit_trip_manual_total_without_legs(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], status_value="completed", distance_km=Decimal("5.00")
    )

    response = read_trip(api_client, as_user, user_ids["worker"], visit_id)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {"visit_id": visit_id, "distance_km": "5.00", "legs": []}


@pytest.mark.parametrize(
    "distances, expected_total",
    [
        ([Decimal("0.10"), Decimal("0.20")], "0.30"),
        ([Decimal("0")], "0.00"),
        ([Decimal("99999999.99")], "99999999.99"),
        ([None, Decimal("5.00")], None),
        ([Decimal("5.00"), None], None),
    ],
    ids=["exact_sum", "zero", "maximum", "unknown_first", "unknown_last"],
)
def test_get_visit_trip_total_is_exact_decimal_or_null(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids,
    distances, expected_total
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    legs = []

    for distance in distances:
        legs.append(make_leg(distance))

    save_visit_trip(user_ids["worker"], visit_id, legs)

    response = read_trip(api_client, as_user, user_ids["worker"], visit_id)

    assert response.status_code == status.HTTP_200_OK
    assert response.json()["distance_km"] == expected_total


def test_get_visit_trip_unknown_leg_distance_is_null_per_leg(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    save_visit_trip(
        user_ids["worker"],
        visit_id,
        [make_leg(Decimal("2.00")), make_leg(None)],
    )

    response = read_trip(api_client, as_user, user_ids["worker"], visit_id)

    assert response.status_code == status.HTTP_200_OK

    body = response.json()

    assert body["distance_km"] is None
    assert body["legs"][0]["distance_km"] == "2.00"
    assert body["legs"][1]["distance_km"] is None


def test_get_visit_trip_omits_user_and_audit_fields(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    save_visit_trip(user_ids["worker"], visit_id, [make_leg(Decimal("1.00"))])

    response = read_trip(api_client, as_user, user_ids["worker"], visit_id)

    assert response.status_code == status.HTTP_200_OK
    assert set(response.json()) == EXPECTED_TRIP_FIELDS

    for leg in response.json()["legs"]:
        assert set(leg) == EXPECTED_LEG_FIELDS


def test_get_visit_trip_worker_other_worker_visit_and_missing_give_same_404(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    other_visit_id = insert_visit_row(migrated_cursor, user_ids["other_worker"])
    save_visit_trip(user_ids["other_worker"], other_visit_id, [make_leg(Decimal("9.00"))])

    other_response = read_trip(api_client, as_user, user_ids["worker"], other_visit_id)
    missing_response = read_trip(api_client, as_user, user_ids["worker"], 2147483647)

    assert other_response.status_code == status.HTTP_404_NOT_FOUND
    assert other_response.json() == VISIT_NOT_FOUND_BODY
    assert missing_response.status_code == status.HTTP_404_NOT_FOUND
    assert missing_response.json() == VISIT_NOT_FOUND_BODY
    assert other_response.text == missing_response.text


@pytest.mark.parametrize("visit_id", ["0", "-1", "2147483648", "abc", "1.5"])
def test_get_visit_trip_invalid_id_gives_422(
    api_client, as_user, visit_trips_api_database, user_ids, visit_id
):
    with as_user(user_ids["worker"]):
        response = api_client.get(f"/api/v1/visits/{visit_id}/trip")

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


def test_get_visit_trip_unknown_user(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    unknown_user_id = max(user_ids.values()) + 1000

    with as_user(unknown_user_id):
        response = api_client.get(trip_url(visit_id))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize(
    "settings",
    [{}, {"CARELOG_ENV": "production"}],
    ids=["no_settings", "not_development"],
)
def test_get_visit_trip_unauthenticated(api_client, monkeypatch, settings):
    def fixed_settings(path):
        return settings

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", fixed_settings)
    block_service_call(monkeypatch)

    response = api_client.get(trip_url(1))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_get_visit_trip_inactive_user(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids, role
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    inactive_id = insert_user(migrated_cursor, f"inactive.trip.{role}@example.com", role, False)

    with as_user(inactive_id):
        response = api_client.get(trip_url(visit_id))

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_get_visit_trip_actor_id_cannot_be_overridden(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    admin_id = user_ids["admin"]

    with as_user(user_ids["inactive"]):
        response = api_client.get(
            trip_url(visit_id),
            params={"actor_user_id": admin_id, "role": "admin", "user_id": admin_id},
            headers={"X-User-Id": str(admin_id)},
        )

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_get_visit_trip_query_parameters_do_not_widen_worker_access(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    other_visit_id = insert_visit_row(migrated_cursor, user_ids["other_worker"])
    save_visit_trip(user_ids["other_worker"], other_visit_id, [make_leg(Decimal("1.00"))])

    with as_user(user_ids["worker"]):
        response = api_client.get(
            trip_url(other_visit_id),
            params={"user_id": user_ids["other_worker"], "actor_user_id": user_ids["admin"]},
        )

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == VISIT_NOT_FOUND_BODY


def test_get_visit_trip_follows_current_worker_after_reassignment(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    save_visit_trip(user_ids["worker"], visit_id, [make_leg(Decimal("8.00"))])

    with as_user(user_ids["admin"]):
        change_response = api_client.patch(
            f"/api/v1/visits/{visit_id}/worker",
            json={"user_id": user_ids["other_worker"]},
        )

    assert change_response.status_code == status.HTTP_204_NO_CONTENT

    old_worker_response = read_trip(api_client, as_user, user_ids["worker"], visit_id)
    new_worker_response = read_trip(api_client, as_user, user_ids["other_worker"], visit_id)

    assert old_worker_response.status_code == status.HTTP_404_NOT_FOUND
    assert old_worker_response.json() == VISIT_NOT_FOUND_BODY
    assert new_worker_response.status_code == status.HTTP_200_OK
    assert new_worker_response.json()["distance_km"] == "8.00"
    assert len(new_worker_response.json()["legs"]) == 1


def test_get_visit_trip_changes_no_rows(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    save_visit_trip(user_ids["worker"], visit_id, [make_leg(Decimal("2.50"))])
    rows_before = read_table_rows(migrated_cursor)

    read_trip(api_client, as_user, user_ids["worker"], visit_id)
    read_trip(api_client, as_user, user_ids["admin"], visit_id)
    read_trip(api_client, as_user, user_ids["worker"], 2147483647)

    rows_after = read_table_rows(migrated_cursor)

    assert rows_after == rows_before


def test_get_visit_trip_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    operation = document["paths"]["/api/v1/visits/{visit_id}/trip"]["get"]
    responses = operation["responses"]

    assert responses["200"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/VisitTripResponse"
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


# PUT /visits/{visit_id}/trip


def put_trip(api_client, as_user, user_id, visit_id, body):
    with as_user(user_id):
        return api_client.put(trip_url(visit_id), json=body)


def put_raw_trip(api_client, as_user, user_id, visit_id, content):
    with as_user(user_id):
        return api_client.put(
            trip_url(visit_id),
            content=content,
            headers={"Content-Type": "application/json"},
        )


def valid_leg(start_location="Home", destination="Shop", distance_km="5.00"):
    return {
        "start_location": start_location,
        "destination": destination,
        "distance_km": distance_km,
    }


def visit_fields(cursor, visit_id):
    # The columns that a trip save must never change.
    cursor.execute(
        """
        SELECT user_id, created_by_user_id, client_id, service_id, priority, status,
               planned_week, planned_date, planned_at, planned_duration_minutes,
               completed_date, started_at, ended_at, duration_minutes, description, price
        FROM visits
        WHERE id = %s
        """,
        (visit_id,),
    )
    return cursor.fetchone()


def visit_total(cursor, visit_id):
    cursor.execute(
        "SELECT distance_km, updated_by_user_id FROM visits WHERE id = %s",
        (visit_id,),
    )
    return cursor.fetchone()


def visit_legs(cursor, visit_id):
    cursor.execute(
        """
        SELECT position, start_location, destination, distance_km, created_by_user_id
        FROM visit_trip_legs
        WHERE visit_id = %s
        ORDER BY position, id
        """,
        (visit_id,),
    )
    return cursor.fetchall()


def snapshot_visit_trip(cursor, visit_id):
    return (
        visit_fields(cursor, visit_id),
        visit_total(cursor, visit_id),
        visit_legs(cursor, visit_id),
    )


def arrange_visit_with_legs(cursor, owner_id):
    visit_id = insert_visit_row(cursor, owner_id)
    save_visit_trip(owner_id, visit_id, [make_leg(Decimal("4.00"), "Old start", "Old end")])
    return visit_id


def read_trips(cursor):
    cursor.execute("SELECT * FROM trips ORDER BY id")
    return cursor.fetchall()


def test_put_trip_creates_legs_and_total(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    fields_before = visit_fields(migrated_cursor, visit_id)

    body = {"legs": [valid_leg("Home", "Pharmacy", "12.50"), valid_leg("Pharmacy", "Home", "3.25")]}

    with as_user(user_ids["worker"]):
        response = api_client.put(trip_url(visit_id), json=body)

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert response.content == b""

    assert visit_total(migrated_cursor, visit_id) == (Decimal("15.75"), user_ids["worker"])
    assert visit_legs(migrated_cursor, visit_id) == [
        (1, "Home", "Pharmacy", Decimal("12.50"), user_ids["worker"]),
        (2, "Pharmacy", "Home", Decimal("3.25"), user_ids["worker"]),
    ]
    assert visit_fields(migrated_cursor, visit_id) == fields_before


def test_put_trip_get_returns_what_put_saved(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    body = {"legs": [valid_leg("Home", "Pharmacy", "12.50"), valid_leg("Pharmacy", "Home", "3.25")]}

    put_trip(api_client, as_user, user_ids["worker"], visit_id, body)
    response = read_trip(api_client, as_user, user_ids["worker"], visit_id)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {
        "visit_id": visit_id,
        "distance_km": "15.75",
        "legs": [
            {"position": 1, "start_location": "Home", "destination": "Pharmacy", "distance_km": "12.50"},
            {"position": 2, "start_location": "Pharmacy", "destination": "Home", "distance_km": "3.25"},
        ],
    }


def test_put_trip_admin_saves_any_worker_visit(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])

    response = put_trip(
        api_client, as_user, user_ids["admin"], visit_id, {"legs": [valid_leg(distance_km="2.00")]}
    )

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert visit_total(migrated_cursor, visit_id) == (Decimal("2.00"), user_ids["admin"])
    assert visit_legs(migrated_cursor, visit_id)[0][4] == user_ids["admin"]
    assert visit_fields(migrated_cursor, visit_id)[0] == user_ids["worker"]


@pytest.mark.parametrize("status_value", ["planned", "completed"])
def test_put_trip_allowed_for_planned_and_completed(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids, status_value
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"], status_value=status_value)

    response = put_trip(
        api_client, as_user, user_ids["worker"], visit_id, {"legs": [valid_leg(distance_km="1.00")]}
    )

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert visit_total(migrated_cursor, visit_id)[0] == Decimal("1.00")


def test_put_trip_cancelled_visit_rejected_and_unchanged(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], status_value="cancelled", distance_km=Decimal("6.00")
    )
    insert_leg_row(migrated_cursor, user_ids["worker"], visit_id, 1, "Home", "Shop", Decimal("6.00"))
    before = snapshot_visit_trip(migrated_cursor, visit_id)

    response = put_trip(
        api_client, as_user, user_ids["worker"], visit_id, {"legs": [valid_leg(distance_km="1.00")]}
    )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert snapshot_visit_trip(migrated_cursor, visit_id) == before


def test_put_trip_replaces_with_fewer_legs(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    put_trip(
        api_client, as_user, user_ids["worker"], visit_id,
        {"legs": [valid_leg("A", "B", "1.00"), valid_leg("B", "C", "2.00"), valid_leg("C", "D", "3.00")]},
    )

    response = put_trip(
        api_client, as_user, user_ids["worker"], visit_id, {"legs": [valid_leg("X", "Y", "7.00")]}
    )

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert visit_legs(migrated_cursor, visit_id) == [
        (1, "X", "Y", Decimal("7.00"), user_ids["worker"]),
    ]
    assert visit_total(migrated_cursor, visit_id)[0] == Decimal("7.00")


def test_put_trip_replaces_with_more_legs(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = arrange_visit_with_legs(migrated_cursor, user_ids["worker"])

    response = put_trip(
        api_client, as_user, user_ids["worker"], visit_id,
        {"legs": [valid_leg("A", "B", "1.00"), valid_leg("B", "C", "2.00"), valid_leg("C", "D", "3.00")]},
    )

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert visit_legs(migrated_cursor, visit_id) == [
        (1, "A", "B", Decimal("1.00"), user_ids["worker"]),
        (2, "B", "C", Decimal("2.00"), user_ids["worker"]),
        (3, "C", "D", Decimal("3.00"), user_ids["worker"]),
    ]
    assert visit_total(migrated_cursor, visit_id)[0] == Decimal("6.00")


def test_put_trip_repeated_identical_request_no_duplicate_rows(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    body = {"legs": [valid_leg("A", "B", "1.00"), valid_leg("B", "C", "2.50")]}

    put_trip(api_client, as_user, user_ids["worker"], visit_id, body)
    first = snapshot_visit_trip(migrated_cursor, visit_id)

    response = put_trip(api_client, as_user, user_ids["worker"], visit_id, body)
    second = snapshot_visit_trip(migrated_cursor, visit_id)

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert len(second[2]) == 2
    assert second == first


def test_put_trip_positions_follow_list_index(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    body = {
        "legs": [
            valid_leg("S1", "S2", "1.00"),
            valid_leg("S2", "S3", "1.00"),
            valid_leg("S3", "S4", "1.00"),
            valid_leg("S4", "S5", "1.00"),
        ]
    }

    put_trip(api_client, as_user, user_ids["worker"], visit_id, body)

    positions = []
    starts = []

    for leg in visit_legs(migrated_cursor, visit_id):
        positions.append(leg[0])
        starts.append(leg[1])

    assert positions == [1, 2, 3, 4]
    assert starts == ["S1", "S2", "S3", "S4"]


@pytest.mark.parametrize(
    "distance_value, expected_text",
    [
        ("0", "0.00"),
        (0, "0.00"),
        ("99999999.99", "99999999.99"),
        (12.5, "12.50"),
        ("12.50", "12.50"),
    ],
    ids=["zero_string", "zero_number", "maximum_string", "number", "string"],
)
def test_put_trip_decimal_precision(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids,
    distance_value, expected_text
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])

    response = put_trip(
        api_client, as_user, user_ids["worker"], visit_id,
        {"legs": [valid_leg(distance_km=distance_value)]},
    )

    assert response.status_code == status.HTTP_204_NO_CONTENT

    trip = read_trip(api_client, as_user, user_ids["worker"], visit_id).json()

    assert trip["legs"][0]["distance_km"] == expected_text
    assert trip["distance_km"] == expected_text


def test_put_trip_json_number_sum_is_exact(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])

    response = put_trip(
        api_client, as_user, user_ids["worker"], visit_id,
        {"legs": [valid_leg(distance_km=0.1), valid_leg(distance_km=0.2)]},
    )

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert read_trip(api_client, as_user, user_ids["worker"], visit_id).json()["distance_km"] == "0.30"


def test_put_trip_total_null_when_any_leg_unknown(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    omitted_leg = {"start_location": "B", "destination": "C"}

    response = put_trip(
        api_client, as_user, user_ids["worker"], visit_id,
        {"legs": [valid_leg("A", "B", "2.00"), omitted_leg, valid_leg("C", "D", None)]},
    )

    assert response.status_code == status.HTTP_204_NO_CONTENT

    trip = read_trip(api_client, as_user, user_ids["worker"], visit_id).json()

    assert trip["distance_km"] is None
    assert trip["legs"][0]["distance_km"] == "2.00"
    assert trip["legs"][1]["distance_km"] is None
    assert trip["legs"][2]["distance_km"] is None


def test_put_trip_total_overflow_rejected_and_unchanged(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = arrange_visit_with_legs(migrated_cursor, user_ids["worker"])
    before = snapshot_visit_trip(migrated_cursor, visit_id)

    response = put_trip(
        api_client, as_user, user_ids["worker"], visit_id,
        {"legs": [valid_leg("A", "B", "99999999.99"), valid_leg("B", "C", "0.01")]},
    )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert snapshot_visit_trip(migrated_cursor, visit_id) == before


def test_put_trip_trims_locations(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])

    response = put_trip(
        api_client, as_user, user_ids["worker"], visit_id,
        {"legs": [valid_leg("  Home  ", "\tShop\n", "1.00")]},
    )

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert visit_legs(migrated_cursor, visit_id)[0][1:3] == ("Home", "Shop")


@pytest.mark.parametrize(
    "distance_value",
    [-1, "1.005", 1.005, "100000000", "NaN", "Infinity", "-Infinity", True, "abc", [1]],
    ids=[
        "negative", "three_decimals_string", "three_decimals_number", "too_large",
        "nan_string", "infinity_string", "negative_infinity_string", "bool",
        "text", "list",
    ],
)
def test_put_trip_invalid_distance_rejected_and_unchanged(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids, distance_value
):
    visit_id = arrange_visit_with_legs(migrated_cursor, user_ids["worker"])
    before = snapshot_visit_trip(migrated_cursor, visit_id)

    response = put_trip(
        api_client, as_user, user_ids["worker"], visit_id,
        {"legs": [valid_leg(distance_km=distance_value)]},
    )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert snapshot_visit_trip(migrated_cursor, visit_id) == before


@pytest.mark.parametrize(
    "distance_text",
    ['{"legs":[{"start_location":"A","destination":"B","distance_km":NaN}]}',
     '{"legs":[{"start_location":"A","destination":"B","distance_km":Infinity}]}',
     '{"legs":[{"start_location":"A","destination":"B","distance_km":-Infinity}]}'],
    ids=["raw_nan", "raw_infinity", "raw_negative_infinity"],
)
def test_put_trip_raw_json_non_finite_numbers_rejected(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids, distance_text
):
    visit_id = arrange_visit_with_legs(migrated_cursor, user_ids["worker"])
    before = snapshot_visit_trip(migrated_cursor, visit_id)

    response = put_raw_trip(api_client, as_user, user_ids["worker"], visit_id, distance_text)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert snapshot_visit_trip(migrated_cursor, visit_id) == before


@pytest.mark.parametrize(
    "leg",
    [
        {"destination": "B", "distance_km": "1.00"},
        {"start_location": "", "destination": "B", "distance_km": "1.00"},
        {"start_location": "   ", "destination": "B", "distance_km": "1.00"},
        {"start_location": "a" * 256, "destination": "B", "distance_km": "1.00"},
        {"start_location": 123, "destination": "B", "distance_km": "1.00"},
        {"start_location": None, "destination": "B", "distance_km": "1.00"},
        {"start_location": "A\x00B", "destination": "B", "distance_km": "1.00"},
        {"start_location": "\ud800", "destination": "B", "distance_km": "1.00"},
    ],
    ids=[
        "missing_start", "empty", "spaces", "too_long", "not_string", "null",
        "null_character", "lone_surrogate",
    ],
)
def test_put_trip_invalid_location_rejected_and_unchanged(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids, leg
):
    visit_id = arrange_visit_with_legs(migrated_cursor, user_ids["worker"])
    before = snapshot_visit_trip(migrated_cursor, visit_id)
    body = {"legs": [valid_leg("A", "B", "1.00"), leg]}

    with as_user(user_ids["worker"]):
        response = api_client.put(
            trip_url(visit_id),
            content=json.dumps(body),
            headers={"Content-Type": "application/json"},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert snapshot_visit_trip(migrated_cursor, visit_id) == before


@pytest.mark.parametrize(
    "body",
    [
        {"visit_id": 1, "legs": [valid_leg()]},
        {"user_id": 1, "legs": [valid_leg()]},
        {"created_by_user_id": 1, "legs": [valid_leg()]},
        {"distance_km": "5.00", "legs": [valid_leg()]},
        {"legs": [dict(valid_leg(), position=1)]},
        {"legs": [dict(valid_leg(), id=1)]},
        {"legs": [dict(valid_leg(), created_by_user_id=1)]},
        {"legs": [dict(valid_leg(), user_id=1)]},
    ],
    ids=[
        "top_visit_id", "top_user_id", "top_created_by", "top_distance",
        "leg_position", "leg_id", "leg_created_by", "leg_user_id",
    ],
)
def test_put_trip_extra_fields_rejected_and_unchanged(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids, body
):
    visit_id = arrange_visit_with_legs(migrated_cursor, user_ids["worker"])
    before = snapshot_visit_trip(migrated_cursor, visit_id)

    response = put_trip(api_client, as_user, user_ids["worker"], visit_id, body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert snapshot_visit_trip(migrated_cursor, visit_id) == before


@pytest.mark.parametrize(
    "content",
    [None, "{}", '{"legs": "abc"}', '{"legs": []}', '{"legs": null}', '{"legs": {}}', '{"legs": [1]}', "[]"],
    ids=["no_body", "no_legs", "legs_text", "empty_list", "legs_null", "legs_object", "leg_number", "list_body"],
)
def test_put_trip_missing_or_malformed_body_rejected(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids, content
):
    visit_id = arrange_visit_with_legs(migrated_cursor, user_ids["worker"])
    before = snapshot_visit_trip(migrated_cursor, visit_id)

    if content is None:
        with as_user(user_ids["worker"]):
            response = api_client.put(trip_url(visit_id))
    else:
        response = put_raw_trip(api_client, as_user, user_ids["worker"], visit_id, content)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert snapshot_visit_trip(migrated_cursor, visit_id) == before


@pytest.mark.parametrize("visit_id", ["0", "-1", "2147483648", "abc"])
def test_put_trip_invalid_path_id_gives_422(
    api_client, as_user, visit_trips_api_database, user_ids, visit_id
):
    with as_user(user_ids["worker"]):
        response = api_client.put(
            f"/api/v1/visits/{visit_id}/trip",
            json={"legs": [valid_leg()]},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


def test_put_trip_errors_do_not_echo_values(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])

    response = put_trip(
        api_client, as_user, user_ids["worker"], visit_id,
        {"legs": [valid_leg("Secret place", "Shop", "Secret 1")]},
    )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert "Secret" not in response.text


def test_put_trip_worker_other_worker_visit_and_missing_give_same_404(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    other_visit_id = arrange_visit_with_legs(migrated_cursor, user_ids["other_worker"])
    before = snapshot_visit_trip(migrated_cursor, other_visit_id)
    body = {"legs": [valid_leg(distance_km="9.00")]}

    other_response = put_trip(api_client, as_user, user_ids["worker"], other_visit_id, body)
    missing_response = put_trip(api_client, as_user, user_ids["worker"], 2147483647, body)

    assert other_response.status_code == status.HTTP_404_NOT_FOUND
    assert other_response.json() == VISIT_NOT_FOUND_BODY
    assert missing_response.status_code == status.HTTP_404_NOT_FOUND
    assert missing_response.json() == VISIT_NOT_FOUND_BODY
    assert other_response.text == missing_response.text
    assert snapshot_visit_trip(migrated_cursor, other_visit_id) == before


def test_put_trip_unknown_user(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = arrange_visit_with_legs(migrated_cursor, user_ids["worker"])
    before = snapshot_visit_trip(migrated_cursor, visit_id)
    unknown_user_id = max(user_ids.values()) + 1000

    response = put_trip(api_client, as_user, unknown_user_id, visit_id, {"legs": [valid_leg()]})

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}
    assert snapshot_visit_trip(migrated_cursor, visit_id) == before


@pytest.mark.parametrize(
    "settings",
    [{}, {"CARELOG_ENV": "production"}],
    ids=["no_settings", "not_development"],
)
def test_put_trip_unauthenticated(api_client, monkeypatch, settings):
    def fixed_settings(path):
        return settings

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", fixed_settings)
    monkeypatch.setattr("carelog.api.v1.routers.visits.save_visit_trip", unexpected_service_call)

    response = api_client.put(trip_url(1), json={"legs": [valid_leg()]})

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_put_trip_inactive_user(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids, role
):
    visit_id = arrange_visit_with_legs(migrated_cursor, user_ids["worker"])
    before = snapshot_visit_trip(migrated_cursor, visit_id)
    inactive_id = insert_user(migrated_cursor, f"inactive.put.trip.{role}@example.com", role, False)

    response = put_trip(api_client, as_user, inactive_id, visit_id, {"legs": [valid_leg()]})

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}
    assert snapshot_visit_trip(migrated_cursor, visit_id) == before


def test_put_trip_rollback_when_leg_insert_fails(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids, monkeypatch
):
    visit_id = arrange_visit_with_legs(migrated_cursor, user_ids["worker"])
    before = snapshot_visit_trip(migrated_cursor, visit_id)

    def failing_second_leg_insert(cursor, created_by_user_id, leg_visit_id, position, start, end, km):
        if position == 2:
            raise RuntimeError("Simulated leg failure")

        return real_insert_visit_trip_leg(
            cursor, created_by_user_id, leg_visit_id, position, start, end, km
        )

    monkeypatch.setattr("carelog.services.visit_trips.insert_visit_trip_leg", failing_second_leg_insert)

    body = {"legs": [valid_leg("A", "B", "1.00"), valid_leg("B", "C", "2.00")]}

    with as_user(user_ids["worker"]):
        with pytest.raises(RuntimeError):
            api_client.put(trip_url(visit_id), json=body)

    assert snapshot_visit_trip(migrated_cursor, visit_id) == before


def test_put_trip_rollback_when_total_update_fails(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids, monkeypatch
):
    visit_id = arrange_visit_with_legs(migrated_cursor, user_ids["worker"])
    before = snapshot_visit_trip(migrated_cursor, visit_id)

    def failing_total_update(cursor, updated_by_user_id, leg_visit_id, distance_km):
        raise RuntimeError("Simulated total failure")

    monkeypatch.setattr("carelog.services.visit_trips.update_visit_distance", failing_total_update)

    body = {"legs": [valid_leg("A", "B", "1.00"), valid_leg("B", "C", "2.00")]}

    with as_user(user_ids["worker"]):
        with pytest.raises(RuntimeError):
            api_client.put(trip_url(visit_id), json=body)

    assert snapshot_visit_trip(migrated_cursor, visit_id) == before


def test_put_trip_does_not_change_saved_trips(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    add_trip(user_ids["admin"], client_id, "Home", "Pharmacy", Decimal("3.00"))
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    trips_before = read_trips(migrated_cursor)

    response = put_trip(api_client, as_user, user_ids["worker"], visit_id, {"legs": [valid_leg()]})

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert len(trips_before) == 1
    assert read_trips(migrated_cursor) == trips_before


def test_put_trip_total_visible_on_visit_endpoint(
    api_client, as_user, visit_trips_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])

    put_trip(
        api_client, as_user, user_ids["worker"], visit_id,
        {"legs": [valid_leg("A", "B", "1.25"), valid_leg("B", "C", "0.10")]},
    )

    with as_user(user_ids["worker"]):
        response = api_client.get(f"/api/v1/visits/{visit_id}")

    assert response.status_code == status.HTTP_200_OK
    assert response.json()["distance_km"] == "1.35"


def test_put_trip_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    operation = document["paths"]["/api/v1/visits/{visit_id}/trip"]["put"]
    responses = operation["responses"]

    assert operation["requestBody"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/VisitTripUpdate"
    }
    assert "204" in responses
    assert "200" not in responses
    assert responses["401"]["description"] == "Authentication required"
    assert responses["403"]["description"] == "Forbidden"
    assert responses["404"]["description"] == "Visit not found"
    assert responses["422"]["description"] == "Invalid input"
