from decimal import Decimal

import pytest

from fastapi import status

from carelog.services.clients import add_client
from carelog.services.trips import add_trip
from carelog.services.visit_trips import save_visit_trip
from tests.postgres_helpers import insert_user, insert_visit


EXPECTED_TRIP_FIELDS = {
    "id",
    "client_id",
    "start_location",
    "destination",
    "distance_km",
}


def trips_url(client_id):
    return f"/api/v1/clients/{client_id}/trips"


@pytest.fixture
def trips_api_database(
    clients_api_database, migrated_cursor, connect_to_test_postgres, monkeypatch
):
    database = migrated_cursor.connection.info.dbname

    def get_test_connection():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr("carelog.services.trips.get_postgres_connection", get_test_connection)


def block_service_call(monkeypatch):
    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr(
        "carelog.api.v1.routers.trips.get_trips",
        unexpected_service_call,
    )
    monkeypatch.setattr(
        "carelog.api.v1.routers.trips.add_trip",
        unexpected_service_call,
    )
    monkeypatch.setattr(
        "carelog.api.v1.routers.trips.get_trip",
        unexpected_service_call,
    )
    monkeypatch.setattr(
        "carelog.api.v1.routers.trips.update_trip",
        unexpected_service_call,
    )
    monkeypatch.setattr(
        "carelog.api.v1.routers.trips.delete_trip",
        unexpected_service_call,
    )


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_list_trips_success(api_client, as_user, trips_api_database, user_ids, role):
    # Arrange
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")
    trip_id = add_trip(user_ids["admin"], client_id, "Home", "Pharmacy", Decimal("12.35"))

    # Act
    with as_user(user_ids[role]):
        response = api_client.get(trips_url(client_id))

    # Assert
    assert response.status_code == status.HTTP_200_OK
    assert response.json() == [
        {
            "id": trip_id,
            "client_id": client_id,
            "start_location": "Home",
            "destination": "Pharmacy",
            "distance_km": "12.35",
        }
    ]


def test_list_trips_filters_by_client_and_keeps_order(
    api_client, as_user, trips_api_database, user_ids
):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")
    other_client_id = add_client(user_ids["admin"], "Aino", "Laine")

    last_id = add_trip(user_ids["admin"], client_id, "Station", "Library")
    second_id = add_trip(user_ids["worker"], client_id, "Home", "Pharmacy")
    third_id = add_trip(user_ids["admin"], client_id, "Home", "Pharmacy")
    first_id = add_trip(user_ids["admin"], client_id, "Home", "Library")
    add_trip(user_ids["admin"], other_client_id, "Home", "Market")

    with as_user(user_ids["worker"]):
        response = api_client.get(trips_url(client_id))

    assert response.status_code == status.HTTP_200_OK

    returned_ids = []

    for trip in response.json():
        returned_ids.append(trip["id"])
        assert trip["client_id"] == client_id

    assert returned_ids == [first_id, second_id, third_id, last_id]


def test_list_trips_empty(api_client, as_user, trips_api_database, user_ids):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")

    with as_user(user_ids["admin"]):
        response = api_client.get(trips_url(client_id))

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == []


@pytest.mark.parametrize("client_id", [999999, 2147483647])
def test_list_trips_nonexistent_client(
    api_client, as_user, trips_api_database, user_ids, client_id
):
    with as_user(user_ids["admin"]):
        response = api_client.get(trips_url(client_id))

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == []


@pytest.mark.parametrize(
    "distance, expected",
    [
        (Decimal("7.50"), "7.50"),
        (Decimal("99999999.99"), "99999999.99"),
        (Decimal("0"), "0.00"),
        (None, None),
    ],
    ids=["decimal", "maximum", "zero", "null"],
)
def test_list_trips_distance_values(
    api_client, as_user, trips_api_database, user_ids, distance, expected
):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")
    add_trip(user_ids["admin"], client_id, "Home", "Pharmacy", distance)

    with as_user(user_ids["admin"]):
        response = api_client.get(trips_url(client_id))

    assert response.status_code == status.HTTP_200_OK
    assert response.json()[0]["distance_km"] == expected


def test_list_trips_omits_internal_fields(
    api_client, as_user, trips_api_database, user_ids
):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")
    add_trip(user_ids["admin"], client_id, "Home", "Pharmacy")

    with as_user(user_ids["admin"]):
        response = api_client.get(trips_url(client_id))

    assert response.status_code == status.HTTP_200_OK
    assert set(response.json()[0]) == EXPECTED_TRIP_FIELDS


@pytest.mark.parametrize(
    "client_id",
    ["0", "-1", "abc", "1.5", "2147483648", "99999999999999999999"],
)
def test_list_trips_rejects_invalid_id(
    api_client, as_user, user_ids, monkeypatch, client_id
):
    # The path parameter must fail validation before the service runs.
    block_service_call(monkeypatch)

    with as_user(user_ids["admin"]):
        response = api_client.get(trips_url(client_id))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_list_trips_inactive_user(
    api_client, as_user, trips_api_database, user_ids, migrated_cursor, role
):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")
    add_trip(user_ids["admin"], client_id, "Home", "Pharmacy")
    inactive_id = insert_user(migrated_cursor, "inactive.trip@example.com", role, False)

    with as_user(inactive_id):
        response = api_client.get(trips_url(client_id))

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_list_trips_unknown_user(api_client, as_user, trips_api_database, user_ids):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")
    unknown_user_id = max(user_ids.values()) + 1000

    with as_user(unknown_user_id):
        response = api_client.get(trips_url(client_id))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_list_trips_unauthenticated(api_client, monkeypatch):
    def empty_settings(path):
        return {}

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", empty_settings)
    block_service_call(monkeypatch)

    response = api_client.get(trips_url(1))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_list_trips_actor_id_cannot_be_overridden(
    api_client, as_user, trips_api_database, user_ids
):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")
    admin_id = user_ids["admin"]

    with as_user(user_ids["inactive"]):
        response = api_client.get(
            trips_url(client_id),
            params={"actor_user_id": admin_id, "role": "admin"},
            headers={"X-User-Id": str(admin_id)},
        )

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_list_trips_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    operation = document["paths"]["/api/v1/clients/{client_id}/trips"]["get"]
    parameters = operation["parameters"]

    assert len(parameters) == 1
    assert parameters[0]["name"] == "client_id"
    assert parameters[0]["in"] == "path"
    assert parameters[0]["required"] is True
    assert parameters[0]["schema"]["type"] == "integer"
    assert parameters[0]["schema"]["exclusiveMinimum"] == 0
    assert parameters[0]["schema"]["maximum"] == 2147483647

    schema_200 = operation["responses"]["200"]["content"]["application/json"]["schema"]
    assert schema_200["type"] == "array"
    assert schema_200["items"]["$ref"].endswith("/TripResponse")

    error_models = {
        "401": "/AuthenticationRequiredResponse",
        "403": "/ForbiddenResponse",
        "422": "/InvalidInputResponse",
    }

    for status_code, model_name in error_models.items():
        response = operation["responses"][status_code]
        schema = response["content"]["application/json"]["schema"]
        assert schema["$ref"].endswith(model_name)

    trip_model = document["components"]["schemas"]["TripResponse"]

    assert set(trip_model["properties"]) == EXPECTED_TRIP_FIELDS


# CREATE TRIP TESTS


def new_trip(**changes):
    body = {"start_location": "Home", "destination": "Pharmacy"}
    body.update(changes)
    return body


def count_trips(cursor):
    cursor.execute("SELECT COUNT(*) FROM trips")
    return cursor.fetchone()[0]


def select_saved_trip(cursor, trip_id):
    cursor.execute(
        "SELECT client_id, start_location, destination, distance_km, "
        "created_by_user_id, updated_by_user_id FROM trips WHERE id = %s",
        (trip_id,),
    )
    return cursor.fetchone()


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_create_trip_success(
    api_client, as_user, trips_api_database, user_ids, migrated_cursor, role
):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")
    body = new_trip(start_location="  Home  ", distance_km="12.35")

    with as_user(user_ids[role]):
        response = api_client.post(trips_url(client_id), json=body)

    assert response.status_code == status.HTTP_201_CREATED
    assert set(response.json()) == {"id"}
    assert select_saved_trip(migrated_cursor, response.json()["id"]) == (
        client_id,
        "Home",
        "Pharmacy",
        Decimal("12.35"),
        user_ids[role],
        None,
    )


@pytest.mark.parametrize(
    "changes, expected",
    [
        ({}, None),
        ({"distance_km": None}, None),
        ({"distance_km": 0}, Decimal("0.00")),
        ({"distance_km": 7.5}, Decimal("7.50")),
        ({"distance_km": "99999999.99"}, Decimal("99999999.99")),
    ],
    ids=["omitted", "null", "zero", "number", "maximum"],
)
def test_create_trip_distance_values(
    api_client, as_user, trips_api_database, user_ids, migrated_cursor,
    changes, expected
):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")

    with as_user(user_ids["admin"]):
        response = api_client.post(trips_url(client_id), json=new_trip(**changes))

    assert response.status_code == status.HTTP_201_CREATED
    assert select_saved_trip(migrated_cursor, response.json()["id"])[3] == expected


def test_create_trip_accepts_longest_location(
    api_client, as_user, trips_api_database, user_ids
):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")
    body = new_trip(start_location="a" * 255, destination="b" * 255)

    with as_user(user_ids["admin"]):
        response = api_client.post(trips_url(client_id), json=body)

    assert response.status_code == status.HTTP_201_CREATED


INVALID_TRIP_BODIES = [
    {},
    {"destination": "Pharmacy"},
    {"start_location": "Home"},
    new_trip(start_location=None),
    new_trip(destination=None),
    new_trip(start_location=5),
    new_trip(start_location=""),
    new_trip(destination="   "),
    new_trip(start_location="a" * 256),
    new_trip(destination="b" * 256),
    new_trip(start_location="Ho\x00me"),
    new_trip(destination="Pharm\x00acy"),
    new_trip(distance_km=-1),
    new_trip(distance_km="1.001"),
    new_trip(distance_km="100000000"),
    new_trip(distance_km="NaN"),
    new_trip(distance_km="Infinity"),
    new_trip(distance_km="abc"),
    new_trip(distance_km=True),
    new_trip(client_id=1),
    new_trip(created_by_user_id=1),
    new_trip(actor_user_id=1),
    new_trip(role="admin"),
    [],
]


@pytest.mark.parametrize("body", INVALID_TRIP_BODIES)
def test_create_trip_rejects_invalid_body(
    api_client, as_user, trips_api_database, user_ids, migrated_cursor, body
):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")

    with as_user(user_ids["admin"]):
        response = api_client.post(trips_url(client_id), json=body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_trips(migrated_cursor) == 0


@pytest.mark.parametrize("client_id", ["0", "-1", "abc", "2147483648"])
def test_create_trip_rejects_invalid_id(
    api_client, as_user, user_ids, monkeypatch, client_id
):
    block_service_call(monkeypatch)

    with as_user(user_ids["admin"]):
        response = api_client.post(trips_url(client_id), json=new_trip())

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize("client_id", [999999, 2147483647])
def test_create_trip_missing_client(
    api_client, as_user, trips_api_database, user_ids, migrated_cursor, client_id
):
    with as_user(user_ids["worker"]):
        response = api_client.post(trips_url(client_id), json=new_trip())

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Client not found"}
    assert count_trips(migrated_cursor) == 0


@pytest.mark.parametrize(
    "user, expected_status, detail",
    [
        ("inactive", 403, "Forbidden"),
        ("unknown", 401, "Authentication required"),
    ],
)
@pytest.mark.parametrize("client_exists", [True, False])
def test_create_trip_rejects_user(
    api_client, as_user, trips_api_database, user_ids, migrated_cursor,
    user, expected_status, detail, client_exists
):
    client_id = 999999

    if client_exists:
        client_id = add_client(user_ids["admin"], "Matti", "Virtanen")

    actor_id = max(user_ids.values()) + 1000

    if user in user_ids:
        actor_id = user_ids[user]

    # Identity given by the request must not replace the real actor.
    with as_user(actor_id):
        response = api_client.post(
            trips_url(client_id),
            json=new_trip(),
            params={"actor_user_id": user_ids["admin"]},
            headers={"X-User-Id": str(user_ids["admin"])},
        )

    assert response.status_code == expected_status
    assert response.json() == {"detail": detail}
    assert count_trips(migrated_cursor) == 0


def test_create_trip_unauthenticated(api_client, monkeypatch):
    def empty_settings(path):
        return {}

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", empty_settings)
    block_service_call(monkeypatch)

    response = api_client.post(trips_url(1), json=new_trip())

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_create_trip_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()
    operation = document["paths"]["/api/v1/clients/{client_id}/trips"]["post"]

    models = {
        "201": "/TripCreateResponse",
        "401": "/AuthenticationRequiredResponse",
        "403": "/ForbiddenResponse",
        "404": "/ClientNotFoundResponse",
        "422": "/InvalidInputResponse",
    }

    for status_code, model_name in models.items():
        response = operation["responses"][status_code]
        schema = response["content"]["application/json"]["schema"]
        assert schema["$ref"].endswith(model_name)

    body_schema = operation["requestBody"]["content"]["application/json"]["schema"]
    assert body_schema["$ref"].endswith("/TripCreate")

    request_model = document["components"]["schemas"]["TripCreate"]
    assert request_model["additionalProperties"] is False
    assert set(request_model["properties"]) == {
        "start_location",
        "destination",
        "distance_km",
    }
    assert set(request_model["required"]) == {"start_location", "destination"}


# GET TRIP TESTS


def trip_url(trip_id):
    return f"/api/v1/trips/{trip_id}"


def add_test_trip(user_ids, role="admin", distance=Decimal("12.35")):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")
    trip_id = add_trip(user_ids[role], client_id, "Home", "Pharmacy", distance)
    return client_id, trip_id


@pytest.mark.parametrize("role", ["admin", "worker", "other_worker"])
def test_get_trip_success(api_client, as_user, trips_api_database, user_ids, role):
    # Saved trips are shared, so also another worker may read them.
    client_id, trip_id = add_test_trip(user_ids, "worker")

    with as_user(user_ids[role]):
        response = api_client.get(trip_url(trip_id))

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {
        "id": trip_id,
        "client_id": client_id,
        "start_location": "Home",
        "destination": "Pharmacy",
        "distance_km": "12.35",
    }


@pytest.mark.parametrize(
    "distance, expected",
    [(Decimal("0"), "0.00"), (None, None)],
    ids=["zero", "null"],
)
def test_get_trip_distance_values(
    api_client, as_user, trips_api_database, user_ids, distance, expected
):
    _, trip_id = add_test_trip(user_ids, distance=distance)

    with as_user(user_ids["admin"]):
        response = api_client.get(trip_url(trip_id))

    assert response.json()["distance_km"] == expected


@pytest.mark.parametrize("trip_id", [999999, 2147483647])
def test_get_trip_not_found(
    api_client, as_user, trips_api_database, user_ids, trip_id
):
    with as_user(user_ids["worker"]):
        response = api_client.get(trip_url(trip_id))

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Trip not found"}


@pytest.mark.parametrize("trip_id", ["0", "-1", "abc", "1.5", "2147483648"])
def test_get_trip_rejects_invalid_id(
    api_client, as_user, user_ids, monkeypatch, trip_id
):
    block_service_call(monkeypatch)

    with as_user(user_ids["admin"]):
        response = api_client.get(trip_url(trip_id))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize(
    "user, expected_status, detail",
    [
        ("inactive", 403, "Forbidden"),
        ("unknown", 401, "Authentication required"),
    ],
)
def test_get_trip_rejects_user(
    api_client, as_user, trips_api_database, user_ids, user, expected_status, detail
):
    _, trip_id = add_test_trip(user_ids)
    actor_id = max(user_ids.values()) + 1000

    if user in user_ids:
        actor_id = user_ids[user]

    with as_user(actor_id):
        response = api_client.get(
            trip_url(trip_id),
            params={"actor_user_id": user_ids["admin"]},
            headers={"X-User-Id": str(user_ids["admin"])},
        )

    assert response.status_code == expected_status
    assert response.json() == {"detail": detail}


def test_get_trip_unauthenticated(api_client, monkeypatch):
    def empty_settings(path):
        return {}

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", empty_settings)
    block_service_call(monkeypatch)

    response = api_client.get(trip_url(1))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_get_trip_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()
    operation = document["paths"]["/api/v1/trips/{trip_id}"]["get"]

    models = {
        "200": "/TripResponse",
        "401": "/AuthenticationRequiredResponse",
        "403": "/ForbiddenResponse",
        "404": "/TripNotFoundResponse",
        "422": "/InvalidInputResponse",
    }

    for status_code, model_name in models.items():
        response = operation["responses"][status_code]
        schema = response["content"]["application/json"]["schema"]
        assert schema["$ref"].endswith(model_name)

    parameter = operation["parameters"][0]
    assert parameter["schema"]["exclusiveMinimum"] == 0
    assert parameter["schema"]["maximum"] == 2147483647


# UPDATE TRIP TESTS


@pytest.mark.parametrize("role", ["admin", "worker", "other_worker"])
def test_update_trip_success_and_audit(
    api_client, as_user, trips_api_database, user_ids, migrated_cursor, role
):
    # Saved trips are shared, so every active user may update them.
    client_id, trip_id = add_test_trip(user_ids)
    body = {"start_location": " Station ", "destination": "Library", "distance_km": "3.40"}

    with as_user(user_ids[role]):
        response = api_client.patch(trip_url(trip_id), json=body)

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert response.content == b""
    assert select_saved_trip(migrated_cursor, trip_id) == (
        client_id,
        "Station",
        "Library",
        Decimal("3.40"),
        user_ids["admin"],
        user_ids[role],
    )


@pytest.mark.parametrize(
    "body, expected",
    [
        ({"destination": "Library"}, ("Home", "Library", Decimal("12.35"))),
        ({"distance_km": None}, ("Home", "Pharmacy", None)),
        ({"distance_km": 0}, ("Home", "Pharmacy", Decimal("0.00"))),
        ({"distance_km": "99999999.99"}, ("Home", "Pharmacy", Decimal("99999999.99"))),
    ],
    ids=["omitted", "cleared", "zero", "maximum"],
)
def test_update_trip_partial(
    api_client, as_user, trips_api_database, user_ids, migrated_cursor, body, expected
):
    _, trip_id = add_test_trip(user_ids)

    with as_user(user_ids["worker"]):
        response = api_client.patch(trip_url(trip_id), json=body)

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert select_saved_trip(migrated_cursor, trip_id)[1:4] == expected


@pytest.mark.parametrize(
    "body",
    [
        {},
        [],
        {"start_location": None},
        {"destination": None},
        {"start_location": ""},
        {"destination": "   "},
        {"start_location": "a" * 256},
        {"destination": "Pharm\x00acy"},
        {"start_location": 5},
        {"distance_km": -1},
        {"distance_km": "1.001"},
        {"distance_km": "100000000"},
        {"distance_km": "NaN"},
        {"distance_km": True},
        {"client_id": 1},
        {"created_by_user_id": 1},
        {"updated_by_user_id": 1},
        {"destination": "Library", "role": "admin"},
        {"destination": "Library", "distance_km": -1},
    ],
)
def test_update_trip_rejects_invalid_body(
    api_client, as_user, trips_api_database, user_ids, migrated_cursor, body
):
    _, trip_id = add_test_trip(user_ids)
    before = select_saved_trip(migrated_cursor, trip_id)

    with as_user(user_ids["admin"]):
        response = api_client.patch(trip_url(trip_id), json=body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert select_saved_trip(migrated_cursor, trip_id) == before


@pytest.mark.parametrize("trip_id", [999999, 2147483647])
def test_update_trip_not_found(
    api_client, as_user, trips_api_database, user_ids, trip_id
):
    with as_user(user_ids["admin"]):
        response = api_client.patch(trip_url(trip_id), json={"destination": "Library"})

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Trip not found"}


@pytest.mark.parametrize("trip_id", ["0", "-1", "abc", "2147483648"])
def test_update_trip_rejects_invalid_id(
    api_client, as_user, user_ids, monkeypatch, trip_id
):
    block_service_call(monkeypatch)

    with as_user(user_ids["admin"]):
        response = api_client.patch(trip_url(trip_id), json={"destination": "Library"})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize(
    "user, expected_status, detail",
    [
        ("inactive", 403, "Forbidden"),
        ("unknown", 401, "Authentication required"),
    ],
)
def test_update_trip_rejects_user(
    api_client, as_user, trips_api_database, user_ids, migrated_cursor,
    user, expected_status, detail
):
    _, trip_id = add_test_trip(user_ids)
    before = select_saved_trip(migrated_cursor, trip_id)
    actor_id = max(user_ids.values()) + 1000

    if user in user_ids:
        actor_id = user_ids[user]

    with as_user(actor_id):
        response = api_client.patch(
            trip_url(trip_id),
            json={"destination": "Library"},
            params={"actor_user_id": user_ids["admin"]},
            headers={"X-User-Id": str(user_ids["admin"])},
        )

    assert response.status_code == expected_status
    assert response.json() == {"detail": detail}
    assert select_saved_trip(migrated_cursor, trip_id) == before


def test_update_trip_unauthenticated(api_client, monkeypatch):
    def empty_settings(path):
        return {}

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", empty_settings)
    block_service_call(monkeypatch)

    response = api_client.patch(trip_url(1), json={"destination": "Library"})

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_update_trip_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()
    operation = document["paths"]["/api/v1/trips/{trip_id}"]["patch"]

    assert "content" not in operation["responses"]["204"]

    models = {
        "401": "/AuthenticationRequiredResponse",
        "403": "/ForbiddenResponse",
        "404": "/TripNotFoundResponse",
        "422": "/InvalidInputResponse",
    }

    for status_code, model_name in models.items():
        response = operation["responses"][status_code]
        schema = response["content"]["application/json"]["schema"]
        assert schema["$ref"].endswith(model_name)

    request_model = document["components"]["schemas"]["TripUpdate"]
    assert request_model["additionalProperties"] is False
    assert set(request_model["properties"]) == {
        "start_location",
        "destination",
        "distance_km",
    }
    assert "required" not in request_model


# DELETE TRIP TESTS


@pytest.mark.parametrize(
    "creator, actor",
    [("worker", "admin"), ("admin", "admin"), ("worker", "worker")],
)
def test_delete_trip_success(
    api_client, as_user, trips_api_database, user_ids, migrated_cursor, creator, actor
):
    client_id, trip_id = add_test_trip(user_ids, creator)
    other_trip_id = add_trip(user_ids[creator], client_id, "Home", "Library")

    with as_user(user_ids[actor]):
        response = api_client.delete(trip_url(trip_id))

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert response.content == b""
    assert select_saved_trip(migrated_cursor, trip_id) is None
    assert select_saved_trip(migrated_cursor, other_trip_id) is not None


@pytest.mark.parametrize("creator", ["admin", "other_worker"])
def test_delete_trip_worker_cannot_delete_others(
    api_client, as_user, trips_api_database, user_ids, migrated_cursor, creator
):
    _, trip_id = add_test_trip(user_ids, creator)
    before = select_saved_trip(migrated_cursor, trip_id)

    with as_user(user_ids["worker"]):
        response = api_client.delete(
            trip_url(trip_id),
            params={"actor_user_id": user_ids["admin"], "role": "admin"},
            headers={"X-User-Id": str(user_ids["admin"])},
        )

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Trip not found"}
    assert select_saved_trip(migrated_cursor, trip_id) == before


@pytest.mark.parametrize("trip_id", [999999, 2147483647])
def test_delete_trip_not_found(
    api_client, as_user, trips_api_database, user_ids, trip_id
):
    with as_user(user_ids["admin"]):
        response = api_client.delete(trip_url(trip_id))

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Trip not found"}


def select_visit_mileage(cursor, visit_id):
    cursor.execute("SELECT distance_km FROM visits WHERE id = %s", (visit_id,))
    total = cursor.fetchone()[0]

    cursor.execute(
        "SELECT * FROM visit_trip_legs WHERE visit_id = %s ORDER BY position",
        (visit_id,),
    )

    return total, cursor.fetchall()


def test_delete_trip_keeps_visit_mileage(
    api_client, as_user, trips_api_database, user_ids, migrated_cursor,
    connect_to_test_postgres, monkeypatch
):
    database = migrated_cursor.connection.info.dbname

    def get_test_connection():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr(
        "carelog.services.visit_trips.get_postgres_connection", get_test_connection
    )

    _, trip_id = add_test_trip(user_ids, "worker")
    visit_id = insert_visit(migrated_cursor, user_ids["worker"])
    leg = {
        "start_location": "Home",
        "destination": "Pharmacy",
        "distance_km": Decimal("12.35"),
    }
    save_visit_trip(user_ids["worker"], visit_id, [leg])
    before = select_visit_mileage(migrated_cursor, visit_id)

    with as_user(user_ids["worker"]):
        response = api_client.delete(trip_url(trip_id))

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert before[0] == Decimal("12.35")
    assert len(before[1]) == 1
    assert select_visit_mileage(migrated_cursor, visit_id) == before


@pytest.mark.parametrize("trip_id", ["0", "-1", "abc", "2147483648"])
def test_delete_trip_rejects_invalid_id(
    api_client, as_user, user_ids, monkeypatch, trip_id
):
    block_service_call(monkeypatch)

    with as_user(user_ids["admin"]):
        response = api_client.delete(trip_url(trip_id))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize(
    "user, expected_status, detail",
    [
        ("inactive", 403, "Forbidden"),
        ("unknown", 401, "Authentication required"),
    ],
)
def test_delete_trip_rejects_user(
    api_client, as_user, trips_api_database, user_ids, migrated_cursor,
    user, expected_status, detail
):
    _, trip_id = add_test_trip(user_ids)
    before = select_saved_trip(migrated_cursor, trip_id)
    actor_id = max(user_ids.values()) + 1000

    if user in user_ids:
        actor_id = user_ids[user]

    with as_user(actor_id):
        response = api_client.delete(trip_url(trip_id))

    assert response.status_code == expected_status
    assert response.json() == {"detail": detail}
    assert select_saved_trip(migrated_cursor, trip_id) == before


def test_delete_trip_unauthenticated(api_client, monkeypatch):
    def empty_settings(path):
        return {}

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", empty_settings)
    block_service_call(monkeypatch)

    response = api_client.delete(trip_url(1))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_delete_trip_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()
    operation = document["paths"]["/api/v1/trips/{trip_id}"]["delete"]

    assert "content" not in operation["responses"]["204"]
    assert "requestBody" not in operation

    models = {
        "401": "/AuthenticationRequiredResponse",
        "403": "/ForbiddenResponse",
        "404": "/TripNotFoundResponse",
        "422": "/InvalidInputResponse",
    }

    for status_code, model_name in models.items():
        response = operation["responses"][status_code]
        schema = response["content"]["application/json"]["schema"]
        assert schema["$ref"].endswith(model_name)
