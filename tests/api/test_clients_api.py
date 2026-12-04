from decimal import Decimal

import pytest

from fastapi import status

from carelog.services.clients import add_client, archive_client
from tests.postgres_helpers import insert_service, insert_user


CLIENTS_URL = "/api/v1/clients"

EXPECTED_CLIENT_FIELDS = {
    "id",
    "first_name",
    "last_name",
    "phone",
    "email",
    "street_address",
    "postal_code",
    "city",
}


def test_health_endpoint(api_client) -> None:
    response = api_client.get("/health")

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {"status": "ok"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_list_clients_success(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
    role,
) -> None:
    # Arrange

    client_id = add_client(
        user_ids["admin"],
        "Matti",
        "Virtanen",
    )

    # Act

    with as_user(user_ids[role]):
        response = api_client.get(CLIENTS_URL)

    # Assert

    assert response.status_code == status.HTTP_200_OK

    response_content = response.json()

    assert isinstance(response_content, list)
    assert len(response_content) == 1

    assert response_content[0]["id"] == client_id
    assert response_content[0]["first_name"] == "Matti"
    assert response_content[0]["last_name"] == "Virtanen"

    assert set(response_content[0]) == EXPECTED_CLIENT_FIELDS


def test_list_clients_empty(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
) -> None:

    with as_user(user_ids["admin"]):
        response = api_client.get(CLIENTS_URL)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == []


def test_list_clients_unknown_user(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
) -> None:

    unknown_user_id = max(user_ids.values()) + 1

    with as_user(unknown_user_id):
        response = api_client.get(CLIENTS_URL)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {
        "detail": "Authentication required"
    }


def test_list_clients_inactive_user(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
) -> None:

    with as_user(user_ids["inactive"]):
        response = api_client.get(CLIENTS_URL)

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_list_clients_unauthenticated(
    api_client,
    monkeypatch,
) -> None:

    monkeypatch.setattr(
        "carelog.api.dependencies.dotenv_values",
        lambda path: {},
    )

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr(
        "carelog.api.v1.routers.clients.get_clients",
        unexpected_service_call,
    )

    response = api_client.get(CLIENTS_URL)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {
        "detail": "Authentication required"
    }


def test_list_clients_actor_id_cannot_be_overridden(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
) -> None:

    with as_user(user_ids["inactive"]):
        response = api_client.get(
            CLIENTS_URL,
            params={"actor_user_id": user_ids["admin"]},
        )

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param(
            {
                "first_name": "Aino",
                "last_name": "Mäkinen",
                "phone": "+358401234567",
                "email": "aino@example.com",
                "street_address": "Testikatu 5",
                "postal_code": "00100",
                "city": "Helsinki",
                "distance_from_home_km": "12.35",
            },
            id="all-fields",
        ),
        pytest.param(
            {"first_name": "Eero", "last_name": "Laine"},
            id="required-fields-only",
        ),
    ],
)
def test_create_client_as_admin(
    api_client, as_user, clients_api_database, user_ids, migrated_cursor, payload,
) -> None:
    admin_id = user_ids["admin"]
    with as_user(admin_id):
        response = api_client.post(CLIENTS_URL, json=payload)

    assert response.status_code == status.HTTP_201_CREATED
    body = response.json()
    assert isinstance(body, dict)
    assert set(body) == {"id"}
    client_id = body["id"]
    assert type(client_id) is int
    assert client_id > 0

    migrated_cursor.execute(
        """
        SELECT first_name, last_name, phone, email, street_address, postal_code,
               city, distance_from_home_km, created_by_user_id
        FROM clients WHERE id = %s
        """,
        (client_id,),
    )
    distance = payload.get("distance_from_home_km")
    assert migrated_cursor.fetchone() == (
        payload["first_name"], payload["last_name"], payload.get("phone"),
        payload.get("email"), payload.get("street_address"), payload.get("postal_code"),
        payload.get("city"), Decimal(distance) if distance is not None else None, admin_id,
    )

    with as_user(admin_id):
        listing = api_client.get(CLIENTS_URL)

    assert listing.status_code == status.HTTP_200_OK
    expected_client = {field: payload.get(field) for field in EXPECTED_CLIENT_FIELDS}
    expected_client["id"] = client_id
    assert listing.json() == [expected_client]


@pytest.fixture
def unchanged_clients(clients_api_database, migrated_cursor, user_ids):
    # A pre-existing row also makes unintended updates and deletes visible.
    client_id = add_client(user_ids["admin"], "Existing", "Client")
    query = "SELECT * FROM clients ORDER BY id"
    before = migrated_cursor.execute(query).fetchall()
    yield client_id
    assert migrated_cursor.execute(query).fetchall() == before


@pytest.mark.parametrize(
    "payload",
    [
        {"last_name": "Laine"},
        {"first_name": "Aino"},
        {"first_name": 12, "last_name": "Laine"},
        {"first_name": "Aino", "last_name": None},
        {"first_name": "Aino", "last_name": "Laine", "phone": []},
        {"first_name": "Aino", "last_name": "Laine", "distance_from_home_km": "far"},
        {"first_name": "Aino", "last_name": "Laine", "nickname": "A"},
        {"first_name": "Aino", "last_name": "Laine", "actor_user_id": 42},
        {"first_name": "Aino", "last_name": "Laine", "created_by_user_id": 42},
    ],
    ids=[
        "missing-first-name", "missing-last-name", "numeric-first-name", "null-last-name",
        "invalid-phone-type", "invalid-distance", "unknown-field", "actor-id", "creator-id",
    ],
)
def test_create_client_rejects_invalid_body(
    api_client, as_user, user_ids, unchanged_clients, payload, caplog,
):
    email = "private-validation-marker@example.test"
    caplog.set_level("DEBUG")
    with as_user(user_ids["admin"]):
        response = api_client.post(CLIENTS_URL, json={**payload, "email": email})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert email not in caplog.text
    assert [r.getMessage() for r in caplog.records if r.name == "carelog.api.errors"] == [
        "Request rejected: RequestValidationError"
    ]


def test_create_client_rejects_malformed_json(
    api_client, as_user, user_ids, unchanged_clients, caplog,
):
    email = "private-json-marker@example.test"
    caplog.set_level("DEBUG")
    with as_user(user_ids["admin"]):
        response = api_client.post(
            CLIENTS_URL,
            content='{"email": "' + email + '",',
            headers={"Content-Type": "application/json"},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert email not in caplog.text


def test_create_client_openapi_validation_response(api_client):
    document = api_client.get("/openapi.json").json()
    responses = document["paths"][CLIENTS_URL]["post"]["responses"]
    schema = responses["422"]["content"]["application/json"]["schema"]
    model_name = schema["$ref"].split("/")[-1]
    model = document["components"]["schemas"][model_name]
    assert model["required"] == ["detail"]
    assert set(model["properties"]) == {"detail"}
    assert model["properties"]["detail"]["const"] == "Invalid input"


def test_create_client_validation_response_omits_personal_data(
    api_client, as_user, user_ids, unchanged_clients,
):
    email = "private-client-marker@example.test"
    with as_user(user_ids["admin"]):
        response = api_client.post(CLIENTS_URL, json={"last_name": "Laine", "email": email})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert email not in response.text


@pytest.mark.parametrize(
    "field, value",
    [
        ("first_name", ""),
        ("last_name", "  "),
        ("first_name", "a" * 101),
        ("last_name", "a" * 101),
        ("phone", "1" * 51),
        ("email", "a" * 254 + "@b"),
        ("street_address", "a" * 256),
        ("postal_code", "1" * 21),
        ("city", "a" * 101),
        ("phone", "  "),
        ("street_address", "Test\x00street"),
        ("email", "invalid-address"),
        ("postal_code", "12A45"),
        ("distance_from_home_km", "-0.01"),
        ("distance_from_home_km", "1.001"),
        ("distance_from_home_km", "100000000"),
    ],
)
def test_create_client_rejects_invalid_values(
    api_client, as_user, user_ids, unchanged_clients, field, value,
):
    payload = {"first_name": "Aino", "last_name": "Laine", field: value}
    with as_user(user_ids["admin"]):
        response = api_client.post(CLIENTS_URL, json=payload)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize(
    "actor, expected_status, detail",
    [
        ("unknown", status.HTTP_401_UNAUTHORIZED, "Authentication required"),
        ("inactive", status.HTTP_403_FORBIDDEN, "Forbidden"),
        ("worker", status.HTTP_403_FORBIDDEN, "Forbidden"),
    ],
)
def test_create_client_rejects_unauthorized_actor(
    api_client, as_user, user_ids, unchanged_clients, actor, expected_status, detail,
):
    actor_id = max(user_ids.values()) + 1 if actor == "unknown" else user_ids[actor]
    # A worker cannot claim the admin identity through the query string.
    params = {"actor_user_id": user_ids["admin"]} if actor == "worker" else {}
    with as_user(actor_id):
        response = api_client.post(
            CLIENTS_URL, params=params, json={"first_name": "Aino", "last_name": "Laine"},
        )

    assert response.status_code == expected_status
    assert response.json() == {"detail": detail}


def test_create_client_requires_authentication(
    api_client, monkeypatch, unchanged_clients,
):
    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", lambda path: {})
    response = api_client.post(CLIENTS_URL, json={"first_name": "Aino", "last_name": "Laine"})

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.fixture
def inactive_users(migrated_cursor, user_ids):
    # The standard test users include one inactive worker. An inactive
    # admin is added here, so both inactive roles can be tested.
    return {
        "admin": insert_user(
            migrated_cursor,
            "inactive.admin.test@example.com",
            "admin",
            False
        ),
        "worker": user_ids["inactive"]
    }


# GET CLIENT BY ID TESTS


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_get_client_success(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
    role
):
    # Arrange

    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")

    # Act

    with as_user(user_ids[role]):
        response = api_client.get(f"{CLIENTS_URL}/{client_id}")

    # Assert

    assert response.status_code == status.HTTP_200_OK

    payload = response.json()

    # Only the ClientResponse fields, never audit or internal columns
    assert set(payload) == EXPECTED_CLIENT_FIELDS

    assert payload == {
        "id": client_id,
        "first_name": "Matti",
        "last_name": "Virtanen",
        "phone": None,
        "email": None,
        "street_address": None,
        "postal_code": None,
        "city": None
    }


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_get_client_with_values(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
    role
):
    client_id = add_client(
        user_ids["admin"],
        "Matti",
        "Virtanen",
        phone="040-1234567",
        email="matti.virtanen@example.com",
        street_address="Mannerheimintie 1",
        postal_code="00100",
        city="Helsinki",
        distance_from_home_km=Decimal("1.50")
    )

    with as_user(user_ids[role]):
        response = api_client.get(f"{CLIENTS_URL}/{client_id}")

    assert response.status_code == status.HTTP_200_OK

    payload = response.json()

    # distance_from_home_km is not one of the response fields
    assert set(payload) == EXPECTED_CLIENT_FIELDS

    assert payload == {
        "id": client_id,
        "first_name": "Matti",
        "last_name": "Virtanen",
        "phone": "040-1234567",
        "email": "matti.virtanen@example.com",
        "street_address": "Mannerheimintie 1",
        "postal_code": "00100",
        "city": "Helsinki"
    }


def test_get_client_archived_remains_readable(
    api_client,
    as_user,
    clients_api_database,
    user_ids
):
    # An archived client stays readable by ID but is hidden from the
    # client listing.

    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")

    assert archive_client(user_ids["admin"], client_id)

    with as_user(user_ids["worker"]):
        response = api_client.get(f"{CLIENTS_URL}/{client_id}")

    assert response.status_code == status.HTTP_200_OK
    assert response.json()["id"] == client_id

    with as_user(user_ids["worker"]):
        listing = api_client.get(CLIENTS_URL)

    assert listing.status_code == status.HTTP_200_OK
    assert listing.json() == []


@pytest.mark.parametrize("client_id", [999999, 2147483647])
def test_get_client_not_found(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
    client_id
):
    with as_user(user_ids["admin"]):
        response = api_client.get(f"{CLIENTS_URL}/{client_id}")

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Client not found"}


@pytest.mark.parametrize(
    "client_id",
    ["0", "-1", "abc", "1.5", "2147483648", "99999999999999999999"]
)
def test_get_client_rejects_invalid_id(
    api_client,
    as_user,
    user_ids,
    monkeypatch,
    client_id
):
    # The path parameter must fail validation before the service runs.

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr(
        "carelog.api.v1.routers.clients.get_client",
        unexpected_service_call
    )

    with as_user(user_ids["admin"]):
        response = api_client.get(f"{CLIENTS_URL}/{client_id}")

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize("client_exists", [True, False])
def test_get_client_unknown_user(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
    client_exists
):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")
    unknown_user_id = max(user_ids.values()) + 1000

    if client_exists:
        requested_id = client_id
    else:
        requested_id = 999999

    with as_user(unknown_user_id):
        response = api_client.get(f"{CLIENTS_URL}/{requested_id}")

    # The answer is the same whether or not the client exists
    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_get_client_unauthenticated(api_client, monkeypatch):

    monkeypatch.setattr(
        "carelog.api.dependencies.dotenv_values",
        lambda path: {}
    )

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr(
        "carelog.api.v1.routers.clients.get_client",
        unexpected_service_call
    )

    response = api_client.get(f"{CLIENTS_URL}/1")

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
@pytest.mark.parametrize("client_exists", [True, False])
def test_get_client_inactive_user(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
    inactive_users,
    role,
    client_exists
):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")

    if client_exists:
        requested_id = client_id
    else:
        requested_id = 999999

    with as_user(inactive_users[role]):
        response = api_client.get(f"{CLIENTS_URL}/{requested_id}")

    # An inactive user is forbidden whether or not the client exists
    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_get_client_actor_id_cannot_be_overridden(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
    inactive_users,
    role
):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")

    with as_user(inactive_users[role]):
        response = api_client.get(
            f"{CLIENTS_URL}/{client_id}",
            params={"actor_user_id": user_ids["admin"]}
        )

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_get_client_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    path_item = document["paths"]["/api/v1/clients/{client_id}"]

    assert "get" in path_item

    operation = path_item["get"]

    parameters = operation["parameters"]

    assert len(parameters) == 1

    parameter = parameters[0]

    assert parameter["name"] == "client_id"
    assert parameter["in"] == "path"
    assert parameter["required"] is True
    assert parameter["schema"]["type"] == "integer"
    assert parameter["schema"]["exclusiveMinimum"] == 0
    assert parameter["schema"]["maximum"] == 2147483647

    response_200 = operation["responses"]["200"]
    schema_200 = response_200["content"]["application/json"]["schema"]
    assert schema_200["$ref"].endswith("/ClientResponse")

    response_422 = operation["responses"]["422"]
    schema_422 = response_422["content"]["application/json"]["schema"]
    assert schema_422["$ref"].endswith("/InvalidInputResponse")

    client_model = document["components"]["schemas"]["ClientResponse"]

    assert set(client_model["properties"]) == EXPECTED_CLIENT_FIELDS

    invalid_input_model = document["components"]["schemas"]["InvalidInputResponse"]

    assert invalid_input_model["properties"]["detail"]["const"] == "Invalid input"


# PATCH CLIENT TESTS


def test_update_client_name(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
    migrated_cursor
):
    # Arrange

    client_id = add_client(
        user_ids["admin"],
        "Matti",
        "Virtanen",
        phone="040-1234567",
        city="Helsinki",
        distance_from_home_km=Decimal("1.50")
    )

    # Act

    with as_user(user_ids["admin"]):
        response = api_client.patch(
            f"{CLIENTS_URL}/{client_id}",
            json={"first_name": "  Masa  "}
        )

    # Assert

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert response.content == b""

    # Only the given field changed; the fields the request did not give
    # keep their values instead of being cleared.
    migrated_cursor.execute(
        """
        SELECT first_name, last_name, phone, email, street_address,
               postal_code, city, distance_from_home_km
        FROM clients
        WHERE id = %s
        """,
        (client_id,)
    )

    assert migrated_cursor.fetchone() == (
        "Masa",
        "Virtanen",
        "040-1234567",
        None,
        None,
        None,
        "Helsinki",
        Decimal("1.50")
    )


def test_update_client_multiple_fields(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
    migrated_cursor
):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")

    with as_user(user_ids["admin"]):
        response = api_client.patch(
            f"{CLIENTS_URL}/{client_id}",
            json={
                "last_name": "  Korhonen  ",
                "city": "Tampere",
                "distance_from_home_km": "2.25"
            }
        )

    assert response.status_code == status.HTTP_204_NO_CONTENT

    migrated_cursor.execute(
        """
        SELECT first_name, last_name, city, distance_from_home_km
        FROM clients
        WHERE id = %s
        """,
        (client_id,)
    )

    assert migrated_cursor.fetchone() == (
        "Matti",
        "Korhonen",
        "Tampere",
        Decimal("2.25")
    )


def test_update_client_clears_optional_fields(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
    migrated_cursor
):
    client_id = add_client(
        user_ids["admin"],
        "Matti",
        "Virtanen",
        phone="040-1234567",
        email="matti.virtanen@example.com",
        street_address="Mannerheimintie 1",
        postal_code="00100",
        city="Helsinki",
        distance_from_home_km=Decimal("1.50")
    )

    with as_user(user_ids["admin"]):
        response = api_client.patch(
            f"{CLIENTS_URL}/{client_id}",
            json={
                "phone": None,
                "email": None,
                "street_address": None,
                "postal_code": None,
                "city": None,
                "distance_from_home_km": None
            }
        )

    assert response.status_code == status.HTTP_204_NO_CONTENT

    # The names are required and keep their values
    migrated_cursor.execute(
        """
        SELECT first_name, last_name, phone, email, street_address,
               postal_code, city, distance_from_home_km
        FROM clients
        WHERE id = %s
        """,
        (client_id,)
    )

    assert migrated_cursor.fetchone() == (
        "Matti",
        "Virtanen",
        None,
        None,
        None,
        None,
        None,
        None
    )


@pytest.mark.parametrize("role", ["worker", "other_worker"])
def test_update_client_worker_forbidden(
    api_client,
    as_user,
    unchanged_clients,
    user_ids,
    role
):
    # Only an admin may update clients; nothing is saved.
    with as_user(user_ids[role]):
        response = api_client.patch(
            f"{CLIENTS_URL}/{unchanged_clients}",
            json={"city": "Tampere"}
        )

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"first_name": None},
        {"last_name": None},
    ],
    ids=["empty-request", "null-first-name", "null-last-name"],
)
def test_update_client_rejects_empty_request_and_null_names(
    api_client,
    as_user,
    unchanged_clients,
    user_ids,
    payload
):
    with as_user(user_ids["admin"]):
        response = api_client.patch(
            f"{CLIENTS_URL}/{unchanged_clients}",
            json=payload
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize(
    "payload",
    [
        {"first_name": ""},
        {"first_name": "   "},
        {"first_name": 123},
        {"first_name": "A" * 101},
        {"last_name": 123},
        {"phone": 123},
        {"phone": "   "},
        {"email": "invalid-address"},
        {"email": "a b@example.com"},
        {"postal_code": "12A45"},
        {"distance_from_home_km": "-0.01"},
        {"distance_from_home_km": "1.001"},
        {"distance_from_home_km": "abc"},
    ],
    ids=[
        "empty-first-name", "spaces-first-name", "numeric-first-name",
        "long-first-name", "numeric-last-name", "numeric-phone",
        "spaces-phone", "invalid-email", "whitespace-email",
        "non-numeric-postal-code", "negative-distance",
        "three-decimals-distance", "non-numeric-distance",
    ],
)
def test_update_client_rejects_invalid_values(
    api_client,
    as_user,
    unchanged_clients,
    user_ids,
    payload
):
    with as_user(user_ids["admin"]):
        response = api_client.patch(
            f"{CLIENTS_URL}/{unchanged_clients}",
            json=payload
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize(
    "payload",
    [
        {"id": 5},
        {"first_name": "Aino", "id": 5},
        {"actor_user_id": 42},
        {"created_by_user_id": 42},
        {"updated_by_user_id": 42},
        {"archived_at": "2026-12-04T12:00:00Z"},
    ],
    ids=[
        "id-only", "valid-name-with-id", "actor-id", "creator-id",
        "editor-id", "archived-at",
    ],
)
def test_update_client_rejects_extra_fields(
    api_client,
    as_user,
    unchanged_clients,
    user_ids,
    payload
):
    with as_user(user_ids["admin"]):
        response = api_client.patch(
            f"{CLIENTS_URL}/{unchanged_clients}",
            json=payload
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize(
    "client_id",
    ["0", "-1", "abc", "1.5", "2147483648", "99999999999999999999"]
)
def test_update_client_rejects_invalid_id(
    api_client,
    as_user,
    user_ids,
    monkeypatch,
    client_id
):
    # The path parameter must fail validation before the service runs.

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr(
        "carelog.api.v1.routers.clients.update_client",
        unexpected_service_call
    )

    with as_user(user_ids["admin"]):
        response = api_client.patch(
            f"{CLIENTS_URL}/{client_id}",
            json={"city": "Tampere"}
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize("client_id", [999999, 2147483647])
def test_update_client_not_found(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
    client_id
):
    with as_user(user_ids["admin"]):
        response = api_client.patch(
            f"{CLIENTS_URL}/{client_id}",
            json={"city": "Tampere"}
        )

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Client not found"}


def test_update_client_archived_client_not_found(
    api_client,
    as_user,
    clients_api_database,
    user_ids
):
    # An archived client may not be updated anymore.
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")

    assert archive_client(user_ids["admin"], client_id)

    with as_user(user_ids["admin"]):
        response = api_client.patch(
            f"{CLIENTS_URL}/{client_id}",
            json={"city": "Tampere"}
        )

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Client not found"}


@pytest.mark.parametrize("client_exists", [True, False])
def test_update_client_unknown_user(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
    client_exists
):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")
    unknown_user_id = max(user_ids.values()) + 1000

    if client_exists:
        requested_id = client_id
    else:
        requested_id = 999999

    with as_user(unknown_user_id):
        response = api_client.patch(
            f"{CLIENTS_URL}/{requested_id}",
            json={"city": "Tampere"}
        )

    # The answer is the same whether or not the client exists
    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_update_client_unauthenticated(api_client, monkeypatch):

    monkeypatch.setattr(
        "carelog.api.dependencies.dotenv_values",
        lambda path: {}
    )

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr(
        "carelog.api.v1.routers.clients.update_client",
        unexpected_service_call
    )

    response = api_client.patch(
        f"{CLIENTS_URL}/1",
        json={"city": "Tampere"}
    )

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
@pytest.mark.parametrize("client_exists", [True, False])
def test_update_client_inactive_user(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
    inactive_users,
    role,
    client_exists
):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")

    if client_exists:
        requested_id = client_id
    else:
        requested_id = 999999

    with as_user(inactive_users[role]):
        response = api_client.patch(
            f"{CLIENTS_URL}/{requested_id}",
            json={"city": "Tampere"}
        )

    # An inactive user is forbidden whether or not the client exists
    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_update_client_actor_id_cannot_be_overridden(
    api_client,
    as_user,
    unchanged_clients,
    user_ids,
    inactive_users,
    role
):
    with as_user(inactive_users[role]):
        response = api_client.patch(
            f"{CLIENTS_URL}/{unchanged_clients}",
            params={"actor_user_id": user_ids["admin"]},
            json={"city": "Tampere"}
        )

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_update_client_records_latest_editor(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
    migrated_cursor
):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")

    # A second active admin keeps the creator and the latest editor
    # distinct users.
    editor_admin_id = insert_user(
        migrated_cursor,
        "editor.admin.test@example.com",
        "admin"
    )

    migrated_cursor.execute(
        """
        SELECT created_by_user_id, updated_by_user_id, updated_at
        FROM clients
        WHERE id = %s
        """,
        (client_id,)
    )

    before = migrated_cursor.fetchone()
    assert before[0] == user_ids["admin"]
    assert before[1] is None

    with as_user(editor_admin_id):
        response = api_client.patch(
            f"{CLIENTS_URL}/{client_id}",
            json={"city": "Tampere"}
        )

    assert response.status_code == status.HTTP_204_NO_CONTENT

    # The creator never changes; the editor admin is the latest editor
    migrated_cursor.execute(
        """
        SELECT created_by_user_id, updated_by_user_id, updated_at
        FROM clients
        WHERE id = %s
        """,
        (client_id,)
    )

    after = migrated_cursor.fetchone()
    assert after[0] == user_ids["admin"]
    assert after[1] == editor_admin_id
    assert after[2] >= before[2]


def test_update_client_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    path_item = document["paths"]["/api/v1/clients/{client_id}"]

    assert "patch" in path_item

    operation = path_item["patch"]

    parameters = operation["parameters"]

    assert len(parameters) == 1

    parameter = parameters[0]

    assert parameter["name"] == "client_id"
    assert parameter["in"] == "path"
    assert parameter["required"] is True
    assert parameter["schema"]["type"] == "integer"
    assert parameter["schema"]["exclusiveMinimum"] == 0
    assert parameter["schema"]["maximum"] == 2147483647

    # The request body only allows the fields update_client accepts
    body = operation["requestBody"]
    assert body["required"] is True

    schema = body["content"]["application/json"]["schema"]
    assert schema["$ref"].endswith("/ClientUpdate")

    update_model = document["components"]["schemas"]["ClientUpdate"]

    assert set(update_model["properties"]) == {
        "first_name",
        "last_name",
        "phone",
        "email",
        "street_address",
        "postal_code",
        "city",
        "distance_from_home_km"
    }
    assert update_model["additionalProperties"] is False

    responses = operation["responses"]

    # 204 has no response body
    assert "content" not in responses["204"]

    schema_401 = responses["401"]["content"]["application/json"]["schema"]
    assert schema_401["$ref"].endswith("/AuthenticationRequiredResponse")

    schema_403 = responses["403"]["content"]["application/json"]["schema"]
    assert schema_403["$ref"].endswith("/ForbiddenResponse")

    schema_404 = responses["404"]["content"]["application/json"]["schema"]
    assert schema_404["$ref"].endswith("/ClientNotFoundResponse")

    schema_422 = responses["422"]["content"]["application/json"]["schema"]
    assert schema_422["$ref"].endswith("/InvalidInputResponse")

    # The documented error bodies match the actual responses exactly
    not_found = document["components"]["schemas"]["ClientNotFoundResponse"]
    assert not_found["properties"]["detail"]["const"] == "Client not found"

    authentication = document["components"]["schemas"]["AuthenticationRequiredResponse"]
    assert authentication["properties"]["detail"]["const"] == "Authentication required"

    forbidden = document["components"]["schemas"]["ForbiddenResponse"]
    assert forbidden["properties"]["detail"]["const"] == "Forbidden"

    invalid_input = document["components"]["schemas"]["InvalidInputResponse"]
    assert invalid_input["properties"]["detail"]["const"] == "Invalid input"


# ARCHIVE CLIENT TESTS


def test_archive_client_success(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
    migrated_cursor
):
    # Arrange

    client_id = add_client(
        user_ids["admin"],
        "Matti",
        "Virtanen",
        phone="040-1234567",
        city="Helsinki"
    )

    # A visit linked to the client: archiving must not delete it
    service_id = insert_service(migrated_cursor, user_ids["worker"])
    migrated_cursor.execute(
        """
        INSERT INTO visits (client_id, service_id, user_id, created_by_user_id)
        VALUES (%s, %s, %s, %s)
        RETURNING id
        """,
        (client_id, service_id, user_ids["worker"], user_ids["worker"])
    )
    visit_id = migrated_cursor.fetchone()[0]

    # Act

    with as_user(user_ids["admin"]):
        response = api_client.post(f"{CLIENTS_URL}/{client_id}/archive")

    # Assert

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert response.content == b""

    # Soft delete: the row stays with audit fields, nothing is removed
    migrated_cursor.execute(
        """
        SELECT first_name, last_name, phone, city, archived_at,
               updated_by_user_id
        FROM clients
        WHERE id = %s
        """,
        (client_id,)
    )

    row = migrated_cursor.fetchone()

    assert row[0] == "Matti"
    assert row[1] == "Virtanen"
    assert row[2] == "040-1234567"
    assert row[3] == "Helsinki"
    assert row[4] is not None
    assert row[5] == user_ids["admin"]

    # The related record is preserved
    migrated_cursor.execute(
        "SELECT COUNT(*) FROM visits WHERE client_id = %s",
        (client_id,)
    )

    assert migrated_cursor.fetchone()[0] == 1
    assert visit_id > 0

    # The archived client is readable by ID but hidden from the listing
    with as_user(user_ids["worker"]):
        by_id = api_client.get(f"{CLIENTS_URL}/{client_id}")

    assert by_id.status_code == status.HTTP_200_OK
    assert by_id.json()["id"] == client_id

    with as_user(user_ids["worker"]):
        listing = api_client.get(CLIENTS_URL)

    assert listing.status_code == status.HTTP_200_OK
    assert listing.json() == []


@pytest.mark.parametrize("role", ["worker", "other_worker"])
def test_archive_client_worker_forbidden(
    api_client,
    as_user,
    unchanged_clients,
    user_ids,
    role
):
    # Only an admin may archive clients; nothing is saved.
    with as_user(user_ids[role]):
        response = api_client.post(f"{CLIENTS_URL}/{unchanged_clients}/archive")

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_archive_client_rejects_rearchive(
    api_client,
    as_user,
    clients_api_database,
    user_ids
):
    # An already archived client is not found for archiving again.
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")

    with as_user(user_ids["admin"]):
        first = api_client.post(f"{CLIENTS_URL}/{client_id}/archive")

    assert first.status_code == status.HTTP_204_NO_CONTENT

    with as_user(user_ids["admin"]):
        second = api_client.post(f"{CLIENTS_URL}/{client_id}/archive")

    assert second.status_code == status.HTTP_404_NOT_FOUND
    assert second.json() == {"detail": "Client not found"}


@pytest.mark.parametrize("client_id", [999999, 2147483647])
def test_archive_client_not_found(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
    client_id
):
    with as_user(user_ids["admin"]):
        response = api_client.post(f"{CLIENTS_URL}/{client_id}/archive")

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Client not found"}


@pytest.mark.parametrize(
    "client_id",
    ["0", "-1", "abc", "1.5", "2147483648", "99999999999999999999"]
)
def test_archive_client_rejects_invalid_id(
    api_client,
    as_user,
    user_ids,
    monkeypatch,
    client_id
):
    # The path parameter must fail validation before the service runs.

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr(
        "carelog.api.v1.routers.clients.archive_client",
        unexpected_service_call
    )

    with as_user(user_ids["admin"]):
        response = api_client.post(f"{CLIENTS_URL}/{client_id}/archive")

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize("client_exists", [True, False])
def test_archive_client_unknown_user(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
    client_exists
):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")
    unknown_user_id = max(user_ids.values()) + 1000

    if client_exists:
        requested_id = client_id
    else:
        requested_id = 999999

    with as_user(unknown_user_id):
        response = api_client.post(f"{CLIENTS_URL}/{requested_id}/archive")

    # The answer is the same whether or not the client exists
    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_archive_client_unauthenticated(api_client, monkeypatch):

    monkeypatch.setattr(
        "carelog.api.dependencies.dotenv_values",
        lambda path: {}
    )

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr(
        "carelog.api.v1.routers.clients.archive_client",
        unexpected_service_call
    )

    response = api_client.post(f"{CLIENTS_URL}/1/archive")

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
@pytest.mark.parametrize("client_exists", [True, False])
def test_archive_client_inactive_user(
    api_client,
    as_user,
    clients_api_database,
    user_ids,
    inactive_users,
    role,
    client_exists
):
    client_id = add_client(user_ids["admin"], "Matti", "Virtanen")

    if client_exists:
        requested_id = client_id
    else:
        requested_id = 999999

    with as_user(inactive_users[role]):
        response = api_client.post(f"{CLIENTS_URL}/{requested_id}/archive")

    # An inactive user is forbidden whether or not the client exists
    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_archive_client_actor_id_cannot_be_overridden(
    api_client,
    as_user,
    unchanged_clients,
    user_ids,
    inactive_users,
    role
):
    with as_user(inactive_users[role]):
        response = api_client.post(
            f"{CLIENTS_URL}/{unchanged_clients}/archive",
            params={"actor_user_id": user_ids["admin"]}
        )

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_archive_client_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    path_item = document["paths"]["/api/v1/clients/{client_id}/archive"]

    assert "post" in path_item

    operation = path_item["post"]

    parameters = operation["parameters"]

    assert len(parameters) == 1

    parameter = parameters[0]

    assert parameter["name"] == "client_id"
    assert parameter["in"] == "path"
    assert parameter["required"] is True
    assert parameter["schema"]["type"] == "integer"
    assert parameter["schema"]["exclusiveMinimum"] == 0
    assert parameter["schema"]["maximum"] == 2147483647

    responses = operation["responses"]

    # 204 has no response body
    assert "content" not in responses["204"]

    schema_401 = responses["401"]["content"]["application/json"]["schema"]
    assert schema_401["$ref"].endswith("/AuthenticationRequiredResponse")

    schema_403 = responses["403"]["content"]["application/json"]["schema"]
    assert schema_403["$ref"].endswith("/ForbiddenResponse")

    schema_404 = responses["404"]["content"]["application/json"]["schema"]
    assert schema_404["$ref"].endswith("/ClientNotFoundResponse")

    schema_422 = responses["422"]["content"]["application/json"]["schema"]
    assert schema_422["$ref"].endswith("/InvalidInputResponse")

    # The documented error bodies match the actual responses exactly
    not_found = document["components"]["schemas"]["ClientNotFoundResponse"]
    assert not_found["properties"]["detail"]["const"] == "Client not found"

    authentication = document["components"]["schemas"]["AuthenticationRequiredResponse"]
    assert authentication["properties"]["detail"]["const"] == "Authentication required"

    forbidden = document["components"]["schemas"]["ForbiddenResponse"]
    assert forbidden["properties"]["detail"]["const"] == "Forbidden"

    invalid_input = document["components"]["schemas"]["InvalidInputResponse"]
    assert invalid_input["properties"]["detail"]["const"] == "Invalid input"
