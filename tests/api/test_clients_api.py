from decimal import Decimal

import pytest

from fastapi import status

from carelog.services.clients import add_client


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
    add_client(user_ids["admin"], "Existing", "Client")
    query = "SELECT * FROM clients ORDER BY id"
    before = migrated_cursor.execute(query).fetchall()
    yield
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
