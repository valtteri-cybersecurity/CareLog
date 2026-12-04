from decimal import Decimal

import pytest
from fastapi import status
from fastapi.testclient import TestClient

from carelog.api.main import app
from carelog.api.dependencies import get_current_user_id
from carelog.services.services import add_service
from tests.postgres_helpers import insert_user


client = TestClient(app)

SERVICES_URL = "/api/v1/services"

EXPECTED_SERVICE_FIELDS = {
    "id",
    "name",
    "description",
    "default_hourly_rate",
}


@pytest.fixture
def api_database(
    migrated_cursor,
    connect_to_test_postgres,
    monkeypatch
):
    migrated_cursor.execute("SELECT current_database()")
    database = migrated_cursor.fetchone()[0]

    def get_test_connection():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr(
        "carelog.services.services.get_postgres_connection",
        get_test_connection
    )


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


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_list_services_success(
    api_database,
    user_ids,
    monkeypatch,
    role
):
    # Arrange

    service_id = add_service(
        user_ids["admin"],
        "Kotisiivous",
        "Kodin siivous",
        Decimal("35.50")
    )

    def override_current_user_id():
        return user_ids[role]

    monkeypatch.setitem(
        app.dependency_overrides,
        get_current_user_id,
        override_current_user_id
    )

    # Act

    response = client.get(SERVICES_URL)

    # Assert

    assert response.status_code == status.HTTP_200_OK

    assert response.json() == [
        {
            "id": service_id,
            "name": "Kotisiivous",
            "description": "Kodin siivous",
            "default_hourly_rate": "35.50"
        }
    ]


def test_list_services_empty(
    api_database,
    user_ids,
    monkeypatch
):
    def override_current_user_id():
        return user_ids["admin"]

    monkeypatch.setitem(
        app.dependency_overrides,
        get_current_user_id,
        override_current_user_id
    )

    response = client.get(SERVICES_URL)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == []


def test_list_services_nullable_fields(
    api_database,
    user_ids,
    monkeypatch
):
    service_id = add_service(
        user_ids["admin"],
        "Asiointiapu",
        None,
        None
    )

    def override_current_user_id():
        return user_ids["admin"]

    monkeypatch.setitem(
        app.dependency_overrides,
        get_current_user_id,
        override_current_user_id
    )

    response = client.get(SERVICES_URL)

    assert response.status_code == status.HTTP_200_OK

    assert response.json() == [
        {
            "id": service_id,
            "name": "Asiointiapu",
            "description": None,
            "default_hourly_rate": None
        }
    ]


def test_list_services_order(
    api_database,
    user_ids,
    monkeypatch
):
    actor_user_id = user_ids["admin"]

    add_service(actor_user_id, "Siivous")
    add_service(actor_user_id, "Asiointiapu")
    add_service(actor_user_id, "Kotiapu")

    def override_current_user_id():
        return actor_user_id

    monkeypatch.setitem(
        app.dependency_overrides,
        get_current_user_id,
        override_current_user_id
    )

    response = client.get(SERVICES_URL)

    assert response.status_code == status.HTTP_200_OK

    names = []

    for service in response.json():
        names.append(service["name"])

    assert names == [
        "Asiointiapu",
        "Kotiapu",
        "Siivous"
    ]


def test_list_services_unknown_user(
    api_database,
    user_ids,
    monkeypatch
):
    unknown_user_id = max(user_ids.values()) + 1

    def override_current_user_id():
        return unknown_user_id

    monkeypatch.setitem(
        app.dependency_overrides,
        get_current_user_id,
        override_current_user_id
    )

    response = client.get(SERVICES_URL)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED

    assert response.json() == {
        "detail": "Authentication required"
    }


def test_list_services_inactive_user(
    api_database,
    user_ids,
    monkeypatch
):
    def override_current_user_id():
        return user_ids["inactive"]

    monkeypatch.setitem(
        app.dependency_overrides,
        get_current_user_id,
        override_current_user_id
    )

    response = client.get(SERVICES_URL)

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_list_services_unauthenticated(monkeypatch):

    monkeypatch.setattr(
        "carelog.api.dependencies.dotenv_values",
        lambda path: {}
    )

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr(
        "carelog.api.v1.routers.services.get_services",
        unexpected_service_call
    )

    response = client.get(SERVICES_URL)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED

    assert response.json() == {
        "detail": "Authentication required"
    }


def test_list_services_actor_id_cannot_be_overridden(
    api_database,
    user_ids,
    monkeypatch
):
    def override_current_user_id():
        return user_ids["inactive"]

    monkeypatch.setitem(
        app.dependency_overrides,
        get_current_user_id,
        override_current_user_id
    )

    response = client.get(
        SERVICES_URL,
        params={"actor_user_id": user_ids["admin"]}
    )

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


# GET SERVICE BY ID TESTS


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_get_service_success(
    api_client,
    as_user,
    api_database,
    user_ids,
    role
):
    # Arrange

    service_id = add_service(
        user_ids["admin"],
        "Kotisiivous",
        "Kodin siivous",
        Decimal("35.50")
    )

    # Act

    with as_user(user_ids[role]):
        response = api_client.get(f"{SERVICES_URL}/{service_id}")

    # Assert

    assert response.status_code == status.HTTP_200_OK

    payload = response.json()

    # Only the ServiceResponse fields, never audit or internal columns
    assert set(payload) == EXPECTED_SERVICE_FIELDS

    assert payload == {
        "id": service_id,
        "name": "Kotisiivous",
        "description": "Kodin siivous",
        "default_hourly_rate": "35.50"
    }

    assert isinstance(payload["default_hourly_rate"], str)


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_get_service_nullable_fields(
    api_client,
    as_user,
    api_database,
    user_ids,
    role
):
    service_id = add_service(user_ids["admin"], "Asiointiapu")

    with as_user(user_ids[role]):
        response = api_client.get(f"{SERVICES_URL}/{service_id}")

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {
        "id": service_id,
        "name": "Asiointiapu",
        "description": None,
        "default_hourly_rate": None
    }


@pytest.mark.parametrize("service_id", [999999, 2147483647])
def test_get_service_not_found(
    api_client,
    as_user,
    api_database,
    user_ids,
    service_id
):
    with as_user(user_ids["admin"]):
        response = api_client.get(f"{SERVICES_URL}/{service_id}")

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Service not found"}


@pytest.mark.parametrize(
    "service_id",
    ["0", "-1", "abc", "1.5", "2147483648", "99999999999999999999"]
)
def test_get_service_rejects_invalid_id(
    api_client,
    as_user,
    user_ids,
    monkeypatch,
    service_id
):
    # The path parameter must fail validation before the service runs.

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr(
        "carelog.api.v1.routers.services.get_service",
        unexpected_service_call
    )

    with as_user(user_ids["admin"]):
        response = api_client.get(f"{SERVICES_URL}/{service_id}")

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize("service_exists", [True, False])
def test_get_service_unknown_user(
    api_client,
    as_user,
    api_database,
    user_ids,
    service_exists
):
    service_id = add_service(user_ids["admin"], "Kotisiivous")
    unknown_user_id = max(user_ids.values()) + 1000

    if service_exists:
        requested_id = service_id
    else:
        requested_id = 999999

    with as_user(unknown_user_id):
        response = api_client.get(f"{SERVICES_URL}/{requested_id}")

    # The answer is the same whether or not the service exists
    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_get_service_unauthenticated(api_client, monkeypatch):

    monkeypatch.setattr(
        "carelog.api.dependencies.dotenv_values",
        lambda path: {}
    )

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr(
        "carelog.api.v1.routers.services.get_service",
        unexpected_service_call
    )

    response = api_client.get(f"{SERVICES_URL}/1")

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
@pytest.mark.parametrize("service_exists", [True, False])
def test_get_service_inactive_user(
    api_client,
    as_user,
    api_database,
    user_ids,
    inactive_users,
    role,
    service_exists
):
    service_id = add_service(user_ids["admin"], "Kotisiivous")

    if service_exists:
        requested_id = service_id
    else:
        requested_id = 999999

    with as_user(inactive_users[role]):
        response = api_client.get(f"{SERVICES_URL}/{requested_id}")

    # An inactive user is forbidden whether or not the service exists
    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_get_service_actor_id_cannot_be_overridden(
    api_client,
    as_user,
    api_database,
    user_ids,
    inactive_users,
    role
):
    service_id = add_service(user_ids["admin"], "Kotisiivous")

    with as_user(inactive_users[role]):
        response = api_client.get(
            f"{SERVICES_URL}/{service_id}",
            params={"actor_user_id": user_ids["admin"]}
        )

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_get_service_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    path_item = document["paths"]["/api/v1/services/{service_id}"]

    assert "get" in path_item

    operation = path_item["get"]

    parameters = operation["parameters"]

    assert len(parameters) == 1

    parameter = parameters[0]

    assert parameter["name"] == "service_id"
    assert parameter["in"] == "path"
    assert parameter["required"] is True
    assert parameter["schema"]["type"] == "integer"
    assert parameter["schema"]["exclusiveMinimum"] == 0
    assert parameter["schema"]["maximum"] == 2147483647

    response_200 = operation["responses"]["200"]
    schema_200 = response_200["content"]["application/json"]["schema"]
    assert schema_200["$ref"].endswith("/ServiceResponse")

    response_422 = operation["responses"]["422"]
    schema_422 = response_422["content"]["application/json"]["schema"]
    assert schema_422["$ref"].endswith("/InvalidInputResponse")

    service_model = document["components"]["schemas"]["ServiceResponse"]

    assert set(service_model["properties"]) == EXPECTED_SERVICE_FIELDS

    invalid_input_model = document["components"]["schemas"]["InvalidInputResponse"]

    assert invalid_input_model["required"] == ["detail"]
    assert set(invalid_input_model["properties"]) == {"detail"}
    assert invalid_input_model["properties"]["detail"]["const"] == "Invalid input"


# PATCH SERVICE TESTS


@pytest.fixture
def unchanged_services(api_database, migrated_cursor, user_ids):
    # A pre-existing row also makes unintended updates visible: the
    # whole services table must be identical after the test.
    service_id = add_service(
        user_ids["admin"],
        "Kaupassa käynti",
        "Asiointiapu",
        Decimal("35.50")
    )

    query = "SELECT * FROM services ORDER BY id"
    before = migrated_cursor.execute(query).fetchall()

    yield service_id

    assert migrated_cursor.execute(query).fetchall() == before


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_update_service_name(
    api_client,
    as_user,
    api_database,
    user_ids,
    migrated_cursor,
    role
):
    # Arrange

    service_id = add_service(
        user_ids["admin"],
        "Kaupassa käynti",
        "Asiointiapu",
        Decimal("35.50")
    )

    # Act

    with as_user(user_ids[role]):
        response = api_client.patch(
            f"{SERVICES_URL}/{service_id}",
            json={"name": "  Apteekkiasiointi  "}
        )

    # Assert

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert response.content == b""

    # Only the name changed; the fields the request did not give keep
    # their values instead of being cleared.
    migrated_cursor.execute(
        """
        SELECT name, description, default_hourly_rate
        FROM services
        WHERE id = %s
        """,
        (service_id,)
    )

    assert migrated_cursor.fetchone() == (
        "Apteekkiasiointi",
        "Asiointiapu",
        Decimal("35.50")
    )


def test_update_service_worker_updates_description(
    api_client,
    as_user,
    api_database,
    user_ids,
    migrated_cursor
):
    service_id = add_service(
        user_ids["admin"],
        "Kaupassa käynti",
        "Asiointiapu",
        Decimal("35.50")
    )

    with as_user(user_ids["worker"]):
        response = api_client.patch(
            f"{SERVICES_URL}/{service_id}",
            json={"description": "  Uusi kuvaus  "}
        )

    assert response.status_code == status.HTTP_204_NO_CONTENT

    migrated_cursor.execute(
        """
        SELECT name, description, default_hourly_rate
        FROM services
        WHERE id = %s
        """,
        (service_id,)
    )

    assert migrated_cursor.fetchone() == (
        "Kaupassa käynti",
        "Uusi kuvaus",
        Decimal("35.50")
    )


def test_update_service_admin_changes_rate(
    api_client,
    as_user,
    api_database,
    user_ids,
    migrated_cursor
):
    service_id = add_service(
        user_ids["admin"],
        "Kaupassa käynti",
        "Asiointiapu",
        Decimal("35.50")
    )

    with as_user(user_ids["admin"]):
        response = api_client.patch(
            f"{SERVICES_URL}/{service_id}",
            json={"default_hourly_rate": "40.25"}
        )

    assert response.status_code == status.HTTP_204_NO_CONTENT

    migrated_cursor.execute(
        """
        SELECT name, description, default_hourly_rate
        FROM services
        WHERE id = %s
        """,
        (service_id,)
    )

    assert migrated_cursor.fetchone() == (
        "Kaupassa käynti",
        "Asiointiapu",
        Decimal("40.25")
    )


def test_update_service_admin_clears_optional_fields(
    api_client,
    as_user,
    api_database,
    user_ids,
    migrated_cursor
):
    service_id = add_service(
        user_ids["admin"],
        "Kaupassa käynti",
        "Asiointiapu",
        Decimal("35.50")
    )

    with as_user(user_ids["admin"]):
        response = api_client.patch(
            f"{SERVICES_URL}/{service_id}",
            json={"description": None, "default_hourly_rate": None}
        )

    assert response.status_code == status.HTTP_204_NO_CONTENT

    migrated_cursor.execute(
        """
        SELECT name, description, default_hourly_rate
        FROM services
        WHERE id = %s
        """,
        (service_id,)
    )

    assert migrated_cursor.fetchone() == ("Kaupassa käynti", None, None)


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"name": None},
    ],
    ids=["empty-request", "null-name"],
)
def test_update_service_rejects_empty_request_and_null_name(
    api_client,
    as_user,
    unchanged_services,
    user_ids,
    payload
):
    with as_user(user_ids["admin"]):
        response = api_client.patch(
            f"{SERVICES_URL}/{unchanged_services}",
            json=payload
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize(
    "payload",
    [
        {"name": ""},
        {"name": "   "},
        {"name": 123},
        {"name": "A" * 151},
        {"name": "Bad\x00name"},
        {"description": 123},
        {"description": "Bad\x00description"},
        {"default_hourly_rate": -10},
        {"default_hourly_rate": True},
        {"default_hourly_rate": "35.555"},
        {"default_hourly_rate": "100000000.00"},
        {"default_hourly_rate": "abc"},
    ],
    ids=[
        "empty-name", "spaces-name", "numeric-name", "long-name",
        "null-character-name", "numeric-description",
        "null-character-description", "negative-rate", "boolean-rate",
        "three-decimals-rate", "over-limit-rate", "non-numeric-rate",
    ],
)
def test_update_service_rejects_invalid_values(
    api_client,
    as_user,
    unchanged_services,
    user_ids,
    payload
):
    with as_user(user_ids["admin"]):
        response = api_client.patch(
            f"{SERVICES_URL}/{unchanged_services}",
            json=payload
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize(
    "payload",
    [
        {"id": 5},
        {"name": "Apteekkiasiointi", "id": 5},
        {"actor_user_id": 42},
        {"created_by_user_id": 42},
        {"updated_by_user_id": 42},
    ],
    ids=["id-only", "valid-name-with-id", "actor-id", "creator-id", "editor-id"],
)
def test_update_service_rejects_extra_fields(
    api_client,
    as_user,
    unchanged_services,
    user_ids,
    payload
):
    with as_user(user_ids["admin"]):
        response = api_client.patch(
            f"{SERVICES_URL}/{unchanged_services}",
            json=payload
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize(
    "service_id",
    ["0", "-1", "abc", "1.5", "2147483648", "99999999999999999999"]
)
def test_update_service_rejects_invalid_id(
    api_client,
    as_user,
    user_ids,
    monkeypatch,
    service_id
):
    # The path parameter must fail validation before the service runs.

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr(
        "carelog.api.v1.routers.services.update_service",
        unexpected_service_call
    )

    with as_user(user_ids["admin"]):
        response = api_client.patch(
            f"{SERVICES_URL}/{service_id}",
            json={"name": "Ulkoilu"}
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize("service_id", [999999, 2147483647])
def test_update_service_not_found(
    api_client,
    as_user,
    api_database,
    user_ids,
    service_id
):
    with as_user(user_ids["admin"]):
        response = api_client.patch(
            f"{SERVICES_URL}/{service_id}",
            json={"name": "Ulkoilu"}
        )

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == {"detail": "Service not found"}


@pytest.mark.parametrize(
    "payload",
    [
        {"default_hourly_rate": "40.25"},
        {"default_hourly_rate": None},
        {"name": "Apteekkiasiointi", "default_hourly_rate": "40.25"},
    ],
    ids=["change-rate", "clear-rate", "rate-with-allowed-field"],
)
def test_update_service_worker_cannot_change_rate(
    api_client,
    as_user,
    unchanged_services,
    user_ids,
    payload
):
    # A worker may not touch the hourly rate, not even together with
    # allowed fields: the whole update is rejected and nothing is saved.
    with as_user(user_ids["worker"]):
        response = api_client.patch(
            f"{SERVICES_URL}/{unchanged_services}",
            json=payload
        )

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


@pytest.mark.parametrize("service_exists", [True, False])
def test_update_service_unknown_user(
    api_client,
    as_user,
    api_database,
    user_ids,
    service_exists
):
    service_id = add_service(user_ids["admin"], "Kotisiivous")
    unknown_user_id = max(user_ids.values()) + 1000

    if service_exists:
        requested_id = service_id
    else:
        requested_id = 999999

    with as_user(unknown_user_id):
        response = api_client.patch(
            f"{SERVICES_URL}/{requested_id}",
            json={"name": "Ulkoilu"}
        )

    # The answer is the same whether or not the service exists
    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_update_service_unauthenticated(api_client, monkeypatch):

    monkeypatch.setattr(
        "carelog.api.dependencies.dotenv_values",
        lambda path: {}
    )

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr(
        "carelog.api.v1.routers.services.update_service",
        unexpected_service_call
    )

    response = api_client.patch(f"{SERVICES_URL}/1", json={"name": "Ulkoilu"})

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
@pytest.mark.parametrize("service_exists", [True, False])
def test_update_service_inactive_user(
    api_client,
    as_user,
    api_database,
    user_ids,
    inactive_users,
    role,
    service_exists
):
    service_id = add_service(user_ids["admin"], "Kotisiivous")

    if service_exists:
        requested_id = service_id
    else:
        requested_id = 999999

    with as_user(inactive_users[role]):
        response = api_client.patch(
            f"{SERVICES_URL}/{requested_id}",
            json={"name": "Ulkoilu"}
        )

    # An inactive user is forbidden whether or not the service exists
    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_update_service_actor_id_cannot_be_overridden(
    api_client,
    as_user,
    unchanged_services,
    user_ids,
    inactive_users,
    role
):
    with as_user(inactive_users[role]):
        response = api_client.patch(
            f"{SERVICES_URL}/{unchanged_services}",
            params={"actor_user_id": user_ids["admin"]},
            json={"name": "Ulkoilu"}
        )

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_update_service_records_latest_editor(
    api_client,
    as_user,
    api_database,
    user_ids,
    migrated_cursor
):
    service_id = add_service(
        user_ids["admin"],
        "Kaupassa käynti",
        "Asiointiapu",
        Decimal("35.50")
    )

    migrated_cursor.execute(
        """
        SELECT created_by_user_id, updated_by_user_id, updated_at
        FROM services
        WHERE id = %s
        """,
        (service_id,)
    )

    before = migrated_cursor.fetchone()
    assert before[0] == user_ids["admin"]
    assert before[1] is None

    with as_user(user_ids["worker"]):
        response = api_client.patch(
            f"{SERVICES_URL}/{service_id}",
            json={"name": "Apteekkiasiointi"}
        )

    assert response.status_code == status.HTTP_204_NO_CONTENT

    # The creator never changes; the worker is the latest editor
    migrated_cursor.execute(
        """
        SELECT created_by_user_id, updated_by_user_id, updated_at
        FROM services
        WHERE id = %s
        """,
        (service_id,)
    )

    after = migrated_cursor.fetchone()
    assert after[0] == user_ids["admin"]
    assert after[1] == user_ids["worker"]
    assert after[2] >= before[2]


def test_update_service_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    path_item = document["paths"]["/api/v1/services/{service_id}"]

    assert "patch" in path_item

    operation = path_item["patch"]

    parameters = operation["parameters"]

    assert len(parameters) == 1

    parameter = parameters[0]

    assert parameter["name"] == "service_id"
    assert parameter["in"] == "path"
    assert parameter["required"] is True
    assert parameter["schema"]["type"] == "integer"
    assert parameter["schema"]["exclusiveMinimum"] == 0
    assert parameter["schema"]["maximum"] == 2147483647

    # The request body only allows the three updatable fields
    body = operation["requestBody"]
    assert body["required"] is True

    schema = body["content"]["application/json"]["schema"]
    assert schema["$ref"].endswith("/ServiceUpdate")

    update_model = document["components"]["schemas"]["ServiceUpdate"]

    assert set(update_model["properties"]) == {
        "name",
        "description",
        "default_hourly_rate"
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
    assert schema_404["$ref"].endswith("/ServiceNotFoundResponse")

    schema_422 = responses["422"]["content"]["application/json"]["schema"]
    assert schema_422["$ref"].endswith("/InvalidInputResponse")

    # The documented error bodies match the actual responses exactly
    not_found = document["components"]["schemas"]["ServiceNotFoundResponse"]
    assert not_found["properties"]["detail"]["const"] == "Service not found"

    authentication = document["components"]["schemas"]["AuthenticationRequiredResponse"]
    assert authentication["properties"]["detail"]["const"] == "Authentication required"

    forbidden = document["components"]["schemas"]["ForbiddenResponse"]
    assert forbidden["properties"]["detail"]["const"] == "Forbidden"

    invalid_input = document["components"]["schemas"]["InvalidInputResponse"]
    assert invalid_input["properties"]["detail"]["const"] == "Invalid input"