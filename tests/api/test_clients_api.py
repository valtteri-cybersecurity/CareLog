import pytest

from fastapi import status
from fastapi.testclient import TestClient

from carelog.api.main import app
from carelog.api.dependencies import get_current_user_id
from carelog.services.clients import add_client


client = TestClient(app)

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
        "carelog.services.clients.get_postgres_connection",
        get_test_connection
    )


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_list_clients_success(
    api_database,
    user_ids,
    monkeypatch,
    role
):
    # Arrange

    client_id = add_client(
        user_ids["admin"],
        "Matti",
        "Virtanen"
    )

    def override_current_user_id():
        return user_ids[role]

    monkeypatch.setitem(
        app.dependency_overrides,
        get_current_user_id,
        override_current_user_id
    )

    # Act

    response = client.get(CLIENTS_URL)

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

    response = client.get(CLIENTS_URL)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == []


def test_list_clients_unknown_user(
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

    response = client.get(CLIENTS_URL)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {
        "detail": "Authentication required"
    }


def test_list_clients_inactive_user(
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

    response = client.get(CLIENTS_URL)

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_list_clients_unauthenticated(monkeypatch):

    monkeypatch.setattr(
        "carelog.api.dependencies.dotenv_values",
        lambda path: {}
    )

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr(
        "carelog.api.v1.routers.clients.get_clients",
        unexpected_service_call
    )

    response = client.get(CLIENTS_URL)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {
        "detail": "Authentication required"
    }


def test_list_clients_actor_id_cannot_be_overridden(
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
        CLIENTS_URL,
        params={"actor_user_id": user_ids["admin"]}
    )

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}