from decimal import Decimal

import pytest
from fastapi import status
from fastapi.testclient import TestClient

from carelog.api.main import app
from carelog.api.dependencies import get_current_user_id
from carelog.services.services import add_service


client = TestClient(app)

SERVICES_URL = "/api/v1/services"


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