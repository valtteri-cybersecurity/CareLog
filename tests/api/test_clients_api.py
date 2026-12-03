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
