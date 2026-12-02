import pytest

from fastapi import status
from fastapi.testclient import TestClient

from carelog.api.main import app
from carelog.api.dependencies import get_current_user_id

from carelog.services.exceptions import (
    UserNotFoundError,
    InactiveUserError,
    InvalidUserRoleError,
)


client = TestClient(
    app,
    raise_server_exceptions=False
)


@pytest.fixture
def override_dependency(monkeypatch):

    def override_current_user_id():
        return 1

    monkeypatch.setitem(
        app.dependency_overrides,
        get_current_user_id,
        override_current_user_id
    )


@pytest.mark.parametrize(
    "exception_type, expected_status, expected_detail",
    [
        (
            UserNotFoundError,
            status.HTTP_401_UNAUTHORIZED,
            "Authentication required"
        ),
        (
            InactiveUserError,
            status.HTTP_403_FORBIDDEN,
            "Forbidden"
        ),
        (
            InvalidUserRoleError,
            status.HTTP_403_FORBIDDEN,
            "Forbidden"
        ),
    ]
)
def test_registered_exception_handlers(
    monkeypatch,
    override_dependency,
    exception_type,
    expected_status,
    expected_detail
):

    def failing_service(actor_user_id):
        raise exception_type("Sensitive internal error")

    monkeypatch.setattr(
        "carelog.api.v1.routers.clients.get_clients",
        failing_service
    )

    response = client.get("/api/v1/clients")

    assert response.status_code == expected_status
    assert response.json() == {"detail": expected_detail}

    assert "Sensitive internal error" not in response.text


@pytest.mark.parametrize(
    "exception_type",
    [
        ValueError,
        PermissionError,
        RuntimeError,
    ]
)
def test_unexpected_exception(
    monkeypatch,
    override_dependency,
    exception_type
):

    def failing_service(actor_user_id):
        raise exception_type("Sensitive internal error")

    monkeypatch.setattr(
        "carelog.api.v1.routers.clients.get_clients",
        failing_service
    )

    response = client.get("/api/v1/clients")

    assert response.status_code == (
        status.HTTP_500_INTERNAL_SERVER_ERROR
    )

    assert "Sensitive internal error" not in response.text