import pytest

from fastapi import HTTPException, status

from carelog.api.dependencies import get_current_user_id


def test_get_current_user_id_refuses_when_mode_is_unset(monkeypatch):
    # A missing CARELOG_ENV never means development.
    monkeypatch.delenv("CARELOG_ENV", raising=False)
    settings = {
        "CARELOG_ENV": "development",
        "CARELOG_DEV_USER_ID": "1",
    }

    def fake_dotenv_values(path):
        return settings

    monkeypatch.setattr(
        "carelog.api.dependencies.dotenv_values",
        fake_dotenv_values
    )

    with pytest.raises(HTTPException) as exc:

        get_current_user_id()

    assert exc.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert exc.value.detail == "Authentication required"


@pytest.mark.parametrize("user_id", ["1", "5", "100"])
def test_get_current_user_id_success(monkeypatch, user_id):
    monkeypatch.setenv("CARELOG_ENV", "development")

    settings = {
        "CARELOG_ENV": "development",
        "CARELOG_DEV_USER_ID": user_id,
    }

    monkeypatch.setattr(
        "carelog.api.dependencies.dotenv_values",
        lambda path: settings
    )

    result = get_current_user_id()

    assert result == int(user_id)
    assert type(result) is int


@pytest.mark.parametrize(
    "environment",
    [
        None,
        "",
        "production",
        "testing",
        "Development",
    ]
)
def test_get_current_user_id_invalid_environment(
    monkeypatch,
    environment
):
    monkeypatch.setenv("CARELOG_ENV", "development")
    settings = {
        "CARELOG_ENV": environment,
        "CARELOG_DEV_USER_ID": "1",
    }

    monkeypatch.setattr(
        "carelog.api.dependencies.dotenv_values",
        lambda path: settings
    )

    with pytest.raises(HTTPException) as exc:

        get_current_user_id()

    assert exc.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert exc.value.detail == "Authentication required"


@pytest.mark.parametrize(
    "user_id",
    [
        None,
        "",
        "0",
        "-1",
        "abc",
        "1.5",
        " 1 ",
    ]
)
def test_get_current_user_id_invalid_id(
    monkeypatch,
    user_id
):
    monkeypatch.setenv("CARELOG_ENV", "development")
    settings = {
        "CARELOG_ENV": "development",
        "CARELOG_DEV_USER_ID": user_id,
    }

    monkeypatch.setattr(
        "carelog.api.dependencies.dotenv_values",
        lambda path: settings
    )

    with pytest.raises(HTTPException) as exc:

        get_current_user_id()

    assert exc.value.status_code == (
        status.HTTP_500_INTERNAL_SERVER_ERROR
    )

    assert exc.value.detail == "Internal server error"