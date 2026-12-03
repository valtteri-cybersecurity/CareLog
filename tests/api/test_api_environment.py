import pytest

from carelog.api.dependencies import get_current_user_id
from carelog.api.main import app
from carelog.services.clients import get_clients
from tests.database_safety import DatabaseConnectionBlocked


def test_user_override_restored_after_exception(api_client, as_user, monkeypatch):
    actors = []

    def list_clients(actor_user_id):
        actors.append(actor_user_id)
        return []

    monkeypatch.setattr("carelog.api.v1.routers.clients.get_clients", list_clients)
    with as_user(11):
        previous = app.dependency_overrides[get_current_user_id]
        with pytest.raises(RuntimeError, match="test failure"):
            with as_user(22):
                assert api_client.get("/api/v1/clients").status_code == 200
                raise RuntimeError("test failure")
        assert app.dependency_overrides[get_current_user_id] is previous
        assert api_client.get("/api/v1/clients").status_code == 200

    assert get_current_user_id not in app.dependency_overrides
    assert actors == [22, 11]


def test_unrouted_api_database_connection_is_blocked(api_client, as_user, monkeypatch):
    # Exercise the actual service connection path without reading local credentials.
    settings = {
        "CARELOG_PG_HOST": "invalid.invalid",
        "CARELOG_PG_PORT": "5432",
        "CARELOG_PG_DATABASE": "unused",
        "CARELOG_PG_USER": "unused",
        "CARELOG_PG_PASSWORD": "unused",
    }
    monkeypatch.setattr("carelog.database.postgres_connection.load_postgres_config", lambda: settings)

    def check_connection_guard(actor_user_id):
        # Catch the guard in the request thread so its BaseException
        # does not shut down TestClient's lifespan portal.
        with pytest.raises(DatabaseConnectionBlocked):
            get_clients(actor_user_id)
        return []

    monkeypatch.setattr("carelog.api.v1.routers.clients.get_clients", check_connection_guard)
    with as_user(11):
        assert api_client.get("/api/v1/clients").status_code == 200
