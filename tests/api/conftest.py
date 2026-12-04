from contextlib import contextmanager

import pytest
from fastapi.testclient import TestClient

from carelog.api.dependencies import get_current_user_id
from carelog.api.main import app


@pytest.fixture
def api_client(monkeypatch):
    # Isolate all overrides made during the client's lifespan.
    monkeypatch.setattr(app, "dependency_overrides", app.dependency_overrides.copy())
    with TestClient(app) as client:
        yield client


@pytest.fixture
def as_user(api_client):
    @contextmanager
    def override(user_id):
        def current_user_id():
            return user_id

        with pytest.MonkeyPatch.context() as patch:
            patch.setitem(app.dependency_overrides, get_current_user_id, current_user_id)
            yield

    return override


@pytest.fixture
def clients_api_database(migrated_cursor, connect_to_test_postgres, monkeypatch):
    database = migrated_cursor.connection.info.dbname

    def get_test_connection():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr("carelog.services.clients.get_postgres_connection", get_test_connection)
