import psycopg
import pytest

from fastapi import status
from fastapi.testclient import TestClient

from carelog.api.main import app


client = TestClient(app)


def test_health_endpoint():
    response = client.get("/health")

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {"status": "ok"}


def test_ready_endpoint_success(
    migrated_cursor,
    connect_to_test_postgres,
    monkeypatch
):
    migrated_cursor.execute("SELECT current_database()")
    database = migrated_cursor.fetchone()[0]

    def get_test_connection():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr(
        "carelog.api.routers.health.get_postgres_connection",
        get_test_connection
    )

    response = client.get("/ready")

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {"status": "ready"}


@pytest.mark.parametrize(
    "error_type",
    [
        psycopg.OperationalError,
        OSError,
        ValueError,
    ]
)
def test_ready_endpoint_failure(monkeypatch, error_type):

    def failing_connection():
        raise error_type("Internal connection error")

    monkeypatch.setattr(
        "carelog.api.routers.health.get_postgres_connection",
        failing_connection
    )

    response = client.get("/ready")

    assert response.status_code == (
        status.HTTP_503_SERVICE_UNAVAILABLE
    )
    assert response.json() == {"status": "not_ready"}