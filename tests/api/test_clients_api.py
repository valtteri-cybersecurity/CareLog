from fastapi.testclient import TestClient

from carelog.api.main import app
from carelog.api.dependencies import get_current_user_id
from carelog.services.clients import add_client

client = TestClient(app)

def test_health_endpoint() -> None:
    response = client.get("/health")
    status_code = response.status_code
    response_content = response.json()

    assert status_code == 200
    assert response_content == {"status": "ok"}


def test_list_clients_success(
    migrated_cursor,
    user_ids,
    connect_to_test_postgres,
    monkeypatch
) -> None:

    # Arrange
    migrated_cursor.execute("SELECT current_database()")
    database = migrated_cursor.fetchone()[0]

    def get_test_connection():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr(
        "carelog.services.clients.get_postgres_connection",
        get_test_connection
    )

    actor_user_id = user_ids["admin"]

    client_id = add_client(
        actor_user_id,
        "Matti",
        "Virtanen"
    )

    def override_current_user_id() -> int:
        return actor_user_id

    monkeypatch.setitem(
        app.dependency_overrides,
        get_current_user_id,
        override_current_user_id
    )

    # Act
    response = client.get("/api/v1/clients")

    # Assert
    assert response.status_code == 200

    response_content = response.json()

    assert isinstance(response_content, list)
    assert len(response_content) == 1
    assert response_content[0]["id"] == client_id
    assert response_content[0]["first_name"] == "Matti"
    assert response_content[0]["last_name"] == "Virtanen"