import pytest

from carelog.services.clients import get_client, get_clients
from carelog.services.services import get_service, get_services
from carelog.services.trips import get_trip, get_trips
from tests.postgres_helpers import insert_client, insert_service, insert_user


# Authorization of the reads of shared data: clients, services and
# saved trips. They have no owner, so every active admin and worker may
# read them, and nobody else. The actor is validated before the database
# is opened and checked in the database before any data is read.


# Every shared read: module, function, repository function and the
# arguments after actor_user_id
SHARED_READS = [
    pytest.param("carelog.services.clients", get_client, "select_client", (1,), id="get_client"),
    pytest.param("carelog.services.clients", get_clients, "select_clients", (), id="get_clients"),
    pytest.param("carelog.services.services", get_service, "select_service", (1,), id="get_service"),
    pytest.param("carelog.services.services", get_services, "select_services", (), id="get_services"),
    pytest.param("carelog.services.trips", get_trip, "select_trip", (1,), id="get_trip"),
    pytest.param("carelog.services.trips", get_trips, "select_trips", (1,), id="get_trips"),
]

INVALID_USER_IDS = [None, True, False, 0, -1, 1.0, 2.5, "1", [1], {"id": 1}]


class FakeCursor:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class FakeConnection:
    def __init__(self):
        self.test_cursor = FakeCursor()
        self.closed = False
        self.commits = 0

    def cursor(self):
        return self.test_cursor

    def commit(self):
        self.commits += 1

    def close(self):
        self.closed = True


def use_fake_connection(monkeypatch, module):
    connection = FakeConnection()

    def get_test_connection():
        return connection

    monkeypatch.setattr(f"{module}.get_postgres_connection", get_test_connection)

    return connection


def record_repository_calls(monkeypatch, module, repository_function):
    # Replaces the repository function and records its cursors
    calls = []

    def fake_repository(cursor, *args):
        calls.append(cursor)
        return []

    monkeypatch.setattr(f"{module}.{repository_function}", fake_repository)

    return calls


def fake_select_user(user):
    def select(cursor, user_id):
        return user

    return select


# Invalid actor IDs


@pytest.mark.parametrize("module, read, repository_function, args", SHARED_READS)
@pytest.mark.parametrize("actor_user_id", INVALID_USER_IDS)
def test_shared_read_rejects_invalid_actor_before_database(
    monkeypatch, module, read, repository_function, args, actor_user_id
):
    opened = []

    def get_test_connection():
        opened.append(True)
        return FakeConnection()

    monkeypatch.setattr(f"{module}.get_postgres_connection", get_test_connection)

    with pytest.raises(ValueError, match="User ID"):
        read(actor_user_id, *args)

    assert opened == []


@pytest.mark.parametrize("module, read, repository_function, args", SHARED_READS)
def test_shared_read_requires_actor(module, read, repository_function, args):
    # The old signatures without the actor no longer work
    with pytest.raises(TypeError):
        read(*args)


# Users that may not read


@pytest.mark.parametrize("module, read, repository_function, args", SHARED_READS)
@pytest.mark.parametrize(
    "user, error",
    [
        pytest.param(None, ValueError, id="unknown_user"),
        pytest.param({"id": 1, "role": "admin", "is_active": False}, PermissionError, id="inactive_admin"),
        pytest.param({"id": 1, "role": "worker", "is_active": False}, PermissionError, id="inactive_worker"),
        pytest.param({"id": 1, "role": "superuser", "is_active": True}, PermissionError, id="unknown_role"),
        pytest.param({"id": 1, "role": "", "is_active": True}, PermissionError, id="empty_role"),
    ],
)
def test_shared_read_rejects_user_before_reading(
    monkeypatch, module, read, repository_function, args, user, error
):
    connection = use_fake_connection(monkeypatch, module)
    calls = record_repository_calls(monkeypatch, module, repository_function)
    monkeypatch.setattr(
        "carelog.services.user_validation.select_user",
        fake_select_user(user)
    )

    with pytest.raises(error):
        read(1, *args)

    # The data is never read, and the connection is closed
    assert calls == []
    assert connection.test_cursor.closed is True
    assert connection.closed is True


@pytest.mark.parametrize("module, read, repository_function, args", SHARED_READS)
@pytest.mark.parametrize("role", ["admin", "worker"])
def test_shared_read_allows_active_user_with_same_cursor(
    monkeypatch, module, read, repository_function, args, role
):
    connection = use_fake_connection(monkeypatch, module)
    calls = record_repository_calls(monkeypatch, module, repository_function)
    checked_cursors = []

    def select_user(cursor, user_id):
        checked_cursors.append(cursor)
        return {"id": user_id, "role": role, "is_active": True}

    monkeypatch.setattr("carelog.services.user_validation.select_user", select_user)

    read(7, *args)

    # The user is checked and the data read with the same cursor, and a
    # read does not commit.
    assert checked_cursors == [connection.test_cursor]
    assert calls == [connection.test_cursor]
    assert connection.commits == 0
    assert connection.closed is True


# Fail secure


@pytest.mark.parametrize("module, read, repository_function, args", SHARED_READS)
def test_shared_read_fails_when_connection_fails(
    monkeypatch, module, read, repository_function, args
):
    calls = record_repository_calls(monkeypatch, module, repository_function)

    def connection_fails():
        raise ConnectionError("Simulated connection failure")

    monkeypatch.setattr(f"{module}.get_postgres_connection", connection_fails)

    with pytest.raises(ConnectionError):
        read(1, *args)

    assert calls == []


@pytest.mark.parametrize("module, read, repository_function, args", SHARED_READS)
def test_shared_read_fails_when_user_lookup_fails(
    monkeypatch, module, read, repository_function, args
):
    connection = use_fake_connection(monkeypatch, module)
    calls = record_repository_calls(monkeypatch, module, repository_function)

    def lookup_fails(cursor, user_id):
        raise RuntimeError("Simulated user lookup failure")

    monkeypatch.setattr("carelog.services.user_validation.select_user", lookup_fails)

    with pytest.raises(RuntimeError, match="Simulated user lookup failure"):
        read(1, *args)

    assert calls == []
    assert connection.closed is True


@pytest.mark.parametrize("module, read, repository_function, args", SHARED_READS)
def test_shared_read_fails_when_authorization_raises(
    monkeypatch, module, read, repository_function, args
):
    connection = use_fake_connection(monkeypatch, module)
    calls = record_repository_calls(monkeypatch, module, repository_function)

    def authorization_fails(cursor, actor_user_id):
        raise RuntimeError("Simulated authorization failure")

    monkeypatch.setattr(f"{module}.get_active_user", authorization_fails)

    with pytest.raises(RuntimeError, match="Simulated authorization failure"):
        read(1, *args)

    assert calls == []
    assert connection.test_cursor.closed is True
    assert connection.closed is True


# PostgreSQL integration


@pytest.fixture
def shared_data(migrated_cursor, user_ids, connect_to_test_postgres, monkeypatch):
    # Shared rows created by the admin, and the three services connected
    # to the temporary test database
    cursor = migrated_cursor

    cursor.execute("SELECT current_database()")
    database = cursor.fetchone()[0]

    def get_test_connection():
        return connect_to_test_postgres(database=database)

    for module in ("carelog.services.clients", "carelog.services.services", "carelog.services.trips"):
        monkeypatch.setattr(f"{module}.get_postgres_connection", get_test_connection)

    client_id = insert_client(cursor, user_ids["admin"])
    service_id = insert_service(cursor, user_ids["admin"])

    cursor.execute(
        "INSERT INTO trips (client_id, start_location, destination, created_by_user_id) "
        "VALUES (%s, 'Koti', 'Kauppa', %s) RETURNING id",
        (client_id, user_ids["other_worker"]),
    )
    trip_id = cursor.fetchone()[0]

    inactive_admin = insert_user(cursor, "inactive.admin.test@example.com", "admin", False)

    return {
        "cursor": cursor,
        "client_id": client_id,
        "service_id": service_id,
        "trip_id": trip_id,
        "inactive_admin": inactive_admin,
    }


def call_shared_read(read_name, actor_user_id, data):
    if read_name == "get_client":
        return get_client(actor_user_id, data["client_id"])
    elif read_name == "get_clients":
        return get_clients(actor_user_id)
    elif read_name == "get_service":
        return get_service(actor_user_id, data["service_id"])
    elif read_name == "get_services":
        return get_services(actor_user_id)
    elif read_name == "get_trip":
        return get_trip(actor_user_id, data["trip_id"])
    else:
        return get_trips(actor_user_id, data["client_id"])


SHARED_READ_NAMES = ["get_client", "get_clients", "get_service", "get_services", "get_trip", "get_trips"]


def read_all(actor_user_id, data):
    result = {}

    for read_name in SHARED_READ_NAMES:
        result[read_name] = call_shared_read(read_name, actor_user_id, data)

    return result


@pytest.mark.parametrize("user", ["admin", "worker", "other_worker"])
def test_active_users_read_shared_data(shared_data, user_ids, user):
    # Shared data is not limited by its creator: a worker reads the
    # client and service of the admin and the trip of another worker.
    result = read_all(user_ids[user], shared_data)

    assert result["get_client"]["id"] == shared_data["client_id"]
    assert result["get_service"]["id"] == shared_data["service_id"]
    assert result["get_trip"]["id"] == shared_data["trip_id"]

    assert len(result["get_clients"]) == 1
    assert len(result["get_services"]) == 1
    assert len(result["get_trips"]) == 1


def test_admin_and_worker_get_the_same_shared_data(shared_data, user_ids):
    assert read_all(user_ids["admin"], shared_data) == read_all(user_ids["worker"], shared_data)


@pytest.mark.parametrize("read_name", SHARED_READ_NAMES)
def test_unknown_user_cannot_read_shared_data(shared_data, read_name):
    with pytest.raises(ValueError, match="User not found"):
        call_shared_read(read_name, 999999, shared_data)


@pytest.mark.parametrize("user", ["inactive_worker", "inactive_admin"])
def test_inactive_user_cannot_read_shared_data(shared_data, user_ids, user):
    if user == "inactive_worker":
        actor_user_id = user_ids["inactive"]
    else:
        actor_user_id = shared_data["inactive_admin"]

    for read_name in SHARED_READ_NAMES:
        with pytest.raises(PermissionError):
            call_shared_read(read_name, actor_user_id, shared_data)


def test_deactivated_user_loses_read_access(shared_data, user_ids):
    # The status is read from the database on every call, never kept
    # from an earlier call.
    cursor = shared_data["cursor"]
    worker_id = user_ids["worker"]

    assert get_clients(worker_id) != []

    cursor.execute("UPDATE users SET is_active = FALSE WHERE id = %s", (worker_id,))

    with pytest.raises(PermissionError):
        get_clients(worker_id)


def test_archived_client_is_still_readable_by_id(shared_data, user_ids):
    # Regression: archiving hides the client from the list, as before,
    # but get_client() still returns it.
    cursor = shared_data["cursor"]
    cursor.execute(
        "UPDATE clients SET archived_at = NOW() WHERE id = %s",
        (shared_data["client_id"],),
    )

    client = get_client(user_ids["worker"], shared_data["client_id"])

    assert client["archived_at"] is not None
    assert get_clients(user_ids["worker"]) == []


def test_get_trips_of_missing_client_is_empty(shared_data, user_ids):
    # A missing client gives an empty list, the same as a client without
    # saved trips, after the user check.
    assert get_trips(user_ids["worker"], 999999) == []

    with pytest.raises(PermissionError):
        get_trips(user_ids["inactive"], 999999)
