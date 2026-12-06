import time
from datetime import date
from decimal import Decimal

import psycopg
import pytest

from fastapi import status

from carelog.database import postgres_permissions
from carelog.database.repositories.lock_user_administration import (
    USER_ADMINISTRATION_LOCK_KEY,
)
from carelog.services.clients import add_client
from carelog.services.exceptions import (
    AdminRequiredError,
    DuplicateEmailError,
    InactiveUserError,
    LastActiveAdminError,
)
from carelog.services.expenses import add_expense
from carelog.services.services import add_service
from carelog.services.trips import add_trip
from carelog.services.users import add_user, deactivate_user, update_user
from carelog.services.visit_notes import add_visit_note, update_visit_note
from carelog.services.visit_trips import save_visit_trip
from carelog.services.visits import add_planned_visit, complete_visit
from tests.postgres_helpers import assert_postgres_error, insert_user, start_in_thread
from tests.test_postgres_permissions import app_database, app_users, get_table_owner


USERS_URL = "/api/v1/users"

EXPECTED_USER_FIELDS = {
    "id",
    "email",
    "display_name",
    "role",
    "is_active",
}

USER_ROWS_SQL = """
    SELECT id, email, display_name, role, is_active
    FROM users
    ORDER BY id
"""


@pytest.fixture
def users_api_database(migrated_cursor, connect_to_test_postgres, monkeypatch):
    database = migrated_cursor.connection.info.dbname

    def get_test_connection():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr("carelog.services.users.get_postgres_connection", get_test_connection)


def collect_ids(users):
    ids = []

    for user in users:
        ids.append(user["id"])

    return ids


def pick_user_ids(user_ids, names):
    picked = []

    for name in names:
        picked.append(user_ids[name])

    return picked


def read_user_rows(cursor):
    cursor.execute(USER_ROWS_SQL)
    return cursor.fetchall()


# LIST USERS TESTS


def test_list_users_success_for_admin(api_client, as_user, users_api_database, user_ids):
    with as_user(user_ids["admin"]):
        response = api_client.get(USERS_URL)

    # Every account is listed, the deactivated one too, ordered by id
    assert response.status_code == status.HTTP_200_OK
    assert response.json() == [
        {
            "id": user_ids["admin"],
            "email": "admin.test@example.com",
            "display_name": "Test User",
            "role": "admin",
            "is_active": True,
        },
        {
            "id": user_ids["worker"],
            "email": "worker.test@example.com",
            "display_name": "Test User",
            "role": "worker",
            "is_active": True,
        },
        {
            "id": user_ids["other_worker"],
            "email": "other.worker.test@example.com",
            "display_name": "Test User",
            "role": "worker",
            "is_active": True,
        },
        {
            "id": user_ids["inactive"],
            "email": "inactive.test@example.com",
            "display_name": "Test User",
            "role": "worker",
            "is_active": False,
        },
    ]


def test_list_users_response_has_only_approved_fields(
    api_client, as_user, users_api_database, user_ids
):
    with as_user(user_ids["admin"]):
        response = api_client.get(USERS_URL)

    assert response.status_code == status.HTTP_200_OK

    for user in response.json():
        assert set(user) == EXPECTED_USER_FIELDS

    assert "password_hash" not in response.text
    assert "created_at" not in response.text
    assert "updated_at" not in response.text


@pytest.mark.parametrize(
    "role, expected_names",
    [
        ("admin", ["admin"]),
        ("worker", ["worker", "other_worker", "inactive"]),
    ],
)
def test_list_users_role_filter(
    api_client, as_user, users_api_database, user_ids, role, expected_names
):
    with as_user(user_ids["admin"]):
        response = api_client.get(USERS_URL, params={"role": role})

    assert response.status_code == status.HTTP_200_OK
    assert collect_ids(response.json()) == pick_user_ids(user_ids, expected_names)


@pytest.mark.parametrize(
    "is_active, expected_names",
    [
        ("true", ["admin", "worker", "other_worker"]),
        ("1", ["admin", "worker", "other_worker"]),
        ("false", ["inactive"]),
        ("0", ["inactive"]),
    ],
)
def test_list_users_is_active_filter(
    api_client, as_user, users_api_database, user_ids, is_active, expected_names
):
    with as_user(user_ids["admin"]):
        response = api_client.get(USERS_URL, params={"is_active": is_active})

    assert response.status_code == status.HTTP_200_OK
    assert collect_ids(response.json()) == pick_user_ids(user_ids, expected_names)


@pytest.mark.parametrize(
    "params, expected_names",
    [
        ({"role": "worker", "is_active": "false"}, ["inactive"]),
        ({"role": "worker", "is_active": "true"}, ["worker", "other_worker"]),
        ({"role": "admin", "is_active": "true"}, ["admin"]),
        ({"role": "admin", "is_active": "false"}, []),
    ],
)
def test_list_users_combined_filters(
    api_client, as_user, users_api_database, user_ids, params, expected_names
):
    with as_user(user_ids["admin"]):
        response = api_client.get(USERS_URL, params=params)

    assert response.status_code == status.HTTP_200_OK
    assert collect_ids(response.json()) == pick_user_ids(user_ids, expected_names)


def test_list_users_empty_result_when_filters_match_nothing(
    api_client, as_user, users_api_database, user_ids
):
    with as_user(user_ids["admin"]):
        response = api_client.get(USERS_URL, params={"role": "admin", "is_active": "false"})

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == []


@pytest.mark.parametrize(
    "params",
    [
        {"role": "Admin"},
        {"role": "ADMIN"},
        {"role": "worker "},
        {"role": ""},
        {"role": "owner"},
        {"role": "superuser"},
    ],
)
def test_list_users_rejects_invalid_role(
    api_client, as_user, users_api_database, user_ids, params
):
    with as_user(user_ids["admin"]):
        response = api_client.get(USERS_URL, params=params)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize("is_active", ["maybe", "2", "truee", "none"])
def test_list_users_rejects_invalid_is_active(
    api_client, as_user, users_api_database, user_ids, is_active
):
    with as_user(user_ids["admin"]):
        response = api_client.get(USERS_URL, params={"is_active": is_active})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize("user_name", ["worker", "inactive"])
def test_list_users_forbidden_for_non_admin(
    api_client, as_user, users_api_database, user_ids, user_name
):
    # An active worker and a deactivated worker are both forbidden
    with as_user(user_ids[user_name]):
        response = api_client.get(USERS_URL)

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_list_users_forbidden_for_worker_with_filters(
    api_client, as_user, users_api_database, user_ids
):
    with as_user(user_ids["worker"]):
        response = api_client.get(USERS_URL, params={"role": "worker", "is_active": "true"})

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_list_users_unknown_user(api_client, as_user, users_api_database, user_ids):
    unknown_user_id = max(user_ids.values()) + 1

    with as_user(unknown_user_id):
        response = api_client.get(USERS_URL)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_list_users_unauthenticated(api_client, users_api_database, monkeypatch):
    def no_settings(path):
        return {}

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", no_settings)
    monkeypatch.setattr("carelog.api.v1.routers.users.get_users", unexpected_service_call)

    response = api_client.get(USERS_URL)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_list_users_outside_development_environment(api_client, user_ids, monkeypatch):
    # The admin ID is configured, but the environment is not development
    def production_settings(path):
        return {
            "CARELOG_ENV": "production",
            "CARELOG_DEV_USER_ID": str(user_ids["admin"]),
        }

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", production_settings)
    monkeypatch.setattr("carelog.api.v1.routers.users.get_users", unexpected_service_call)

    response = api_client.get(USERS_URL)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_list_users_actor_cannot_be_overridden(
    api_client, as_user, users_api_database, user_ids
):
    with as_user(user_ids["worker"]):
        worker_response = api_client.get(
            USERS_URL,
            params={"actor_user_id": user_ids["admin"], "user_id": user_ids["admin"]},
            headers={"X-Actor-User-Id": str(user_ids["admin"]), "X-User-Role": "admin"},
        )

    with as_user(user_ids["admin"]):
        admin_response = api_client.get(
            USERS_URL,
            params={"actor_user_id": user_ids["worker"]},
        )

    # The extra values do not grant or remove access
    assert worker_response.status_code == status.HTTP_403_FORBIDDEN
    assert worker_response.json() == {"detail": "Forbidden"}

    assert admin_response.status_code == status.HTTP_200_OK
    assert collect_ids(admin_response.json()) == pick_user_ids(
        user_ids, ["admin", "worker", "other_worker", "inactive"]
    )


def test_list_users_reading_changes_nothing(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    rows_before = read_user_rows(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = api_client.get(USERS_URL)
        filtered_response = api_client.get(
            USERS_URL, params={"role": "worker", "is_active": "false"}
        )

    rows_after = read_user_rows(migrated_cursor)

    assert response.status_code == status.HTTP_200_OK
    assert filtered_response.status_code == status.HTTP_200_OK
    assert len(rows_before) == 4
    assert rows_after == rows_before


def test_list_users_with_application_account(
    api_client, as_user, app_database, app_users, monkeypatch
):
    # The service runs with the restricted application database role
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))
    monkeypatch.setattr("carelog.services.users.get_postgres_connection", connect_as_app)

    with as_user(app_users["admin"]):
        response = api_client.get(USERS_URL)
        filtered_response = api_client.get(USERS_URL, params={"role": "worker"})

    with as_user(app_users["worker"]):
        worker_response = api_client.get(USERS_URL)

    assert response.status_code == status.HTTP_200_OK
    assert collect_ids(response.json()) == pick_user_ids(
        app_users, ["admin", "worker", "other_worker", "inactive"]
    )
    assert set(response.json()[0]) == EXPECTED_USER_FIELDS

    assert filtered_response.status_code == status.HTTP_200_OK
    assert collect_ids(filtered_response.json()) == pick_user_ids(
        app_users, ["worker", "other_worker", "inactive"]
    )

    assert worker_response.status_code == status.HTTP_403_FORBIDDEN
    assert worker_response.json() == {"detail": "Forbidden"}


def test_list_users_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()
    operation = document["paths"][USERS_URL]["get"]

    parameter_names = []

    for parameter in operation["parameters"]:
        parameter_names.append(parameter["name"])

    # Only the filters are accepted; the actor comes from authentication
    assert sorted(parameter_names) == ["is_active", "role"]

    responses = operation["responses"]

    success_schema = responses["200"]["content"]["application/json"]["schema"]
    assert success_schema["type"] == "array"
    assert success_schema["items"]["$ref"].endswith("/UserResponse")

    schema_401 = responses["401"]["content"]["application/json"]["schema"]
    assert schema_401["$ref"].endswith("/AuthenticationRequiredResponse")

    schema_403 = responses["403"]["content"]["application/json"]["schema"]
    assert schema_403["$ref"].endswith("/ForbiddenResponse")

    schema_422 = responses["422"]["content"]["application/json"]["schema"]
    assert schema_422["$ref"].endswith("/InvalidInputResponse")

    user_model = document["components"]["schemas"]["UserResponse"]
    assert set(user_model["properties"]) == EXPECTED_USER_FIELDS
    assert "password_hash" not in user_model["properties"]


# CREATE USER TESTS

COUNT_USERS_SQL = "SELECT COUNT(*) FROM users"

STORED_USER_SQL = """
    SELECT email, display_name, role, is_active
    FROM users
    WHERE id = %s
"""


def make_user_body(**fields):
    body = {"email": "new.user.test@example.com", "display_name": "New User"}

    for key in fields:
        body[key] = fields[key]

    return body


def post_user(api_client, body):
    return api_client.post(USERS_URL, json=body)


def count_users(cursor):
    cursor.execute(COUNT_USERS_SQL)
    return cursor.fetchone()[0]


def count_password_credentials(cursor, user_id):
    cursor.execute("SELECT COUNT(*) FROM password_credentials WHERE user_id = %s", (user_id,))
    return cursor.fetchone()[0]


def read_stored_user(cursor, user_id):
    cursor.execute(STORED_USER_SQL, (user_id,))
    return cursor.fetchone()


@pytest.mark.parametrize("role", ["worker", "admin"])
def test_create_user_success(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, role
):
    with as_user(user_ids["admin"]):
        response = post_user(api_client, make_user_body(role=role))

    assert response.status_code == status.HTTP_201_CREATED
    assert set(response.json()) == {"id"}

    # A new account is active and has no password credential (v017)
    assert read_stored_user(migrated_cursor, response.json()["id"]) == (
        "new.user.test@example.com",
        "New User",
        role,
        True,
    )
    assert count_password_credentials(migrated_cursor, response.json()["id"]) == 0


def test_create_user_default_role_is_worker(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    with as_user(user_ids["admin"]):
        response = post_user(api_client, make_user_body())

    assert response.status_code == status.HTTP_201_CREATED
    assert read_stored_user(migrated_cursor, response.json()["id"])[2] == "worker"


def test_create_user_stores_trimmed_values(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    with as_user(user_ids["admin"]):
        response = post_user(
            api_client,
            make_user_body(email="  Anna.Test@Example.com  ", display_name="  Anna Testi  "),
        )

    assert response.status_code == status.HTTP_201_CREATED

    # The letter case of the address is kept, the spaces at the ends are not
    assert read_stored_user(migrated_cursor, response.json()["id"]) == (
        "Anna.Test@Example.com",
        "Anna Testi",
        "worker",
        True,
    )


@pytest.mark.parametrize("user_name", ["worker", "inactive"])
def test_create_user_forbidden_for_non_admin(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, user_name
):
    before = count_users(migrated_cursor)

    with as_user(user_ids[user_name]):
        response = post_user(api_client, make_user_body())

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}
    assert count_users(migrated_cursor) == before


def test_create_user_unknown_user(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    before = count_users(migrated_cursor)
    unknown_user_id = max(user_ids.values()) + 1

    with as_user(unknown_user_id):
        response = post_user(api_client, make_user_body())

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}
    assert count_users(migrated_cursor) == before


def test_create_user_unauthenticated(api_client, users_api_database, monkeypatch):
    def no_settings(path):
        return {}

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", no_settings)
    monkeypatch.setattr("carelog.api.v1.routers.users.add_user", unexpected_service_call)

    response = post_user(api_client, make_user_body())

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("field", ["email", "display_name"])
def test_create_user_rejects_missing_field(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, field
):
    body = make_user_body()
    del body[field]
    before = count_users(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = post_user(api_client, body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_users(migrated_cursor) == before


@pytest.mark.parametrize(
    "field, value",
    [
        ("email", ""),
        ("email", "   "),
        ("email", None),
        ("email", 123),
        ("email", ["new.user.test@example.com"]),
        ("email", "no-at-sign.example.com"),
        ("email", "a@b@example.com"),
        ("email", "@example.com"),
        ("email", "user@"),
        ("email", "user name@example.com"),
        ("email", "user\tname@example.com"),
        ("email", "Par\x00ker@example.com"),
        ("display_name", ""),
        ("display_name", "   "),
        ("display_name", None),
        ("display_name", 42),
        ("display_name", "a" * 151),
        ("display_name", "Par\x00ker"),
        ("role", "Admin"),
        ("role", "ADMIN"),
        ("role", "owner"),
        ("role", ""),
        ("role", None),
        ("role", 1),
    ],
)
def test_create_user_rejects_invalid_values(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, field, value
):
    before = count_users(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = post_user(api_client, make_user_body(**{field: value}))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_users(migrated_cursor) == before


def test_create_user_rejects_lone_surrogate_in_name(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    before = count_users(migrated_cursor)
    raw_body = (
        '{"email": "new.user.test@example.com", "display_name": "Par\\ud800ker"}'
    )

    with as_user(user_ids["admin"]):
        response = api_client.post(
            USERS_URL,
            content=raw_body,
            headers={"Content-Type": "application/json"},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_users(migrated_cursor) == before


def test_create_user_length_limits(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    # 254 characters for the email and 150 for the name are the largest values
    email_at_limit = "a" * 242 + "@example.com"
    name_at_limit = "b" * 150
    before = count_users(migrated_cursor)

    with as_user(user_ids["admin"]):
        accepted_response = post_user(
            api_client,
            make_user_body(email=email_at_limit, display_name=name_at_limit),
        )
        too_long_email = post_user(
            api_client,
            make_user_body(email="a" * 243 + "@example.com", display_name="Long Email"),
        )
        too_long_name = post_user(
            api_client,
            make_user_body(email="long.name.test@example.com", display_name="b" * 151),
        )

    assert accepted_response.status_code == status.HTTP_201_CREATED
    assert read_stored_user(migrated_cursor, accepted_response.json()["id"]) == (
        email_at_limit,
        name_at_limit,
        "worker",
        True,
    )

    assert too_long_email.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert too_long_email.json() == {"detail": "Invalid input"}
    assert too_long_name.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert too_long_name.json() == {"detail": "Invalid input"}
    assert count_users(migrated_cursor) == before + 1


@pytest.mark.parametrize(
    "email",
    ["admin.test@example.com", "ADMIN.TEST@example.com", "  Worker.Test@Example.com "],
)
def test_create_user_rejects_duplicate_email(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, email
):
    before = count_users(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = post_user(api_client, make_user_body(email=email))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert email.strip() not in response.text
    assert count_users(migrated_cursor) == before


@pytest.mark.parametrize(
    "field, value",
    [
        ("id", 999),
        ("password", "Secret-test-1"),
        ("password_hash", "test-only-hash"),
        ("is_active", False),
        ("created_at", "2026-01-01T00:00:00Z"),
        ("updated_at", "2026-01-01T00:00:00Z"),
        ("actor_user_id", 1),
    ],
)
def test_create_user_rejects_protected_fields(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, field, value
):
    before = count_users(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = post_user(api_client, make_user_body(**{field: value}))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_users(migrated_cursor) == before


def test_create_user_errors_never_echo_personal_data(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, caplog
):
    secret_email = "secret.person.test@example.com"
    secret_name = "Secret Person Test"

    with as_user(user_ids["admin"]):
        invalid_response = post_user(
            api_client,
            make_user_body(email=secret_email, display_name=secret_name, role="owner"),
        )
        duplicate_response = post_user(
            api_client,
            make_user_body(email="ADMIN.TEST@example.com", display_name=secret_name),
        )

    assert invalid_response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert duplicate_response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert secret_email not in invalid_response.text
    assert secret_name not in invalid_response.text
    assert secret_name not in duplicate_response.text
    assert "ADMIN.TEST" not in duplicate_response.text
    assert secret_email not in caplog.text
    assert secret_name not in caplog.text


def test_create_user_other_database_error_is_not_reported_as_duplicate(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, monkeypatch
):
    # A unique violation of another constraint is not an email conflict
    def unrelated_unique_violation(cursor, email, display_name, role):
        raise psycopg.errors.UniqueViolation("Simulated unrelated unique violation")

    monkeypatch.setattr("carelog.services.users.insert_user", unrelated_unique_violation)
    before = count_users(migrated_cursor)

    with as_user(user_ids["admin"]):
        with pytest.raises(psycopg.errors.UniqueViolation):
            post_user(api_client, make_user_body())

    assert count_users(migrated_cursor) == before


def test_create_user_with_application_account(
    api_client, as_user, app_database, app_users, monkeypatch
):
    # The service runs with the restricted application database role
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))
    monkeypatch.setattr("carelog.services.users.get_postgres_connection", connect_as_app)

    with as_user(app_users["admin"]):
        response = post_user(
            api_client,
            make_user_body(email="app.created.test@example.com", display_name="App Created"),
        )

    with as_user(app_users["worker"]):
        worker_response = post_user(api_client, make_user_body(email="denied.test@example.com"))

    assert response.status_code == status.HTTP_201_CREATED
    assert read_stored_user(cursor, response.json()["id"]) == (
        "app.created.test@example.com",
        "App Created",
        "worker",
        True,
    )

    assert worker_response.status_code == status.HTTP_403_FORBIDDEN
    assert worker_response.json() == {"detail": "Forbidden"}


def test_concurrent_duplicate_creation_stores_one_account(
    migrated_cursor, users_api_database, user_ids
):
    # Two requests for the same address at the same time. The unique index
    # lets exactly one of them create the account.
    admin_id = user_ids["admin"]
    first_thread, _, first_outcome = start_in_thread(
        add_user, admin_id, "race.test@example.com", "Race One"
    )
    second_thread, _, second_outcome = start_in_thread(
        add_user, admin_id, "RACE.TEST@example.com", "Race Two"
    )
    first_thread.join()
    second_thread.join()

    created = 0
    duplicates = 0

    for outcome in [first_outcome, second_outcome]:
        if "result" in outcome:
            created += 1

        if isinstance(outcome.get("error"), DuplicateEmailError):
            duplicates += 1

    assert created == 1
    assert duplicates == 1

    migrated_cursor.execute(
        "SELECT COUNT(*) FROM users WHERE lower(email) = 'race.test@example.com'"
    )
    assert migrated_cursor.fetchone()[0] == 1


def test_create_user_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()
    operation = document["paths"][USERS_URL]["post"]

    body_schema = operation["requestBody"]["content"]["application/json"]["schema"]
    assert body_schema["$ref"].endswith("/UserCreate")

    responses = operation["responses"]

    created_schema = responses["201"]["content"]["application/json"]["schema"]
    assert created_schema["$ref"].endswith("/UserCreateResponse")

    schema_401 = responses["401"]["content"]["application/json"]["schema"]
    assert schema_401["$ref"].endswith("/AuthenticationRequiredResponse")

    schema_403 = responses["403"]["content"]["application/json"]["schema"]
    assert schema_403["$ref"].endswith("/ForbiddenResponse")

    schema_422 = responses["422"]["content"]["application/json"]["schema"]
    assert schema_422["$ref"].endswith("/InvalidInputResponse")

    create_model = document["components"]["schemas"]["UserCreate"]
    assert set(create_model["properties"]) == {"email", "display_name", "role"}
    assert set(create_model["required"]) == {"email", "display_name"}
    assert create_model["additionalProperties"] is False

    response_model = document["components"]["schemas"]["UserCreateResponse"]
    assert set(response_model["properties"]) == {"id"}


# READ USER TESTS

USER_DETAILS = {
    "admin": ("admin.test@example.com", "admin", True),
    "worker": ("worker.test@example.com", "worker", True),
    "other_worker": ("other.worker.test@example.com", "worker", True),
    "inactive": ("inactive.test@example.com", "worker", False),
}

NOT_FOUND_BODY = {"detail": "User not found"}


def user_url(user_id):
    return f"{USERS_URL}/{user_id}"


@pytest.mark.parametrize("name", ["admin", "worker", "other_worker", "inactive"])
def test_get_user_admin_reads_any_account(
    api_client, as_user, users_api_database, user_ids, name
):
    email, role, is_active = USER_DETAILS[name]

    with as_user(user_ids["admin"]):
        response = api_client.get(user_url(user_ids[name]))

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {
        "id": user_ids[name],
        "email": email,
        "display_name": "Test User",
        "role": role,
        "is_active": is_active,
    }
    assert set(response.json()) == EXPECTED_USER_FIELDS


def test_get_user_worker_reads_own_account(
    api_client, as_user, users_api_database, user_ids
):
    with as_user(user_ids["worker"]):
        response = api_client.get(user_url(user_ids["worker"]))

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {
        "id": user_ids["worker"],
        "email": "worker.test@example.com",
        "display_name": "Test User",
        "role": "worker",
        "is_active": True,
    }


@pytest.mark.parametrize("name", ["admin", "other_worker", "inactive"])
def test_get_user_worker_other_account_is_not_found(
    api_client, as_user, users_api_database, user_ids, name
):
    with as_user(user_ids["worker"]):
        response = api_client.get(user_url(user_ids[name]))

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == NOT_FOUND_BODY


def test_get_user_missing_account_gives_same_404_for_admin_and_worker(
    api_client, as_user, users_api_database, user_ids
):
    with as_user(user_ids["admin"]):
        admin_response = api_client.get(user_url(999999))

    with as_user(user_ids["worker"]):
        worker_response = api_client.get(user_url(999999))

    # A worker cannot tell a missing account from another worker's account
    with as_user(user_ids["worker"]):
        other_response = api_client.get(user_url(user_ids["other_worker"]))

    assert admin_response.status_code == status.HTTP_404_NOT_FOUND
    assert admin_response.json() == NOT_FOUND_BODY
    assert worker_response.status_code == status.HTTP_404_NOT_FOUND
    assert worker_response.json() == NOT_FOUND_BODY
    assert other_response.status_code == status.HTTP_404_NOT_FOUND
    assert other_response.text == worker_response.text


def test_get_user_largest_valid_id_is_accepted(
    api_client, as_user, users_api_database, user_ids
):
    # 2147483647 is a valid id, so a missing account gives 404, not 422
    with as_user(user_ids["admin"]):
        response = api_client.get(user_url(2147483647))

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == NOT_FOUND_BODY


@pytest.mark.parametrize(
    "raw_id",
    ["0", "-1", "abc", "1.5", "1e3", "2147483648", "99999999999999999999"],
)
def test_get_user_rejects_invalid_id(
    api_client, as_user, users_api_database, user_ids, raw_id
):
    with as_user(user_ids["admin"]):
        response = api_client.get(user_url(raw_id))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize("name", ["inactive", "worker", "admin"])
def test_get_user_forbidden_for_inactive_actor(
    api_client, as_user, users_api_database, user_ids, name
):
    with as_user(user_ids["inactive"]):
        response = api_client.get(user_url(user_ids[name]))

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_get_user_unknown_actor(api_client, as_user, users_api_database, user_ids):
    unknown_user_id = max(user_ids.values()) + 1

    with as_user(unknown_user_id):
        response = api_client.get(user_url(user_ids["worker"]))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_get_user_unauthenticated(api_client, users_api_database, user_ids, monkeypatch):
    def no_settings(path):
        return {}

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", no_settings)
    monkeypatch.setattr("carelog.api.v1.routers.users.get_user", unexpected_service_call)

    response = api_client.get(user_url(user_ids["worker"]))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_get_user_outside_development_environment(api_client, user_ids, monkeypatch):
    def production_settings(path):
        return {
            "CARELOG_ENV": "production",
            "CARELOG_DEV_USER_ID": str(user_ids["admin"]),
        }

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", production_settings)
    monkeypatch.setattr("carelog.api.v1.routers.users.get_user", unexpected_service_call)

    response = api_client.get(user_url(user_ids["worker"]))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_get_user_actor_cannot_be_overridden(
    api_client, as_user, users_api_database, user_ids
):
    with as_user(user_ids["worker"]):
        worker_response = api_client.get(
            user_url(user_ids["admin"]),
            params={"actor_user_id": user_ids["admin"], "user_id": user_ids["admin"]},
            headers={"X-Actor-User-Id": str(user_ids["admin"]), "X-User-Role": "admin"},
        )

    with as_user(user_ids["admin"]):
        admin_response = api_client.get(
            user_url(user_ids["inactive"]),
            params={"actor_user_id": user_ids["worker"]},
        )

    # The extra values do not grant or remove access
    assert worker_response.status_code == status.HTTP_404_NOT_FOUND
    assert worker_response.json() == NOT_FOUND_BODY

    assert admin_response.status_code == status.HTTP_200_OK
    assert admin_response.json()["id"] == user_ids["inactive"]


def test_get_user_reading_changes_nothing(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    rows_before = read_user_rows(migrated_cursor)

    with as_user(user_ids["admin"]):
        api_client.get(user_url(user_ids["inactive"]))
        api_client.get(user_url(999999))

    with as_user(user_ids["worker"]):
        api_client.get(user_url(user_ids["worker"]))
        api_client.get(user_url(user_ids["admin"]))

    rows_after = read_user_rows(migrated_cursor)

    assert len(rows_before) == 4
    assert rows_after == rows_before


def test_get_user_with_application_account(
    api_client, as_user, app_database, app_users, monkeypatch
):
    # The service runs with the restricted application database role
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))
    monkeypatch.setattr("carelog.services.users.get_postgres_connection", connect_as_app)

    with as_user(app_users["admin"]):
        admin_response = api_client.get(user_url(app_users["worker"]))

    with as_user(app_users["worker"]):
        own_response = api_client.get(user_url(app_users["worker"]))
        other_response = api_client.get(user_url(app_users["admin"]))

    assert admin_response.status_code == status.HTTP_200_OK
    assert admin_response.json() == {
        "id": app_users["worker"],
        "email": "worker.test@example.com",
        "display_name": "Test User",
        "role": "worker",
        "is_active": True,
    }

    assert own_response.status_code == status.HTTP_200_OK
    assert own_response.json()["id"] == app_users["worker"]

    assert other_response.status_code == status.HTTP_404_NOT_FOUND
    assert other_response.json() == NOT_FOUND_BODY


def test_get_user_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()
    path_item = document["paths"]["/api/v1/users/{user_id}"]
    operation = path_item["get"]

    parameter_names = []

    for parameter in operation["parameters"]:
        parameter_names.append(parameter["name"])

    # Only the path ID is accepted; the actor comes from authentication
    assert parameter_names == ["user_id"]

    responses = operation["responses"]

    success_schema = responses["200"]["content"]["application/json"]["schema"]
    assert success_schema["$ref"].endswith("/UserResponse")

    schema_401 = responses["401"]["content"]["application/json"]["schema"]
    assert schema_401["$ref"].endswith("/AuthenticationRequiredResponse")

    schema_403 = responses["403"]["content"]["application/json"]["schema"]
    assert schema_403["$ref"].endswith("/ForbiddenResponse")

    schema_404 = responses["404"]["content"]["application/json"]["schema"]
    assert schema_404["$ref"].endswith("/UserNotFoundResponse")

    schema_422 = responses["422"]["content"]["application/json"]["schema"]
    assert schema_422["$ref"].endswith("/InvalidInputResponse")

    user_model = document["components"]["schemas"]["UserResponse"]
    assert set(user_model["properties"]) == EXPECTED_USER_FIELDS

    not_found = document["components"]["schemas"]["UserNotFoundResponse"]
    assert not_found["properties"]["detail"]["const"] == "User not found"


# UPDATE USER TESTS

ACTIVE_ADMIN_COUNT_SQL = "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active"

UPDATED_AT_BEFORE_USER_SQL = "UPDATE users SET updated_at = %s::timestamptz WHERE id = %s"

UPDATED_AFTER_USER_SQL = "SELECT updated_at > %s::timestamptz FROM users WHERE id = %s"

IDENTITY_SQL = "SELECT id, created_at FROM users WHERE id = %s"


def patch_user(api_client, user_id, body):
    return api_client.patch(user_url(user_id), json=body)


def count_active_admins(cursor):
    cursor.execute(ACTIVE_ADMIN_COUNT_SQL)
    return cursor.fetchone()[0]


def hold_user_administration_lock(connect_to_test_postgres, database):
    # A separate connection takes the lock and keeps its transaction open,
    # so the service calls of the test wait for it. The lock is released
    # when the holder commits.
    holder = connect_to_test_postgres(database=database)
    holder.execute("SELECT pg_advisory_xact_lock(%s)", (USER_ADMINISTRATION_LOCK_KEY,))
    return holder


def wait_until_lock_waiters(cursor, expected_count, timeout_seconds=10):
    # Waits until expected_count sessions of this test database wait for a
    # lock. The time limit stops the test instead of hanging.
    deadline = time.monotonic() + timeout_seconds

    while time.monotonic() < deadline:
        cursor.execute(
            """
            SELECT COUNT(*)
            FROM pg_stat_activity
            WHERE datname = current_database()
              AND wait_event_type = 'Lock'
            """
        )

        if cursor.fetchone()[0] >= expected_count:
            return

        time.sleep(0.02)

    pytest.fail("The service calls did not wait for the user administration lock")


@pytest.mark.parametrize(
    "body, expected",
    [
        ({"display_name": "Worker Renamed"}, ("worker.test@example.com", "Worker Renamed", "worker")),
        ({"email": "worker.new@example.com"}, ("worker.new@example.com", "Test User", "worker")),
        ({"role": "admin"}, ("worker.test@example.com", "Test User", "admin")),
        (
            {"email": "  Worker.Renamed@Example.com ", "display_name": "  Worker Renamed  ", "role": "admin"},
            ("Worker.Renamed@Example.com", "Worker Renamed", "admin"),
        ),
    ],
)
def test_update_user_changes_only_sent_fields(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, body, expected
):
    worker_id = user_ids["worker"]

    with as_user(user_ids["admin"]):
        response = patch_user(api_client, worker_id, body)

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert response.content == b""

    # The values of the request are saved. The user row has no password
    # column since v017, the credential table is not touched by this API.
    assert read_stored_user(migrated_cursor, worker_id) == (
        expected[0],
        expected[1],
        expected[2],
        True,
    )


def test_update_user_admin_changes_own_email_letter_case(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    admin_id = user_ids["admin"]

    with as_user(admin_id):
        response = patch_user(api_client, admin_id, {"email": "ADMIN.TEST@example.com"})

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert read_stored_user(migrated_cursor, admin_id)[0] == "ADMIN.TEST@example.com"


def test_update_user_keeps_identity_and_advances_updated_at(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    worker_id = user_ids["worker"]
    migrated_cursor.execute(UPDATED_AT_BEFORE_USER_SQL, ("2026-01-01 00:00:00+00", worker_id))
    migrated_cursor.execute(IDENTITY_SQL, (worker_id,))
    identity_before = migrated_cursor.fetchone()

    with as_user(user_ids["admin"]):
        response = patch_user(api_client, worker_id, {"display_name": "Worker Renamed"})

    assert response.status_code == status.HTTP_204_NO_CONTENT

    migrated_cursor.execute(UPDATED_AFTER_USER_SQL, ("2026-01-01 00:00:00+00", worker_id))
    assert migrated_cursor.fetchone()[0] is True

    migrated_cursor.execute(IDENTITY_SQL, (worker_id,))
    assert migrated_cursor.fetchone() == identity_before


@pytest.mark.parametrize("target", ["other_worker", "worker"])
def test_update_user_forbidden_for_worker(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, target
):
    before = read_user_rows(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = patch_user(api_client, user_ids[target], {"display_name": "Changed"})

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}
    assert read_user_rows(migrated_cursor) == before


@pytest.mark.parametrize("target", ["worker", "inactive"])
def test_update_user_forbidden_for_inactive_actor(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, target
):
    before = read_user_rows(migrated_cursor)

    with as_user(user_ids["inactive"]):
        response = patch_user(api_client, user_ids[target], {"display_name": "Changed"})

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}
    assert read_user_rows(migrated_cursor) == before


def test_update_user_unknown_actor(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    before = read_user_rows(migrated_cursor)
    unknown_user_id = max(user_ids.values()) + 1

    with as_user(unknown_user_id):
        response = patch_user(api_client, user_ids["worker"], {"display_name": "Changed"})

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}
    assert read_user_rows(migrated_cursor) == before


def test_update_user_unauthenticated(api_client, users_api_database, user_ids, monkeypatch):
    def no_settings(path):
        return {}

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", no_settings)
    monkeypatch.setattr("carelog.api.v1.routers.users.update_user", unexpected_service_call)

    response = patch_user(api_client, user_ids["worker"], {"display_name": "Changed"})

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_update_user_outside_development_environment(api_client, user_ids, monkeypatch):
    def production_settings(path):
        return {
            "CARELOG_ENV": "production",
            "CARELOG_DEV_USER_ID": str(user_ids["admin"]),
        }

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", production_settings)
    monkeypatch.setattr("carelog.api.v1.routers.users.update_user", unexpected_service_call)

    response = patch_user(api_client, user_ids["worker"], {"display_name": "Changed"})

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_update_user_missing_account_is_not_found_for_admin(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    before = read_user_rows(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = patch_user(api_client, 999999, {"display_name": "Ghost"})

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == NOT_FOUND_BODY
    assert read_user_rows(migrated_cursor) == before


def test_update_user_missing_account_is_forbidden_for_worker(
    api_client, as_user, users_api_database, user_ids
):
    with as_user(user_ids["worker"]):
        response = patch_user(api_client, 999999, {"display_name": "Ghost"})

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


@pytest.mark.parametrize("raw_id", ["0", "-1", "abc", "1.5", "2147483648"])
def test_update_user_rejects_invalid_id(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, raw_id
):
    before = read_user_rows(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = patch_user(api_client, raw_id, {"display_name": "Changed"})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_user_rows(migrated_cursor) == before


@pytest.mark.parametrize("field", ["email", "display_name", "role"])
def test_update_user_rejects_explicit_null(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, field
):
    before = read_user_rows(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = patch_user(api_client, user_ids["worker"], {field: None})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_user_rows(migrated_cursor) == before


def test_update_user_rejects_null_mixed_with_valid_field(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    before = read_user_rows(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = patch_user(
            api_client,
            user_ids["worker"],
            {"display_name": "Changed", "role": None},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_user_rows(migrated_cursor) == before


def test_update_user_rejects_empty_body(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    before = read_user_rows(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = patch_user(api_client, user_ids["worker"], {})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_user_rows(migrated_cursor) == before


@pytest.mark.parametrize(
    "field, value",
    [
        ("id", 999),
        ("is_active", False),
        ("password", "Secret-test-1"),
        ("password_hash", "test-only-hash"),
        ("created_at", "2026-01-01T00:00:00Z"),
        ("updated_at", "2026-01-01T00:00:00Z"),
        ("actor_user_id", 1),
    ],
)
def test_update_user_rejects_protected_fields(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, field, value
):
    before = read_user_rows(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = patch_user(
            api_client,
            user_ids["worker"],
            {"display_name": "Changed", field: value},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_user_rows(migrated_cursor) == before


@pytest.mark.parametrize(
    "field, value",
    [
        ("email", ""),
        ("email", "   "),
        ("email", 123),
        ("email", "no-at-sign.example.com"),
        ("email", "a@b@example.com"),
        ("email", "@example.com"),
        ("email", "user@"),
        ("email", "user name@example.com"),
        ("email", "Par\x00ker@example.com"),
        ("email", "a" * 243 + "@example.com"),
        ("display_name", ""),
        ("display_name", "   "),
        ("display_name", 42),
        ("display_name", "a" * 151),
        ("display_name", "Par\x00ker"),
        ("role", "Admin"),
        ("role", "owner"),
        ("role", ""),
        ("role", 1),
        ("role", ["admin"]),
    ],
)
def test_update_user_rejects_invalid_values(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, field, value
):
    before = read_user_rows(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = patch_user(api_client, user_ids["worker"], {field: value})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_user_rows(migrated_cursor) == before


def test_update_user_rejects_lone_surrogate_in_name(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    before = read_user_rows(migrated_cursor)
    raw_body = '{"display_name": "Par\\ud800ker"}'

    with as_user(user_ids["admin"]):
        response = api_client.patch(
            user_url(user_ids["worker"]),
            content=raw_body,
            headers={"Content-Type": "application/json"},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_user_rows(migrated_cursor) == before


def test_update_user_length_limits(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    worker_id = user_ids["worker"]
    email_at_limit = "a" * 242 + "@example.com"
    name_at_limit = "b" * 150

    with as_user(user_ids["admin"]):
        accepted = patch_user(
            api_client,
            worker_id,
            {"email": email_at_limit, "display_name": name_at_limit},
        )
        too_long_email = patch_user(api_client, worker_id, {"email": "a" * 243 + "@example.com"})
        too_long_name = patch_user(api_client, worker_id, {"display_name": "b" * 151})

    assert accepted.status_code == status.HTTP_204_NO_CONTENT
    assert read_stored_user(migrated_cursor, worker_id)[:2] == (email_at_limit, name_at_limit)

    assert too_long_email.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert too_long_name.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT


@pytest.mark.parametrize(
    "email",
    ["admin.test@example.com", "ADMIN.TEST@example.com", "  Admin.Test@Example.com  "],
)
def test_update_user_rejects_duplicate_email_and_changes_nothing(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, email
):
    worker_id = user_ids["worker"]
    before = read_user_rows(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = patch_user(
            api_client,
            worker_id,
            {"email": email, "display_name": "Changed Name"},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert email.strip() not in response.text
    assert read_user_rows(migrated_cursor) == before


def test_update_user_other_database_error_is_not_reported_as_duplicate(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, monkeypatch
):
    # A unique violation of another constraint is not an email conflict
    def unrelated_unique_violation(cursor, user_id, changes):
        raise psycopg.errors.UniqueViolation("Simulated unrelated unique violation")

    monkeypatch.setattr("carelog.services.users.update_user_record", unrelated_unique_violation)
    before = read_user_rows(migrated_cursor)

    with as_user(user_ids["admin"]):
        with pytest.raises(psycopg.errors.UniqueViolation):
            patch_user(api_client, user_ids["worker"], {"display_name": "Changed"})

    assert read_user_rows(migrated_cursor) == before


def test_last_active_admin_cannot_be_demoted(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    admin_id = user_ids["admin"]
    before = read_user_rows(migrated_cursor)

    with as_user(admin_id):
        response = patch_user(
            api_client,
            admin_id,
            {
                "role": "worker",
                "display_name": "Changed Admin",
                "email": "changed.admin@example.com",
            },
        )
        still_allowed = api_client.get(USERS_URL)

    # The other fields of the same request are not saved either
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_user_rows(migrated_cursor) == before
    assert still_allowed.status_code == status.HTTP_200_OK


def test_inactive_admin_does_not_count_as_active_admin(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    admin_id = user_ids["admin"]
    insert_user(migrated_cursor, "inactive.admin.test@example.com", "admin", False)
    before = read_user_rows(migrated_cursor)

    with as_user(admin_id):
        response = patch_user(api_client, admin_id, {"role": "worker"})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert read_user_rows(migrated_cursor) == before


def test_last_active_admin_can_keep_admin_role(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    admin_id = user_ids["admin"]

    with as_user(admin_id):
        response = patch_user(
            api_client,
            admin_id,
            {"role": "admin", "display_name": "Admin Renamed"},
        )

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert read_stored_user(migrated_cursor, admin_id)[1:3] == ("Admin Renamed", "admin")


def test_admin_can_demote_self_when_another_active_admin_exists(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    admin_id = user_ids["admin"]
    second_admin_id = insert_user(migrated_cursor, "second.admin.test@example.com", "admin")

    with as_user(admin_id):
        response = patch_user(api_client, admin_id, {"role": "worker"})

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert read_stored_user(migrated_cursor, admin_id)[2] == "worker"

    # The role is read again on the next request, so the demoted admin is refused
    with as_user(admin_id):
        refused = api_client.get(USERS_URL)

    with as_user(second_admin_id):
        allowed = api_client.get(USERS_URL)

    assert refused.status_code == status.HTTP_403_FORBIDDEN
    assert refused.json() == {"detail": "Forbidden"}
    assert allowed.status_code == status.HTTP_200_OK


def test_admin_can_demote_other_admin_then_is_last(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    admin_id = user_ids["admin"]
    second_admin_id = insert_user(migrated_cursor, "second.admin.test@example.com", "admin")

    with as_user(admin_id):
        demote_other = patch_user(api_client, second_admin_id, {"role": "worker"})

    assert demote_other.status_code == status.HTTP_204_NO_CONTENT
    assert read_stored_user(migrated_cursor, second_admin_id)[2] == "worker"

    with as_user(second_admin_id):
        demoted_request = api_client.get(USERS_URL)

    assert demoted_request.status_code == status.HTTP_403_FORBIDDEN

    # Now the admin is the last active admin again
    with as_user(admin_id):
        demote_self = patch_user(api_client, admin_id, {"role": "worker"})

    assert demote_self.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert read_stored_user(migrated_cursor, admin_id)[2] == "admin"


def test_demoting_inactive_admin_is_allowed(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    admin_id = user_ids["admin"]
    inactive_admin_id = insert_user(
        migrated_cursor, "inactive.admin.test@example.com", "admin", False
    )

    with as_user(admin_id):
        response = patch_user(api_client, inactive_admin_id, {"role": "worker"})

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert read_stored_user(migrated_cursor, inactive_admin_id)[2:4] == ("worker", False)


def test_errors_never_echo_personal_data(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, caplog
):
    secret_email = "secret.person.test@example.com"
    secret_name = "Secret Person Test"
    worker_id = user_ids["worker"]

    with as_user(user_ids["admin"]):
        invalid_response = patch_user(
            api_client,
            worker_id,
            {"email": secret_email, "display_name": secret_name, "role": "owner"},
        )
        duplicate_response = patch_user(
            api_client,
            worker_id,
            {"email": "ADMIN.TEST@example.com", "display_name": secret_name},
        )

    assert invalid_response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert duplicate_response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert secret_email not in invalid_response.text
    assert secret_name not in invalid_response.text
    assert secret_name not in duplicate_response.text
    assert "ADMIN.TEST" not in duplicate_response.text
    assert secret_email not in caplog.text
    assert secret_name not in caplog.text


def test_update_user_with_application_account(
    api_client, as_user, app_database, app_users, monkeypatch
):
    # The service runs with the restricted application database role
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))
    monkeypatch.setattr("carelog.services.users.get_postgres_connection", connect_as_app)

    with as_user(app_users["admin"]):
        response = patch_user(api_client, app_users["worker"], {"display_name": "App Renamed"})
        last_admin_response = patch_user(api_client, app_users["admin"], {"role": "worker"})

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert read_stored_user(cursor, app_users["worker"])[1] == "App Renamed"

    assert last_admin_response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert read_stored_user(cursor, app_users["admin"])[2] == "admin"


@pytest.mark.parametrize("mode", ["each_other", "each_self"])
def test_concurrent_demotions_leave_one_active_admin(
    migrated_cursor, connect_to_test_postgres, users_api_database, user_ids, mode
):
    # Both demotions wait for the lock held by the test. The lock then lets
    # one of them finish first, so the other sees the change.
    admin_id = user_ids["admin"]
    second_admin_id = insert_user(migrated_cursor, "second.admin.test@example.com", "admin")
    database = migrated_cursor.connection.info.dbname
    holder = hold_user_administration_lock(connect_to_test_postgres, database)

    if mode == "each_other":
        first_thread, _, first_outcome = start_in_thread(
            update_user, admin_id, second_admin_id, {"role": "worker"}
        )
        second_thread, _, second_outcome = start_in_thread(
            update_user, second_admin_id, admin_id, {"role": "worker"}
        )
    else:
        first_thread, _, first_outcome = start_in_thread(
            update_user, admin_id, admin_id, {"role": "worker"}
        )
        second_thread, _, second_outcome = start_in_thread(
            update_user, second_admin_id, second_admin_id, {"role": "worker"}
        )

    try:
        wait_until_lock_waiters(migrated_cursor, 2)
    finally:
        holder.commit()
        holder.close()
        first_thread.join()
        second_thread.join()

    succeeded = 0
    losers = []

    for outcome in [first_outcome, second_outcome]:
        if "error" in outcome:
            losers.append(outcome["error"])
        else:
            succeeded += 1

    assert succeeded == 1
    assert len(losers) == 1

    if mode == "each_other":
        assert isinstance(losers[0], AdminRequiredError)
    else:
        assert isinstance(losers[0], LastActiveAdminError)

    assert count_active_admins(migrated_cursor) == 1


@pytest.mark.parametrize("operation", ["update", "create"])
def test_admin_demoted_while_waiting_for_lock_is_rejected(
    migrated_cursor, connect_to_test_postgres, users_api_database, user_ids, operation
):
    admin_id = user_ids["admin"]
    worker_id = user_ids["worker"]
    insert_user(migrated_cursor, "second.admin.test@example.com", "admin")
    database = migrated_cursor.connection.info.dbname
    users_before = count_users(migrated_cursor)
    holder = hold_user_administration_lock(connect_to_test_postgres, database)

    if operation == "update":
        waiting_thread, _, outcome = start_in_thread(
            update_user, admin_id, worker_id, {"display_name": "Waiting Change"}
        )
    else:
        waiting_thread, _, outcome = start_in_thread(
            add_user, admin_id, "waiting.new.test@example.com", "Waiting New"
        )

    try:
        wait_until_lock_waiters(migrated_cursor, 1)
    finally:
        # The admin is demoted while the call waits, then the lock is released
        holder.execute("UPDATE users SET role = 'worker' WHERE id = %s", (admin_id,))
        holder.commit()
        holder.close()
        waiting_thread.join()

    assert "error" in outcome
    assert isinstance(outcome["error"], AdminRequiredError)
    assert read_stored_user(migrated_cursor, admin_id)[2] == "worker"

    if operation == "update":
        assert read_stored_user(migrated_cursor, worker_id)[1] == "Test User"
    else:
        assert count_users(migrated_cursor) == users_before


def test_update_user_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()
    operation = document["paths"]["/api/v1/users/{user_id}"]["patch"]

    parameter_names = []

    for parameter in operation["parameters"]:
        parameter_names.append(parameter["name"])

    assert parameter_names == ["user_id"]

    body_schema = operation["requestBody"]["content"]["application/json"]["schema"]
    assert body_schema["$ref"].endswith("/UserUpdate")

    responses = operation["responses"]

    # No content is returned on success
    assert "204" in responses
    assert "200" not in responses
    assert "content" not in responses["204"]

    schema_401 = responses["401"]["content"]["application/json"]["schema"]
    assert schema_401["$ref"].endswith("/AuthenticationRequiredResponse")

    schema_403 = responses["403"]["content"]["application/json"]["schema"]
    assert schema_403["$ref"].endswith("/ForbiddenResponse")

    schema_404 = responses["404"]["content"]["application/json"]["schema"]
    assert schema_404["$ref"].endswith("/UserNotFoundResponse")

    schema_422 = responses["422"]["content"]["application/json"]["schema"]
    assert schema_422["$ref"].endswith("/InvalidInputResponse")

    update_model = document["components"]["schemas"]["UserUpdate"]
    assert set(update_model["properties"]) == {"email", "display_name", "role"}
    assert update_model["additionalProperties"] is False


# DEACTIVATE USER TESTS

# The service modules that the records of a user are created with
RECORD_SERVICE_MODULES = (
    "carelog.services.clients",
    "carelog.services.expenses",
    "carelog.services.services",
    "carelog.services.trips",
    "carelog.services.visit_notes",
    "carelog.services.visit_trips",
    "carelog.services.visits",
    "carelog.services.reports",
)


@pytest.fixture
def all_services_database(users_api_database, migrated_cursor, connect_to_test_postgres, monkeypatch):
    database = migrated_cursor.connection.info.dbname

    def get_test_connection():
        return connect_to_test_postgres(database=database)

    for module in RECORD_SERVICE_MODULES:
        monkeypatch.setattr(module + ".get_postgres_connection", get_test_connection)


HISTORY_TABLES = (
    "clients",
    "services",
    "trips",
    "visits",
    "visit_trip_legs",
    "expenses",
    "visit_notes",
    "visit_note_history",
)

USER_KEEP_COLUMNS_SQL = """
    SELECT id, email, display_name, role, created_at
    FROM users
    ORDER BY id
"""

USER_UPDATED_AT_SQL = "SELECT updated_at FROM users WHERE id = %s"

HTTP_METHODS = ("get", "post", "patch", "put", "delete")


def deactivate_request(api_client, user_id):
    return api_client.post(f"{USERS_URL}/{user_id}/deactivate")


def read_table_rows(cursor, table):
    cursor.execute("SELECT * FROM " + table + " ORDER BY id")
    return cursor.fetchall()


def read_all_table_rows(cursor):
    rows = {}

    for table in HISTORY_TABLES:
        rows[table] = read_table_rows(cursor, table)

    return rows


def read_user_keep_columns(cursor):
    cursor.execute(USER_KEEP_COLUMNS_SQL)
    return cursor.fetchall()


def read_is_active(cursor, user_id):
    cursor.execute("SELECT is_active FROM users WHERE id = %s", (user_id,))
    return cursor.fetchone()[0]


@pytest.mark.parametrize("target", ["worker", "other_worker"])
def test_deactivate_user_success(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, target
):
    user_id = user_ids[target]
    stored_before = read_stored_user(migrated_cursor, user_id)
    migrated_cursor.execute(UPDATED_AT_BEFORE_USER_SQL, ("2026-01-01 00:00:00+00", user_id))

    with as_user(user_ids["admin"]):
        response = deactivate_request(api_client, user_id)

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert response.content == b""

    # Only the active flag and the update time change
    stored_after = read_stored_user(migrated_cursor, user_id)
    assert stored_after[:3] == stored_before[:3]
    assert stored_before[3] is True
    assert stored_after[3] is False

    migrated_cursor.execute(UPDATED_AFTER_USER_SQL, ("2026-01-01 00:00:00+00", user_id))
    assert migrated_cursor.fetchone()[0] is True


def test_deactivate_user_repeated_changes_nothing(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    worker_id = user_ids["worker"]

    with as_user(user_ids["admin"]):
        first = deactivate_request(api_client, worker_id)

    migrated_cursor.execute(USER_UPDATED_AT_SQL, (worker_id,))
    updated_at_after_first = migrated_cursor.fetchone()[0]

    with as_user(user_ids["admin"]):
        second = deactivate_request(api_client, worker_id)

    migrated_cursor.execute(USER_UPDATED_AT_SQL, (worker_id,))

    assert first.status_code == status.HTTP_204_NO_CONTENT
    assert second.status_code == status.HTTP_204_NO_CONTENT
    assert migrated_cursor.fetchone()[0] == updated_at_after_first
    assert read_is_active(migrated_cursor, worker_id) is False


def test_deactivate_other_admin_is_allowed(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    admin_id = user_ids["admin"]
    second_admin_id = insert_user(migrated_cursor, "second.admin.test@example.com", "admin")

    with as_user(admin_id):
        response = deactivate_request(api_client, second_admin_id)

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert read_stored_user(migrated_cursor, second_admin_id)[2:4] == ("admin", False)

    # The remaining admin is the last active admin and cannot deactivate self
    with as_user(admin_id):
        self_response = deactivate_request(api_client, admin_id)

    assert self_response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert self_response.json() == {"detail": "Invalid input"}
    assert read_is_active(migrated_cursor, admin_id) is True


def test_admin_cannot_deactivate_own_account_even_with_other_admins(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    admin_id = user_ids["admin"]
    insert_user(migrated_cursor, "second.admin.test@example.com", "admin")
    before = read_user_keep_columns(migrated_cursor)

    with as_user(admin_id):
        response = deactivate_request(api_client, admin_id)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_user_keep_columns(migrated_cursor) == before
    assert read_is_active(migrated_cursor, admin_id) is True


@pytest.mark.parametrize("target", ["admin", "worker", "inactive"])
def test_deactivate_user_forbidden_for_worker(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, target
):
    before = read_user_rows(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = deactivate_request(api_client, user_ids[target])

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}
    assert read_user_rows(migrated_cursor) == before


@pytest.mark.parametrize("target", ["inactive", "worker", "admin"])
def test_deactivate_user_forbidden_for_inactive_actor(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, target
):
    before = read_user_rows(migrated_cursor)

    with as_user(user_ids["inactive"]):
        response = deactivate_request(api_client, user_ids[target])

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}
    assert read_user_rows(migrated_cursor) == before


def test_deactivate_user_unknown_actor(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    before = read_user_rows(migrated_cursor)
    unknown_user_id = max(user_ids.values()) + 1

    with as_user(unknown_user_id):
        response = deactivate_request(api_client, user_ids["worker"])

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}
    assert read_user_rows(migrated_cursor) == before


def test_deactivate_user_unauthenticated(api_client, users_api_database, user_ids, monkeypatch):
    def no_settings(path):
        return {}

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", no_settings)
    monkeypatch.setattr("carelog.api.v1.routers.users.deactivate_user", unexpected_service_call)

    response = deactivate_request(api_client, user_ids["worker"])

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_deactivate_user_outside_development_environment(api_client, user_ids, monkeypatch):
    def production_settings(path):
        return {
            "CARELOG_ENV": "production",
            "CARELOG_DEV_USER_ID": str(user_ids["admin"]),
        }

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", production_settings)
    monkeypatch.setattr("carelog.api.v1.routers.users.deactivate_user", unexpected_service_call)

    response = deactivate_request(api_client, user_ids["worker"])

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_deactivate_missing_account(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    before = read_user_rows(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = deactivate_request(api_client, 999999)

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == NOT_FOUND_BODY
    assert read_user_rows(migrated_cursor) == before


@pytest.mark.parametrize("raw_id", ["0", "-1", "abc", "1.5", "2147483648"])
def test_deactivate_rejects_invalid_id(
    api_client, as_user, users_api_database, user_ids, migrated_cursor, raw_id
):
    before = read_user_rows(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = deactivate_request(api_client, raw_id)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_user_rows(migrated_cursor) == before


def test_deactivate_keeps_historical_data_readable(
    api_client, as_user, all_services_database, user_ids, migrated_cursor
):
    worker_id = user_ids["worker"]
    admin_id = user_ids["admin"]

    # The worker's records: a planned and a completed visit with legs, a trip,
    # an expense and a note with edit history
    client_id = add_client(admin_id, "Hilma", "Testi")
    service_id = add_service(admin_id, "Kauppa-asiointi", default_hourly_rate=Decimal("30.00"))
    planned_visit_id = add_planned_visit(
        worker_id, client_id, service_id, planned_date=date(2026, 11, 20)
    )
    completed_visit_id = add_planned_visit(
        worker_id, client_id, service_id, planned_date=date(2026, 11, 21)
    )
    complete_visit(
        worker_id, completed_visit_id, completed_date=date(2026, 11, 21), duration_minutes=60
    )
    legs = [{"start_location": "Koti", "destination": "Kauppa", "distance_km": Decimal("3.20")}]
    save_visit_trip(worker_id, completed_visit_id, legs)
    trip_id = add_trip(worker_id, client_id, "Koti", "Kauppa", Decimal("3.20"))
    expense_id = add_expense(
        worker_id, date(2026, 11, 21), Decimal("12.50"), "customer", visit_id=completed_visit_id
    )
    note_id = add_visit_note(worker_id, completed_visit_id, "Muistiinpano")
    update_visit_note(admin_id, note_id, "Muutettu muistiinpano")

    rows_before = read_all_table_rows(migrated_cursor)

    with as_user(admin_id):
        response = deactivate_request(api_client, worker_id)

    assert response.status_code == status.HTTP_204_NO_CONTENT

    # Every record of the worker is unchanged
    assert read_all_table_rows(migrated_cursor) == rows_before

    # The admin still reads the records
    with as_user(admin_id):
        planned_response = api_client.get(f"/api/v1/visits/{planned_visit_id}")
        completed_response = api_client.get(f"/api/v1/visits/{completed_visit_id}")
        trip_response = api_client.get(f"/api/v1/visits/{completed_visit_id}/trip")
        trip_record = api_client.get(f"/api/v1/trips/{trip_id}")
        expense_response = api_client.get(f"/api/v1/expenses/{expense_id}")
        note_response = api_client.get(f"/api/v1/notes/{note_id}")

    assert planned_response.status_code == status.HTTP_200_OK
    assert completed_response.status_code == status.HTTP_200_OK
    assert completed_response.json()["status"] == "completed"
    assert trip_response.status_code == status.HTTP_200_OK
    assert len(trip_response.json()["legs"]) == 1
    assert trip_record.status_code == status.HTTP_200_OK
    assert expense_response.status_code == status.HTTP_200_OK
    assert expense_response.json()["user_id"] == worker_id
    assert note_response.status_code == status.HTTP_200_OK
    assert note_response.json()["content"] == "Muutettu muistiinpano"


def test_deactivated_worker_cannot_be_given_a_visit(
    api_client, as_user, all_services_database, user_ids, migrated_cursor
):
    admin_id = user_ids["admin"]
    worker_id = user_ids["worker"]
    client_id = add_client(admin_id, "Hilma", "Testi")
    service_id = add_service(admin_id, "Kauppa-asiointi")
    visit_id = add_planned_visit(admin_id, client_id, service_id, planned_date=date(2026, 11, 20))

    with as_user(admin_id):
        deactivate_response = deactivate_request(api_client, worker_id)
        change_response = api_client.patch(
            f"/api/v1/visits/{visit_id}/worker",
            json={"user_id": worker_id},
        )

    assert deactivate_response.status_code == status.HTTP_204_NO_CONTENT
    assert change_response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert change_response.json() == {"detail": "Invalid input"}

    migrated_cursor.execute("SELECT user_id FROM visits WHERE id = %s", (visit_id,))
    assert migrated_cursor.fetchone()[0] == admin_id


def test_rejected_deactivation_changes_nothing(
    api_client, as_user, users_api_database, user_ids, migrated_cursor
):
    before_users = read_user_keep_columns(migrated_cursor)
    before_flags = read_user_rows(migrated_cursor)

    with as_user(user_ids["admin"]):
        self_response = deactivate_request(api_client, user_ids["admin"])
        missing_response = deactivate_request(api_client, 999999)

    with as_user(user_ids["worker"]):
        worker_response = deactivate_request(api_client, user_ids["other_worker"])

    assert self_response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert missing_response.status_code == status.HTTP_404_NOT_FOUND
    assert worker_response.status_code == status.HTTP_403_FORBIDDEN
    assert read_user_keep_columns(migrated_cursor) == before_users
    assert read_user_rows(migrated_cursor) == before_flags


def test_deactivate_user_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()
    operation = document["paths"]["/api/v1/users/{user_id}/deactivate"]["post"]

    parameter_names = []

    for parameter in operation["parameters"]:
        parameter_names.append(parameter["name"])

    assert parameter_names == ["user_id"]
    assert "requestBody" not in operation

    responses = operation["responses"]

    assert "204" in responses
    assert "200" not in responses
    assert "content" not in responses["204"]

    schema_401 = responses["401"]["content"]["application/json"]["schema"]
    assert schema_401["$ref"].endswith("/AuthenticationRequiredResponse")

    schema_403 = responses["403"]["content"]["application/json"]["schema"]
    assert schema_403["$ref"].endswith("/ForbiddenResponse")

    schema_404 = responses["404"]["content"]["application/json"]["schema"]
    assert schema_404["$ref"].endswith("/UserNotFoundResponse")

    schema_422 = responses["422"]["content"]["application/json"]["schema"]
    assert schema_422["$ref"].endswith("/InvalidInputResponse")


def build_route_samples(ids):
    # One valid request for every operation of the API. The key is the HTTP
    # method and the path template as app.openapi() shows it. Each value is
    # (path values, query values, JSON body or None).
    admin_id = ids["admin"]
    worker_id = ids["worker"]
    client_id = ids["client"]
    service_id = ids["service"]
    visit_id = ids["planned_visit"]
    completed_id = ids["completed_visit"]
    trip_id = ids["trip"]
    delete_trip_id = ids["delete_trip"]
    note_id = ids["note"]
    expense_id = ids["expense"]
    year_month = {"start_date": "2026-11-01", "end_date": "2026-11-30"}

    return {
        ("get", "/api/v1/expenses"): ({}, {}, None),
        ("post", "/api/v1/expenses"): ({}, {}, {"expense_date": "2026-11-18", "amount": "5.00", "category": "company"}),
        ("get", "/api/v1/expenses/{expense_id}"): ({"expense_id": expense_id}, {}, None),
        ("patch", "/api/v1/expenses/{expense_id}"): ({"expense_id": expense_id}, {}, {"description": "Changed"}),
        ("get", "/api/v1/planning/week"): ({}, {"year": 2026, "week": 47}, None),
        ("get", "/api/v1/planning/week/summary"): ({}, {"year": 2026, "week": 47}, None),
        ("get", "/api/v1/planning/overdue"): ({}, {}, None),
        ("get", "/api/v1/visits/planned"): ({}, {}, None),
        ("post", "/api/v1/visits/planned"): ({}, {}, {"client_id": client_id, "service_id": service_id, "planned_date": "2026-11-20"}),
        ("post", "/api/v1/visits/completed"): ({}, {}, {"client_id": client_id, "service_id": service_id, "completed_date": "2026-11-20", "duration_minutes": 60}),
        ("get", "/api/v1/visits/{visit_id}"): ({"visit_id": visit_id}, {}, None),
        ("patch", "/api/v1/visits/{visit_id}"): ({"visit_id": visit_id}, {}, {"description": "Changed"}),
        ("post", "/api/v1/visits/{visit_id}/complete"): ({"visit_id": visit_id}, {}, {"completed_date": "2026-11-20", "duration_minutes": 60}),
        ("post", "/api/v1/visits/{visit_id}/cancel"): ({"visit_id": visit_id}, {}, {}),
        ("patch", "/api/v1/visits/{visit_id}/worker"): ({"visit_id": visit_id}, {}, {"user_id": admin_id}),
        ("get", "/api/v1/clients/{client_id}/visits"): ({"client_id": client_id}, {}, None),
        ("get", "/api/v1/visits/{visit_id}/trip"): ({"visit_id": completed_id}, {}, None),
        ("put", "/api/v1/visits/{visit_id}/trip"): ({"visit_id": completed_id}, {}, {"legs": [{"start_location": "Koti", "destination": "Kauppa", "distance_km": "3.20"}]}),
        ("get", "/api/v1/clients/{client_id}/trips"): ({"client_id": client_id}, {}, None),
        ("post", "/api/v1/clients/{client_id}/trips"): ({"client_id": client_id}, {}, {"start_location": "Koti", "destination": "Kauppa", "distance_km": "3.20"}),
        ("get", "/api/v1/trips/{trip_id}"): ({"trip_id": trip_id}, {}, None),
        ("patch", "/api/v1/trips/{trip_id}"): ({"trip_id": trip_id}, {}, {"distance_km": "3.50"}),
        ("delete", "/api/v1/trips/{trip_id}"): ({"trip_id": delete_trip_id}, {}, None),
        ("get", "/api/v1/visits/{visit_id}/notes"): ({"visit_id": completed_id}, {}, None),
        ("post", "/api/v1/visits/{visit_id}/notes"): ({"visit_id": completed_id}, {}, {"content": "Uusi muistiinpano"}),
        ("get", "/api/v1/notes/{note_id}"): ({"note_id": note_id}, {}, None),
        ("patch", "/api/v1/notes/{note_id}"): ({"note_id": note_id}, {}, {"content": "Muutettu"}),
        ("get", "/api/v1/clients/{client_id}/notes"): ({"client_id": client_id}, {}, None),
        ("get", "/api/v1/users"): ({}, {}, None),
        ("post", "/api/v1/users"): ({}, {}, {"email": "sweep.user.test@example.com", "display_name": "Sweep User"}),
        ("get", "/api/v1/users/{user_id}"): ({"user_id": admin_id}, {}, None),
        ("patch", "/api/v1/users/{user_id}"): ({"user_id": admin_id}, {}, {"display_name": "Changed"}),
        ("post", "/api/v1/users/{user_id}/deactivate"): ({"user_id": admin_id}, {}, None),
        ("get", "/api/v1/clients"): ({}, {}, None),
        ("post", "/api/v1/clients"): ({}, {}, {"first_name": "Sweep", "last_name": "Client"}),
        ("get", "/api/v1/clients/{client_id}"): ({"client_id": client_id}, {}, None),
        ("patch", "/api/v1/clients/{client_id}"): ({"client_id": client_id}, {}, {"city": "Tampere"}),
        ("post", "/api/v1/clients/{client_id}/archive"): ({"client_id": client_id}, {}, None),
        ("get", "/api/v1/services"): ({}, {}, None),
        ("post", "/api/v1/services"): ({}, {}, {"name": "Sweep service"}),
        ("get", "/api/v1/services/{service_id}"): ({"service_id": service_id}, {}, None),
        ("patch", "/api/v1/services/{service_id}"): ({"service_id": service_id}, {}, {"description": "Changed"}),
        ("get", "/api/v1/reports/work-hours"): ({}, year_month, None),
        ("get", "/api/v1/reports/mileage"): ({}, year_month, None),
        ("get", "/api/v1/reports/expenses"): ({}, year_month, None),
        ("get", "/api/v1/reports/revenue"): ({}, year_month, None),
        ("get", "/api/v1/reports/clients"): ({}, year_month, None),
        ("get", "/api/v1/reports/monthly-summary"): ({}, {"year": 2026, "month": 11}, None),
    }


def fill_path(template, path_values):
    path = template

    for name in path_values:
        path = path.replace("{" + name + "}", str(path_values[name]))

    return path


def create_route_fixtures(admin_id, worker_id, migrated_cursor):
    # The worker's records are made while the worker is still active.
    client_id = add_client(admin_id, "Hilma", "Testi")
    service_id = add_service(admin_id, "Kauppa-asiointi", default_hourly_rate=Decimal("30.00"))
    planned_visit_id = add_planned_visit(
        worker_id, client_id, service_id, planned_date=date(2026, 11, 20)
    )
    completed_visit_id = add_planned_visit(
        worker_id, client_id, service_id, planned_date=date(2026, 11, 21)
    )
    complete_visit(
        worker_id, completed_visit_id, completed_date=date(2026, 11, 21), duration_minutes=60
    )
    trip_id = add_trip(worker_id, client_id, "Koti", "Kauppa", Decimal("3.20"))
    delete_trip_id = add_trip(worker_id, client_id, "Koti", "Kirjasto", Decimal("1.10"))
    expense_id = add_expense(
        worker_id, date(2026, 11, 21), Decimal("12.50"), "customer", visit_id=completed_visit_id
    )
    note_id = add_visit_note(worker_id, completed_visit_id, "Muistiinpano")

    return {
        "admin": admin_id,
        "worker": worker_id,
        "client": client_id,
        "service": service_id,
        "planned_visit": planned_visit_id,
        "completed_visit": completed_visit_id,
        "trip": trip_id,
        "delete_trip": delete_trip_id,
        "expense": expense_id,
        "note": note_id,
    }


def test_deactivated_user_gets_forbidden_on_every_api_route(
    api_client, as_user, all_services_database, user_ids, migrated_cursor
):
    ids = create_route_fixtures(user_ids["admin"], user_ids["worker"], migrated_cursor)

    with as_user(user_ids["admin"]):
        deactivate_response = deactivate_request(api_client, user_ids["worker"])

    assert deactivate_response.status_code == status.HTTP_204_NO_CONTENT

    document = api_client.get("/openapi.json").json()
    samples = build_route_samples(ids)

    # Every route of the application must be listed; health is the only
    # route outside /api/v1 and it is not protected.
    operations = []
    unprotected_paths = []

    for path, item in document["paths"].items():
        if not path.startswith("/api/v1/"):
            unprotected_paths.append(path)
            continue

        for method in item:
            if method in HTTP_METHODS:
                operations.append((method, path))

    assert sorted(unprotected_paths) == ["/health", "/ready"]
    assert sorted(operations) == sorted(samples)

    failures = []

    with as_user(user_ids["worker"]):
        for method, template in operations:
            path_values, query, body = samples[(method, template)]
            response = api_client.request(
                method.upper(),
                fill_path(template, path_values),
                params=query or None,
                json=body,
            )

            if response.status_code != status.HTTP_403_FORBIDDEN:
                failures.append((method.upper(), template, response.status_code))
            elif response.json() != {"detail": "Forbidden"}:
                failures.append((method.upper(), template, response.text))

    assert failures == []


def test_deactivate_user_concurrent_admins_deactivating_each_other(
    migrated_cursor, connect_to_test_postgres, users_api_database, user_ids
):
    # The lock makes one call wait until the other has committed
    admin_id = user_ids["admin"]
    second_admin_id = insert_user(migrated_cursor, "second.admin.test@example.com", "admin")
    database = migrated_cursor.connection.info.dbname
    holder = hold_user_administration_lock(connect_to_test_postgres, database)

    first_thread, _, first_outcome = start_in_thread(deactivate_user, admin_id, second_admin_id)
    second_thread, _, second_outcome = start_in_thread(deactivate_user, second_admin_id, admin_id)

    try:
        wait_until_lock_waiters(migrated_cursor, 2)
    finally:
        holder.commit()
        holder.close()
        first_thread.join()
        second_thread.join()

    succeeded = 0
    losers = []

    for outcome in [first_outcome, second_outcome]:
        if "error" in outcome:
            losers.append(outcome["error"])
        else:
            succeeded += 1

    assert succeeded == 1
    assert len(losers) == 1
    assert isinstance(losers[0], InactiveUserError)
    assert count_active_admins(migrated_cursor) == 1


def test_deactivate_user_races_with_role_demotion_of_other_admin(
    migrated_cursor, connect_to_test_postgres, users_api_database, user_ids
):
    # One admin deactivates the other while the other demotes the first
    admin_id = user_ids["admin"]
    second_admin_id = insert_user(migrated_cursor, "second.admin.test@example.com", "admin")
    database = migrated_cursor.connection.info.dbname
    holder = hold_user_administration_lock(connect_to_test_postgres, database)

    deactivate_thread, _, deactivate_outcome = start_in_thread(
        deactivate_user, admin_id, second_admin_id
    )
    demote_thread, _, demote_outcome = start_in_thread(
        update_user, second_admin_id, admin_id, {"role": "worker"}
    )

    try:
        wait_until_lock_waiters(migrated_cursor, 2)
    finally:
        holder.commit()
        holder.close()
        deactivate_thread.join()
        demote_thread.join()

    succeeded = 0
    losers = []

    for outcome in [deactivate_outcome, demote_outcome]:
        if "error" in outcome:
            losers.append(outcome["error"])
        else:
            succeeded += 1

    # Whichever call runs first, the other one sees its change and fails
    assert succeeded == 1
    assert len(losers) == 1
    assert isinstance(losers[0], (InactiveUserError, AdminRequiredError))
    assert count_active_admins(migrated_cursor) >= 1


def test_concurrent_repeated_deactivation_succeeds_for_both_calls(
    migrated_cursor, connect_to_test_postgres, users_api_database, user_ids
):
    admin_id = user_ids["admin"]
    worker_id = user_ids["worker"]
    database = migrated_cursor.connection.info.dbname
    holder = hold_user_administration_lock(connect_to_test_postgres, database)

    first_thread, _, first_outcome = start_in_thread(deactivate_user, admin_id, worker_id)
    second_thread, _, second_outcome = start_in_thread(deactivate_user, admin_id, worker_id)

    try:
        wait_until_lock_waiters(migrated_cursor, 2)
    finally:
        holder.commit()
        holder.close()
        first_thread.join()
        second_thread.join()

    # The second call finds the account already inactive and still succeeds
    assert first_outcome["result"] is True
    assert second_outcome["result"] is True
    assert read_is_active(migrated_cursor, worker_id) is False


def test_deactivate_user_with_application_account(
    api_client, as_user, app_database, app_users, monkeypatch
):
    # The service runs with the restricted application database role
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))
    monkeypatch.setattr("carelog.services.users.get_postgres_connection", connect_as_app)

    with as_user(app_users["admin"]):
        response = deactivate_request(api_client, app_users["worker"])
        self_response = deactivate_request(api_client, app_users["admin"])

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert read_is_active(cursor, app_users["worker"]) is False

    assert self_response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert read_is_active(cursor, app_users["admin"]) is True

    with as_user(app_users["worker"]):
        forbidden = api_client.get(USERS_URL)

    assert forbidden.status_code == status.HTTP_403_FORBIDDEN
    assert forbidden.json() == {"detail": "Forbidden"}

    # The application account still cannot delete a user
    connection = connect_as_app()
    connection.autocommit = True

    with connection, connection.cursor() as app_cursor:
        assert_postgres_error(
            app_cursor, psycopg.errors.InsufficientPrivilege,
            "DELETE FROM users WHERE id = %s", (app_users["worker"],),
        )

    assert count_users(cursor) == 4
