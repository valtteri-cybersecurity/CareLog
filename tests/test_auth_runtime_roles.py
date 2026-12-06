from datetime import datetime
from secrets import token_bytes, token_hex

import psycopg
import pytest
from psycopg import sql

from carelog.database import postgres_permissions
from carelog.database.repositories.advance_auth_generation import advance_auth_generation
from carelog.database.repositories.auth_statement import AuthStatementError
from carelog.database.repositories.consume_one_time_token import consume_one_time_token
from carelog.database.repositories.delete_expired_auth_records import (
    delete_expired_auth_records,
)
from carelog.database.repositories.insert_account_auth_state import (
    insert_account_auth_state,
)
from carelog.database.repositories.insert_external_identity import (
    insert_external_identity,
)
from carelog.database.repositories.insert_password_credential import (
    insert_password_credential,
)
from carelog.database.repositories.insert_session import insert_session
from carelog.database.repositories.select_external_identity import (
    select_external_identity,
)
from carelog.database.repositories.select_password_credential import (
    select_password_credential,
)
from carelog.database.repositories.select_session import select_session
from tests.postgres_helpers import assert_postgres_error, insert_user


# Least privilege of the runtime database accounts (SEC-13). Each capability
# gets its own disposable login role. The tests run statements as that role,
# so the database itself decides what is allowed.

FUTURE = datetime(2099, 1, 1)
PAST = datetime(2000, 1, 1)
EARLIER = datetime(1999, 1, 1)

AUTH_TABLES = (
    "account_auth_state",
    "password_credentials",
    "external_identities",
    "sessions",
    "one_time_tokens",
    "admin_guard",
)

CAPABILITIES = ("auth", "identity", "auth_maintenance", "mfa", "rate_limit", "rate_limit_maintenance", "mfa_maintenance")


@pytest.fixture
def runtime_roles(migrated_cursor, connect_to_test_postgres):
    # Creates disposable login roles on the test server. Roles are shared by
    # the whole server, so they get random names and are removed after the
    # test, after their privileges are revoked.
    database = migrated_cursor.connection.info.dbname
    assert database.startswith("carelog_test_")

    migrated_cursor.execute("SELECT current_user")
    owner = migrated_cursor.fetchone()[0]

    # autocommit: CREATE ROLE and DROP ROLE cannot run in a transaction
    admin_connection = connect_to_test_postgres(autocommit=True)
    created = []

    def create_role(capability):
        role = f"carelog_test_{capability.replace('_', '')}_{token_hex(6)}"
        password = token_hex(16)

        admin_connection.execute(
            sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                sql.Identifier(role), sql.Literal(password)
            )
        )

        created.append(role)
        postgres_permissions.grant_runtime_permissions(migrated_cursor, role, owner, capability)
        postgres_permissions.check_runtime_permissions(migrated_cursor, role, capability)

        def connect_as_role():
            return connect_to_test_postgres(database=database, user=role, password=password)

        return role, connect_as_role

    yield owner, create_role

    for role in created:
        user = sql.Identifier(role)
        migrated_cursor.execute(
            sql.SQL("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {}").format(user)
        )
        migrated_cursor.execute(
            sql.SQL("REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {}").format(user)
        )
        migrated_cursor.execute(
            sql.SQL("REVOKE ALL ON SCHEMA public FROM {}").format(user)
        )

        admin_connection.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(user))

    admin_connection.close()


def seed_account(cursor):
    # One account with an authorization state, a credential, an identity,
    # a session and a token, all created by the owner of the tables.
    user_id = insert_user(cursor)
    insert_account_auth_state(cursor, user_id)
    insert_password_credential(cursor, user_id, "test-only-hash-1", "legacy")
    insert_external_identity(cursor, user_id, "https://issuer.test.example", "seed-subject", PAST)
    insert_session(cursor, user_id, token_bytes(32), 1, "aal1", FUTURE)
    return user_id


# GRANTS AND CHECKS


@pytest.mark.parametrize("capability", CAPABILITIES)
def test_runtime_role_passes_check_after_grant(runtime_roles, capability):
    owner, create_role = runtime_roles

    # create_role runs grant and check; a failing check would raise here
    create_role(capability)


def test_check_detects_extra_grant_on_runtime_role(migrated_cursor, runtime_roles):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role("auth_maintenance")

    migrated_cursor.execute(
        sql.SQL("GRANT SELECT (token_digest) ON sessions TO {}").format(sql.Identifier(role))
    )

    with pytest.raises(RuntimeError, match="excessive privilege: SELECT on sessions.token_digest"):
        postgres_permissions.check_runtime_permissions(migrated_cursor, role, "auth_maintenance")


def test_check_detects_table_grant_on_runtime_role(migrated_cursor, runtime_roles):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role("mfa")

    migrated_cursor.execute(
        sql.SQL("GRANT SELECT ON admin_guard TO {}").format(sql.Identifier(role))
    )

    with pytest.raises(RuntimeError, match="excessive privilege: SELECT on admin_guard"):
        postgres_permissions.check_runtime_permissions(migrated_cursor, role, "mfa")


def test_check_detects_grant_option_on_runtime_role(migrated_cursor, runtime_roles):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role("identity")

    # A grant option on a column the role may already read. The table
    # privileges are correct, so only the grant option check can fail.
    migrated_cursor.execute(
        sql.SQL("GRANT SELECT (id) ON external_identities TO {} WITH GRANT OPTION").format(
            sql.Identifier(role)
        )
    )

    with pytest.raises(RuntimeError, match="grant options"):
        postgres_permissions.check_runtime_permissions(migrated_cursor, role, "identity")


def test_check_detects_ddl_right_of_runtime_role(migrated_cursor, runtime_roles):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role("auth")

    migrated_cursor.execute(
        sql.SQL("GRANT CREATE ON SCHEMA public TO {}").format(sql.Identifier(role))
    )

    with pytest.raises(RuntimeError, match="can create database objects"):
        postgres_permissions.check_runtime_permissions(migrated_cursor, role, "auth")


# Privileges that a role from a v017 environment could still hold. The v017
# runtime roles could update and delete the rows that v018 makes append-only.
APPEND_ONLY_TABLES = (
    "account_auth_state",
    "sessions",
    "session_revocations",
    "one_time_tokens",
    "one_time_token_consumptions",
)


def count_forbidden_privileges(cursor, role, capability):
    # Counts UPDATE and DELETE privileges of the role on the append-only
    # tables, at table level and on any single column. A DELETE that the
    # capability is approved for (expiry cleanup) is not counted.
    approved = postgres_permissions.RUNTIME_CAPABILITIES[capability]
    count = 0
    for table in APPEND_ONLY_TABLES:
        cursor.execute(
            "SELECT has_table_privilege(%s, %s, 'UPDATE'), "
            "has_table_privilege(%s, %s, 'DELETE')",
            (role, table, role, table),
        )
        row = cursor.fetchone()
        if row[0]:
            count += 1
        table_approved = approved.get(table, {})
        if row[1] and "DELETE" not in table_approved:
            count += 1

        cursor.execute(
            "SELECT count(*) FROM information_schema.column_privileges "
            "WHERE grantee = %s AND table_name = %s AND privilege_type = 'UPDATE'",
            (role, table),
        )
        count += cursor.fetchone()[0]
    return count


@pytest.mark.parametrize("capability", CAPABILITIES)
def test_grant_removes_update_and_delete_left_from_an_older_environment(
    migrated_cursor, runtime_roles, capability
):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role(capability)
    user = sql.Identifier(role)

    # Simulate a role of a v017 environment that was upgraded to v018
    for table in APPEND_ONLY_TABLES:
        migrated_cursor.execute(
            sql.SQL("GRANT UPDATE, DELETE ON TABLE {} TO {}").format(sql.Identifier(table), user)
        )
    assert count_forbidden_privileges(migrated_cursor, role, capability) > 0

    # The check refuses the leftover privileges
    with pytest.raises(RuntimeError, match="excessive privilege"):
        postgres_permissions.check_runtime_permissions(migrated_cursor, role, capability)

    # The approved grant process removes them, and the check then passes
    postgres_permissions.grant_runtime_permissions(migrated_cursor, role, owner, capability)
    postgres_permissions.check_runtime_permissions(migrated_cursor, role, capability)
    assert count_forbidden_privileges(migrated_cursor, role, capability) == 0


def test_runtime_roles_never_hold_update_or_delete_on_append_only_tables(
    migrated_cursor, runtime_roles
):
    owner, create_role = runtime_roles

    for capability in CAPABILITIES:
        role, connect_as_role = create_role(capability)
        assert count_forbidden_privileges(migrated_cursor, role, capability) == 0


# AUTH ROLE


def test_auth_role_can_run_its_statements(migrated_cursor, runtime_roles):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role("auth")
    user_id = seed_account(migrated_cursor)
    digest = token_bytes(32)

    connection = connect_as_role()
    connection.autocommit = True

    with connection, connection.cursor() as cursor:
        assert insert_session(cursor, user_id, digest, 1, "aal2", FUTURE) > 0
        assert select_session(cursor, digest)["user_id"] == user_id
        assert select_password_credential(cursor, user_id)["verifier_format"] == "legacy"
        assert advance_auth_generation(cursor, user_id, 1) == 2

        token_digest = token_bytes(32)
        cursor.execute(
            "INSERT INTO one_time_tokens (user_id, purpose, token_digest, expires_at) "
            "VALUES (%s, 'activation', %s, %s)",
            (user_id, token_digest, FUTURE),
        )
        assert consume_one_time_token(cursor, "activation", token_digest) == user_id


def test_auth_role_cannot_touch_external_identities(migrated_cursor, runtime_roles):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role("auth")
    user_id = seed_account(migrated_cursor)

    connection = connect_as_role()
    connection.autocommit = True

    with connection, connection.cursor() as cursor:
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege,
            "SELECT * FROM external_identities",
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege,
            "DELETE FROM external_identities",
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege,
            "UPDATE external_identities SET state = 'disabled'",
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege,
            "INSERT INTO external_identities (user_id, issuer, subject, verified_at) "
            "VALUES (%s, 'https://issuer.test.example', 'new', %s)",
            (user_id, FUTURE),
        )

    migrated_cursor.execute("SELECT COUNT(*) FROM external_identities")
    assert migrated_cursor.fetchone()[0] == 1


def test_auth_role_cannot_read_user_profile_columns(migrated_cursor, runtime_roles):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role("auth")
    seed_account(migrated_cursor)

    connection = connect_as_role()
    connection.autocommit = True

    with connection, connection.cursor() as cursor:
        assert_postgres_error(cursor, psycopg.errors.InsufficientPrivilege, "SELECT email FROM users")
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege, "SELECT display_name FROM users"
        )
        assert_postgres_error(cursor, psycopg.errors.InsufficientPrivilege, "CREATE TABLE extra (id INT)")
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege, "ALTER TABLE sessions ADD COLUMN x INT"
        )


# IDENTITY ROLE


def test_identity_role_can_run_its_statements(migrated_cursor, runtime_roles):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role("identity")
    user_id = seed_account(migrated_cursor)

    connection = connect_as_role()
    connection.autocommit = True

    with connection, connection.cursor() as cursor:
        assert insert_external_identity(
            cursor, user_id, "https://issuer.test.example", "identity-role", PAST
        ) > 0
        assert select_external_identity(
            cursor, "https://issuer.test.example", "identity-role"
        )["user_id"] == user_id

        # v018: identity may read the generation but not append one. Only
        # the auth capability advances it.
        with pytest.raises(AuthStatementError) as error:
            advance_auth_generation(cursor, user_id, 1)

        assert error.value.sqlstate == psycopg.errors.InsufficientPrivilege.sqlstate


def test_identity_role_cannot_read_credentials_sessions_or_tokens(migrated_cursor, runtime_roles):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role("identity")
    seed_account(migrated_cursor)

    connection = connect_as_role()
    connection.autocommit = True

    with connection, connection.cursor() as cursor:
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege, "SELECT verifier FROM password_credentials"
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege, "SELECT token_digest FROM sessions"
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege, "SELECT token_digest FROM one_time_tokens"
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege, "DELETE FROM sessions"
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege, "SELECT email FROM users"
        )


# AUTH MAINTENANCE ROLE


def test_auth_maintenance_role_removes_expired_rows(migrated_cursor, runtime_roles):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role("auth_maintenance")
    user_id = insert_user(migrated_cursor)
    migrated_cursor.execute(
        "INSERT INTO sessions (user_id, token_digest, auth_generation, assurance_level, "
        "created_at, expires_at) VALUES (%s, %s, 1, 'aal1', %s, %s)",
        (user_id, token_bytes(32), EARLIER, PAST),
    )

    connection = connect_as_role()
    connection.autocommit = True

    with connection, connection.cursor() as cursor:
        deleted = delete_expired_auth_records(cursor)
        cursor.execute("SELECT id, expires_at FROM sessions")
        remaining = cursor.fetchall()

    assert deleted == {"sessions": 1, "one_time_tokens": 0}
    assert remaining == []


def test_auth_maintenance_role_cannot_read_digests_or_write(migrated_cursor, runtime_roles):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role("auth_maintenance")
    user_id = seed_account(migrated_cursor)

    connection = connect_as_role()
    connection.autocommit = True

    with connection, connection.cursor() as cursor:
        # Only id and expires_at are readable
        cursor.execute("SELECT id, expires_at FROM sessions")
        assert len(cursor.fetchall()) == 1

        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege, "SELECT token_digest FROM sessions"
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege, "SELECT user_id FROM sessions"
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege, "SELECT token_digest FROM one_time_tokens"
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege,
            "UPDATE sessions SET expires_at = CURRENT_TIMESTAMP",
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege,
            "INSERT INTO sessions (user_id, token_digest, auth_generation, assurance_level, "
            "expires_at) VALUES (%s, %s, 1, 'aal1', %s)",
            (user_id, token_bytes(32), FUTURE),
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege,
            "SELECT verifier FROM password_credentials",
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege, "SELECT email FROM users"
        )

    migrated_cursor.execute("SELECT COUNT(*) FROM sessions")
    assert migrated_cursor.fetchone()[0] == 1


# MFA ROLE (no table access before SEC-24)


@pytest.mark.parametrize("table", AUTH_TABLES)
def test_mfa_role_has_no_access_to_any_auth_table(migrated_cursor, runtime_roles, table):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role("mfa")
    seed_account(migrated_cursor)

    connection = connect_as_role()
    connection.autocommit = True

    with connection, connection.cursor() as cursor:
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege, "SELECT * FROM " + table
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege, "DELETE FROM " + table
        )


def test_mfa_role_cannot_read_user_profile(migrated_cursor, runtime_roles):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role("mfa")

    connection = connect_as_role()
    connection.autocommit = True

    with connection, connection.cursor() as cursor:
        assert_postgres_error(cursor, psycopg.errors.InsufficientPrivilege, "SELECT id FROM users")
