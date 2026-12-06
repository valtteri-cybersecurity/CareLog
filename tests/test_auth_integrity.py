"""Integrity of the authentication records (SEC-14, migration v018).

The generation of an account is an append-only ledger, and a revoked
session or a consumed token is a marker row that no runtime account can
remove. These tests run the statements as the real runtime roles, so the
database itself decides what is allowed. Every test uses its own temporary
test database, and every temporary role is dropped at the end.
"""

import threading
from datetime import datetime
from secrets import token_bytes

import psycopg
import pytest
from psycopg import sql

from carelog.database import postgres_permissions
from carelog.database.repositories.advance_auth_generation import advance_auth_generation
from carelog.database.repositories.auth_statement import AuthStatementError
from carelog.database.repositories.bump_auth_generation import bump_auth_generation
from carelog.database.repositories.consume_one_time_token import consume_one_time_token
from carelog.database.repositories.delete_expired_auth_records import (
    delete_expired_auth_records,
)
from carelog.database.repositories.insert_account_auth_state import (
    insert_account_auth_state,
)
from carelog.database.repositories.insert_one_time_token import insert_one_time_token
from carelog.database.repositories.insert_password_credential import (
    insert_password_credential,
)
from carelog.database.repositories.insert_session import insert_session
from carelog.database.repositories.revoke_session import revoke_session
from carelog.database.repositories.select_account_auth_state import (
    select_account_auth_state,
)
from carelog.database.repositories.select_session import select_session
from carelog.services import users as users_service
from carelog.services.exceptions import DuplicateEmailError
from carelog.services.users import add_user, deactivate_user, update_user
from tests.postgres_helpers import assert_postgres_error, insert_user
from tests.test_auth_runtime_roles import runtime_roles
from tests.test_postgres_permissions import app_database, app_users, get_table_owner


FUTURE = datetime(2099, 1, 1)
PAST = datetime(2000, 1, 1)
EARLIER = datetime(1999, 1, 1)

CAPABILITIES = ("auth", "identity", "auth_maintenance", "mfa", "rate_limit", "rate_limit_maintenance", "mfa_maintenance")
THREAD_COUNT = 8
ARGON2ID_VERIFIER = "$argon2id$v=19$m=19456,t=2,p=1$" + "A" * 22 + "$" + "A" * 43


# HELPERS


def make_user_with_state(cursor, email):
    # A user with its generation 1 ledger row, as the application creates it
    user_id = insert_user(cursor, email)
    insert_account_auth_state(cursor, user_id)
    return user_id


def advance_generation_to(cursor, user_id, target):
    # Moves the ledger forward one generation at a time, through the repository
    generation = select_account_auth_state(cursor, user_id)["auth_generation"]

    while generation < target:
        generation = advance_auth_generation(cursor, user_id, generation)

    return generation


def count_rows(cursor, query, values=()):
    cursor.execute(query, values)
    return cursor.fetchone()[0]


def fetch_column(cursor, query, values=()):
    cursor.execute(query, values)

    values_found = []

    for row in cursor.fetchall():
        values_found.append(row[0])

    return values_found


def assert_runtime_check_fails(cursor, role, capability, message):
    # The check must fail, and the message must name the excess privilege
    with pytest.raises(RuntimeError) as error:
        postgres_permissions.check_runtime_permissions(cursor, role, capability)

    assert message in str(error.value)


def run_in_threads(database, connect_to_test_postgres, worker_count, work):
    # Runs work(connection, index) in one thread per index. Each thread has
    # its own connection with autocommit off. The barrier makes every call
    # start at the same moment. A repository error is an outcome of the
    # call, recorded as ("error", sqlstate); any other exception is kept in
    # unexpected, so the test can fail on it.
    barrier = threading.Barrier(worker_count, timeout=10)
    outcomes = [None] * worker_count
    unexpected = [None] * worker_count

    def run(index):
        connection = connect_to_test_postgres(database=database, autocommit=False)

        try:
            barrier.wait()

            try:
                outcomes[index] = work(connection, index)
                connection.commit()

            except AuthStatementError as error:
                connection.rollback()
                outcomes[index] = ("error", error.sqlstate)

            except psycopg.Error as error:
                connection.rollback()
                outcomes[index] = ("error", error.sqlstate)

        except Exception as error:
            unexpected[index] = error

        finally:
            connection.close()

    threads = []

    for index in range(worker_count):
        thread = threading.Thread(target=run, args=(index,))
        threads.append(thread)
        thread.start()

    for thread in threads:
        thread.join(timeout=30)

    return outcomes, unexpected


def assert_no_unexpected_errors(unexpected):
    for error in unexpected:
        assert error is None


def is_error_outcome(outcome):
    return isinstance(outcome, tuple) and outcome[0] == "error"


def use_app_account(monkeypatch, connect_as_app):
    # The users service runs with the application account
    monkeypatch.setattr("carelog.services.users.get_postgres_connection", connect_as_app)


def seed_states(cursor, user_ids):
    # Gives every test user its generation 1 ledger row
    for user_id in user_ids:
        insert_account_auth_state(cursor, user_id)


def get_user_role(cursor, user_id):
    cursor.execute("SELECT role, is_active FROM users WHERE id = %s", (user_id,))
    return cursor.fetchone()


def get_generation(cursor, user_id):
    return select_account_auth_state(cursor, user_id)["auth_generation"]


# 1. GENERATION CANNOT DECREASE OR BE REWRITTEN


@pytest.mark.parametrize("capability", ["auth", "identity"])
def test_runtime_role_cannot_update_or_delete_generation_ledger(
    migrated_cursor, runtime_roles, capability
):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role(capability)
    user_id = make_user_with_state(migrated_cursor, "ledger.runtime.test@example.com")
    advance_generation_to(migrated_cursor, user_id, 3)

    connection = connect_as_role()
    connection.autocommit = True

    with connection, connection.cursor() as cursor:
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege,
            "UPDATE account_auth_state SET auth_generation = 1 WHERE user_id = %s",
            (user_id,),
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege,
            "DELETE FROM account_auth_state WHERE user_id = %s",
            (user_id,),
        )

    assert get_generation(migrated_cursor, user_id) == 3
    assert count_rows(
        migrated_cursor,
        "SELECT COUNT(*) FROM account_auth_state WHERE user_id = %s",
        (user_id,),
    ) == 3


def test_duplicate_generation_row_is_rejected(migrated_cursor):
    user_id = make_user_with_state(migrated_cursor, "duplicate.generation.test@example.com")
    advance_generation_to(migrated_cursor, user_id, 2)

    assert_postgres_error(
        migrated_cursor,
        psycopg.errors.UniqueViolation,
        "INSERT INTO account_auth_state (user_id, auth_generation) VALUES (%s, 2)",
        (user_id,),
    )
    assert get_generation(migrated_cursor, user_id) == 2


def test_lower_generation_insert_never_changes_current_generation(migrated_cursor):
    user_id = make_user_with_state(migrated_cursor, "lower.generation.test@example.com")
    advance_generation_to(migrated_cursor, user_id, 3)

    # Generations 1 and 2 exist already, so a lower row can only collide
    for generation in (1, 2):
        assert_postgres_error(
            migrated_cursor,
            psycopg.errors.UniqueViolation,
            "INSERT INTO account_auth_state (user_id, auth_generation) VALUES (%s, %s)",
            (user_id, generation),
        )

    assert get_generation(migrated_cursor, user_id) == 3


def test_app_account_cannot_update_or_delete_ledger(app_database, app_users):
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))
    user_id = make_user_with_state(cursor, "ledger.app.test@example.com")

    connection = connect_as_app()
    connection.autocommit = True

    with connection, connection.cursor() as app_cursor:
        assert_postgres_error(
            app_cursor, psycopg.errors.InsufficientPrivilege,
            "UPDATE account_auth_state SET auth_generation = 1 WHERE user_id = %s",
            (user_id,),
        )
        assert_postgres_error(
            app_cursor, psycopg.errors.InsufficientPrivilege,
            "DELETE FROM account_auth_state WHERE user_id = %s",
            (user_id,),
        )

        # Only the two allowed columns can be read
        assert_postgres_error(
            app_cursor, psycopg.errors.InsufficientPrivilege,
            "SELECT created_at FROM account_auth_state WHERE user_id = %s",
            (user_id,),
        )
        assert_postgres_error(
            app_cursor, psycopg.errors.InsufficientPrivilege,
            "SELECT id FROM account_auth_state WHERE user_id = %s",
            (user_id,),
        )
        assert_postgres_error(
            app_cursor, psycopg.errors.InsufficientPrivilege,
            "SELECT updated_at FROM account_auth_state WHERE user_id = %s",
            (user_id,),
        )

        app_cursor.execute(
            "SELECT user_id, auth_generation FROM account_auth_state WHERE user_id = %s",
            (user_id,),
        )
        assert app_cursor.fetchone() == (user_id, 1)


# 2. A REVOKED SESSION OR A CONSUMED TOKEN CANNOT BE UN-DONE


def test_auth_role_cannot_update_sessions_or_tokens(migrated_cursor, runtime_roles):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role("auth")
    user_id = make_user_with_state(migrated_cursor, "update.sessions.test@example.com")
    insert_session(migrated_cursor, user_id, token_bytes(32), 1, "aal1", FUTURE)
    insert_one_time_token(migrated_cursor, user_id, "activation", token_bytes(32), FUTURE)

    connection = connect_as_role()
    connection.autocommit = True

    with connection, connection.cursor() as cursor:
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege,
            "UPDATE sessions SET expires_at = CURRENT_TIMESTAMP",
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege,
            "UPDATE sessions SET assurance_level = 'aal2'",
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege,
            "UPDATE one_time_tokens SET expires_at = CURRENT_TIMESTAMP",
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege,
            "UPDATE one_time_tokens SET purpose = 'password-reset'",
        )


def test_auth_role_cannot_update_or_delete_markers(migrated_cursor, runtime_roles):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role("auth")
    user_id = make_user_with_state(migrated_cursor, "markers.auth.test@example.com")
    session_id = insert_session(migrated_cursor, user_id, token_bytes(32), 1, "aal1", FUTURE)
    revoke_session(migrated_cursor, session_id)
    token_digest = token_bytes(32)
    insert_one_time_token(migrated_cursor, user_id, "activation", token_digest, FUTURE)
    token_id = fetch_column(
        migrated_cursor,
        "SELECT id FROM one_time_tokens WHERE token_digest = %s",
        (token_digest,),
    )[0]
    consume_one_time_token(migrated_cursor, "activation", token_digest)

    connection = connect_as_role()
    connection.autocommit = True

    with connection, connection.cursor() as cursor:
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege,
            "UPDATE session_revocations SET revoked_at = CURRENT_TIMESTAMP",
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege,
            "DELETE FROM session_revocations",
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege,
            "UPDATE one_time_token_consumptions SET consumed_at = CURRENT_TIMESTAMP",
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege,
            "DELETE FROM one_time_token_consumptions",
        )

    assert count_rows(migrated_cursor, "SELECT COUNT(*) FROM session_revocations") == 1
    assert count_rows(
        migrated_cursor,
        "SELECT COUNT(*) FROM one_time_token_consumptions WHERE token_id = %s",
        (token_id,),
    ) == 1


def test_auth_role_can_add_markers_once(migrated_cursor, runtime_roles):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role("auth")
    user_id = make_user_with_state(migrated_cursor, "markers.add.test@example.com")
    session_id = insert_session(migrated_cursor, user_id, token_bytes(32), 1, "aal1", FUTURE)

    connection = connect_as_role()
    connection.autocommit = True

    with connection, connection.cursor() as cursor:
        assert revoke_session(cursor, session_id) is True
        assert revoke_session(cursor, session_id) is False

    assert count_rows(migrated_cursor, "SELECT COUNT(*) FROM session_revocations") == 1


@pytest.mark.parametrize("table", ["session_revocations", "one_time_token_consumptions"])
def test_identity_role_has_no_access_to_markers(migrated_cursor, runtime_roles, table):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role("identity")

    connection = connect_as_role()
    connection.autocommit = True

    with connection, connection.cursor() as cursor:
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege, "SELECT * FROM " + table
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege, "DELETE FROM " + table
        )


@pytest.mark.parametrize("table", ["session_revocations", "one_time_token_consumptions"])
def test_app_account_has_no_access_to_markers(app_database, app_users, table):
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))

    connection = connect_as_app()
    connection.autocommit = True

    with connection, connection.cursor() as app_cursor:
        assert_postgres_error(
            app_cursor, psycopg.errors.InsufficientPrivilege, "SELECT * FROM " + table
        )
        assert_postgres_error(
            app_cursor, psycopg.errors.InsufficientPrivilege, "DELETE FROM " + table
        )


def test_second_revocation_marker_is_rejected(migrated_cursor):
    user_id = make_user_with_state(migrated_cursor, "second.revocation.test@example.com")
    session_id = insert_session(migrated_cursor, user_id, token_bytes(32), 1, "aal1", FUTURE)
    assert revoke_session(migrated_cursor, session_id) is True

    assert_postgres_error(
        migrated_cursor,
        psycopg.errors.UniqueViolation,
        "INSERT INTO session_revocations (session_id) VALUES (%s)",
        (session_id,),
    )
    assert count_rows(migrated_cursor, "SELECT COUNT(*) FROM session_revocations") == 1


def test_second_consumption_marker_is_rejected(migrated_cursor):
    user_id = make_user_with_state(migrated_cursor, "second.consumption.test@example.com")
    digest = token_bytes(32)
    insert_one_time_token(migrated_cursor, user_id, "activation", digest, FUTURE)
    assert consume_one_time_token(migrated_cursor, "activation", digest) == user_id
    token_id = fetch_column(
        migrated_cursor, "SELECT id FROM one_time_tokens WHERE token_digest = %s", (digest,)
    )[0]

    assert_postgres_error(
        migrated_cursor,
        psycopg.errors.UniqueViolation,
        "INSERT INTO one_time_token_consumptions (token_id) VALUES (%s)",
        (token_id,),
    )
    assert count_rows(migrated_cursor, "SELECT COUNT(*) FROM one_time_token_consumptions") == 1


def test_markers_must_reference_existing_rows(migrated_cursor):
    assert_postgres_error(
        migrated_cursor,
        psycopg.errors.ForeignKeyViolation,
        "INSERT INTO session_revocations (session_id) VALUES (999999)",
    )
    assert_postgres_error(
        migrated_cursor,
        psycopg.errors.ForeignKeyViolation,
        "INSERT INTO one_time_token_consumptions (token_id) VALUES (999999)",
    )
    assert count_rows(migrated_cursor, "SELECT COUNT(*) FROM session_revocations") == 0
    assert count_rows(migrated_cursor, "SELECT COUNT(*) FROM one_time_token_consumptions") == 0


def test_expired_session_cleanup_removes_only_its_own_marker(migrated_cursor, runtime_roles):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role("auth_maintenance")
    user_id = make_user_with_state(migrated_cursor, "cleanup.markers.test@example.com")

    # An expired session and a live session, both revoked
    migrated_cursor.execute(
        "INSERT INTO sessions (user_id, token_digest, auth_generation, assurance_level, "
        "created_at, expires_at) VALUES (%s, %s, 1, 'aal1', %s, %s) RETURNING id",
        (user_id, token_bytes(32), EARLIER, PAST),
    )
    expired_session_id = migrated_cursor.fetchone()[0]
    live_session_id = insert_session(migrated_cursor, user_id, token_bytes(32), 1, "aal1", FUTURE)
    revoke_session(migrated_cursor, expired_session_id)
    revoke_session(migrated_cursor, live_session_id)

    connection = connect_as_role()
    connection.autocommit = True

    with connection, connection.cursor() as cursor:
        deleted = delete_expired_auth_records(cursor)

    assert deleted == {"sessions": 1, "one_time_tokens": 0}

    # The marker of the removed session went with it; the other stays
    remaining = fetch_column(
        migrated_cursor, "SELECT session_id FROM session_revocations ORDER BY session_id"
    )
    assert remaining == [live_session_id]


# 3. insert_session BINDS THE CURRENT GENERATION


def test_insert_session_binds_current_generation(migrated_cursor):
    user_id = make_user_with_state(migrated_cursor, "bind.current.test@example.com")
    digest = token_bytes(32)

    session_id = insert_session(migrated_cursor, user_id, digest, 1, "aal2", FUTURE)

    assert session_id is not None
    stored = fetch_column(
        migrated_cursor, "SELECT auth_generation FROM sessions WHERE id = %s", (session_id,)
    )
    assert stored == [get_generation(migrated_cursor, user_id)] == [1]


def test_insert_session_refuses_stale_expected_generation(migrated_cursor):
    user_id = make_user_with_state(migrated_cursor, "bind.stale.test@example.com")

    assert insert_session(migrated_cursor, user_id, token_bytes(32), 2, "aal1", FUTURE) is None
    assert count_rows(
        migrated_cursor, "SELECT COUNT(*) FROM sessions WHERE user_id = %s", (user_id,)
    ) == 0


def test_insert_session_refuses_user_without_ledger(migrated_cursor):
    user_id = insert_user(migrated_cursor, "bind.noledger.test@example.com")

    assert insert_session(migrated_cursor, user_id, token_bytes(32), 1, "aal1", FUTURE) is None
    assert count_rows(
        migrated_cursor, "SELECT COUNT(*) FROM sessions WHERE user_id = %s", (user_id,)
    ) == 0


def test_insert_session_after_advance_uses_new_generation(migrated_cursor):
    user_id = make_user_with_state(migrated_cursor, "bind.advance.test@example.com")
    assert advance_auth_generation(migrated_cursor, user_id, 1) == 2

    # A session that still expects generation 1 is refused
    assert insert_session(migrated_cursor, user_id, token_bytes(32), 1, "aal1", FUTURE) is None

    # The new generation is stored, as the ledger gives it
    digest = token_bytes(32)
    session_id = insert_session(migrated_cursor, user_id, digest, 2, "aal1", FUTURE)

    assert session_id is not None
    assert select_session(migrated_cursor, digest)["auth_generation"] == 2


def test_select_session_reports_revocation_time_and_no_digest(migrated_cursor):
    user_id = make_user_with_state(migrated_cursor, "bind.revoked.test@example.com")
    digest = token_bytes(32)
    session_id = insert_session(migrated_cursor, user_id, digest, 1, "aal1", FUTURE)

    before = select_session(migrated_cursor, digest)
    revoke_session(migrated_cursor, session_id)
    after = select_session(migrated_cursor, digest)

    assert before["revoked_at"] is None
    assert isinstance(after["revoked_at"], datetime)

    for value in after.values():
        assert not isinstance(value, bytes)
        assert value != digest


# 4. CONCURRENCY WITH REAL SEPARATE CONNECTIONS


def test_concurrent_advances_have_exactly_one_winner(migrated_cursor, connect_to_test_postgres):
    user_id = make_user_with_state(migrated_cursor, "race.advance.test@example.com")
    database = migrated_cursor.connection.info.dbname

    def advance(connection, index):
        with connection.cursor() as cursor:
            return advance_auth_generation(cursor, user_id, 1)

    outcomes, unexpected = run_in_threads(
        database, connect_to_test_postgres, THREAD_COUNT, advance
    )

    assert_no_unexpected_errors(unexpected)

    winners = 0
    for outcome in outcomes:
        if outcome == 2:
            winners += 1
        else:
            # A loser gets None, or a unique violation of the ledger
            assert outcome is None or outcome == ("error", "23505")

    assert winners == 1
    assert fetch_column(
        migrated_cursor,
        "SELECT auth_generation FROM account_auth_state WHERE user_id = %s "
        "ORDER BY auth_generation",
        (user_id,),
    ) == [1, 2]


def test_concurrent_consumption_has_exactly_one_winner(migrated_cursor, connect_to_test_postgres):
    user_id = make_user_with_state(migrated_cursor, "race.consume.test@example.com")
    digest = token_bytes(32)
    insert_one_time_token(migrated_cursor, user_id, "activation", digest, FUTURE)
    database = migrated_cursor.connection.info.dbname

    def consume(connection, index):
        with connection.cursor() as cursor:
            return consume_one_time_token(cursor, "activation", digest)

    outcomes, unexpected = run_in_threads(
        database, connect_to_test_postgres, THREAD_COUNT, consume
    )

    assert_no_unexpected_errors(unexpected)

    winners = 0
    for outcome in outcomes:
        if outcome == user_id:
            winners += 1
        else:
            assert outcome is None

    assert winners == 1
    assert count_rows(
        migrated_cursor,
        "SELECT COUNT(*) FROM one_time_token_consumptions AS c "
        "JOIN one_time_tokens AS t ON t.id = c.token_id WHERE t.token_digest = %s",
        (digest,),
    ) == 1


def test_concurrent_revocations_have_exactly_one_winner(migrated_cursor, connect_to_test_postgres):
    user_id = make_user_with_state(migrated_cursor, "race.revoke.test@example.com")
    session_id = insert_session(migrated_cursor, user_id, token_bytes(32), 1, "aal1", FUTURE)
    database = migrated_cursor.connection.info.dbname

    def revoke(connection, index):
        with connection.cursor() as cursor:
            return revoke_session(cursor, session_id)

    outcomes, unexpected = run_in_threads(
        database, connect_to_test_postgres, THREAD_COUNT, revoke
    )

    assert_no_unexpected_errors(unexpected)

    winners = 0
    for outcome in outcomes:
        if outcome is True:
            winners += 1
        else:
            assert outcome is False

    assert winners == 1
    assert count_rows(migrated_cursor, "SELECT COUNT(*) FROM session_revocations") == 1


def test_concurrent_bumps_never_duplicate_a_generation(migrated_cursor, connect_to_test_postgres):
    user_id = make_user_with_state(migrated_cursor, "race.bump.test@example.com")
    database = migrated_cursor.connection.info.dbname

    def bump(connection, index):
        with connection.cursor() as cursor:
            return bump_auth_generation(cursor, user_id)

    outcomes, unexpected = run_in_threads(database, connect_to_test_postgres, 4, bump)

    assert_no_unexpected_errors(unexpected)

    # A call either returns its new generation or fails on the unique key
    successes = []
    for outcome in outcomes:
        if is_error_outcome(outcome):
            assert outcome == ("error", "23505")
        else:
            successes.append(outcome)

    assert len(set(successes)) == len(successes)

    generations = fetch_column(
        migrated_cursor,
        "SELECT auth_generation FROM account_auth_state WHERE user_id = %s "
        "ORDER BY auth_generation",
        (user_id,),
    )
    assert generations == list(range(1, 2 + len(successes)))
    assert get_generation(migrated_cursor, user_id) == 1 + len(successes)


def test_session_insert_racing_advance_never_exceeds_ledger(
    migrated_cursor, connect_to_test_postgres
):
    user_id = make_user_with_state(migrated_cursor, "race.session.test@example.com")
    digest = token_bytes(32)
    database = migrated_cursor.connection.info.dbname

    def insert_then_advance(connection, index):
        with connection.cursor() as cursor:
            if index == 0:
                return insert_session(cursor, user_id, digest, 1, "aal1", FUTURE)
            return advance_auth_generation(cursor, user_id, 1)

    outcomes, unexpected = run_in_threads(database, connect_to_test_postgres, 2, insert_then_advance)

    assert_no_unexpected_errors(unexpected)
    assert not is_error_outcome(outcomes[0])
    assert not is_error_outcome(outcomes[1])

    stored = fetch_column(
        migrated_cursor,
        "SELECT auth_generation FROM sessions WHERE token_digest = %s",
        (digest,),
    )
    ledger_max = get_generation(migrated_cursor, user_id)

    if outcomes[0] is None:
        assert stored == []
    else:
        assert stored == [1]

    for generation in stored:
        assert generation <= ledger_max


# 5. CHECK OF THE ARGON2ID VERIFIER FORMAT AND ITS ERRORS


@pytest.mark.parametrize(
    ("verifier", "verifier_format", "accepted"),
    [
        ("test-only-hash", "argon2id", False),
        ("$argon2i$v=19$m=19456,t=2,p=1$" + "A" * 22 + "$" + "A" * 43, "argon2id", False),
        (ARGON2ID_VERIFIER, "argon2id", True),
        ("test-only-legacy-value", "legacy", True),
        ("$argon2id$ legacy text", "legacy", True),
    ],
)
def test_argon2id_check_requires_argon2id_prefix(
    migrated_cursor, verifier, verifier_format, accepted
):
    user_id = insert_user(migrated_cursor, "check.argon2.test@example.com")

    if accepted:
        insert_password_credential(migrated_cursor, user_id, verifier, verifier_format)
        assert select_credential_format(migrated_cursor, user_id) == verifier_format
    else:
        with pytest.raises(AuthStatementError) as error:
            insert_password_credential(migrated_cursor, user_id, verifier, verifier_format)

        assert error.value.sqlstate == psycopg.errors.CheckViolation.sqlstate
        assert count_rows(migrated_cursor, "SELECT COUNT(*) FROM password_credentials") == 0


def select_credential_format(cursor, user_id):
    cursor.execute(
        "SELECT verifier_format FROM password_credentials WHERE user_id = %s", (user_id,)
    )
    return cursor.fetchone()[0]


def test_rejected_verifier_error_shows_no_verifier(migrated_cursor):
    user_id = insert_user(migrated_cursor, "check.leak.test@example.com")
    marker = "SECRET-MARKER-PASSWORD"

    with pytest.raises(AuthStatementError) as error:
        insert_password_credential(migrated_cursor, user_id, marker, "argon2id")

    text = str(error.value) + repr(error.value)
    assert marker not in text
    assert error.value.__context__ is None
    assert error.value.__cause__ is None


# 6. USERS SERVICE WITH THE APPLICATION ACCOUNT


def test_add_user_creates_exactly_one_generation_one_row(app_database, app_users, monkeypatch):
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))
    use_app_account(monkeypatch, connect_as_app)

    new_user_id = add_user(
        app_users["admin"], "created.integrity.test@example.com", "Created User", "worker"
    )

    rows = fetch_column(
        cursor,
        "SELECT auth_generation FROM account_auth_state WHERE user_id = %s",
        (new_user_id,),
    )
    assert rows == [1]


def test_failed_add_user_leaves_no_orphan_ledger_row(app_database, app_users, monkeypatch):
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))
    use_app_account(monkeypatch, connect_as_app)
    users_before = count_rows(cursor, "SELECT COUNT(*) FROM users")
    states_before = count_rows(cursor, "SELECT COUNT(*) FROM account_auth_state")

    with pytest.raises(DuplicateEmailError):
        add_user(app_users["admin"], "admin.test@example.com", "Duplicate User", "worker")

    assert count_rows(cursor, "SELECT COUNT(*) FROM users") == users_before
    assert count_rows(cursor, "SELECT COUNT(*) FROM account_auth_state") == states_before


def test_role_change_bumps_generation_by_exactly_one(app_database, app_users, monkeypatch):
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))
    seed_states(cursor, app_users.values())
    use_app_account(monkeypatch, connect_as_app)
    worker_id = app_users["worker"]

    assert update_user(app_users["admin"], worker_id, {"role": "admin"}) is True

    assert get_generation(cursor, worker_id) == 2
    assert count_rows(
        cursor, "SELECT COUNT(*) FROM account_auth_state WHERE user_id = %s", (worker_id,)
    ) == 2


def test_unchanged_role_or_profile_change_does_not_bump(app_database, app_users, monkeypatch):
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))
    seed_states(cursor, app_users.values())
    use_app_account(monkeypatch, connect_as_app)
    worker_id = app_users["worker"]

    assert update_user(app_users["admin"], worker_id, {"role": "worker"}) is True
    assert get_generation(cursor, worker_id) == 1

    assert update_user(
        app_users["admin"],
        worker_id,
        {"display_name": "Renamed Worker", "email": "renamed.worker.test@example.com"},
    ) is True
    assert get_generation(cursor, worker_id) == 1


def test_deactivation_bumps_once_and_repeat_changes_nothing(app_database, app_users, monkeypatch):
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))
    seed_states(cursor, app_users.values())
    use_app_account(monkeypatch, connect_as_app)
    worker_id = app_users["worker"]

    assert deactivate_user(app_users["admin"], worker_id) is True
    assert get_generation(cursor, worker_id) == 2

    assert deactivate_user(app_users["admin"], worker_id) is True
    assert get_generation(cursor, worker_id) == 2


def test_failure_after_role_bump_rolls_back_role_and_generation(
    app_database, app_users, monkeypatch
):
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))
    seed_states(cursor, app_users.values())
    use_app_account(monkeypatch, connect_as_app)
    worker_id = app_users["worker"]
    real_bump = users_service.bump_auth_generation

    def bump_then_fail(bump_cursor, user_id):
        real_bump(bump_cursor, user_id)
        raise RuntimeError("Simulated failure after the generation bump")

    monkeypatch.setattr(users_service, "bump_auth_generation", bump_then_fail)

    with pytest.raises(RuntimeError) as error:
        update_user(app_users["admin"], worker_id, {"role": "admin"})

    assert str(error.value) == "Simulated failure after the generation bump"
    assert get_user_role(cursor, worker_id) == ("worker", True)
    assert get_generation(cursor, worker_id) == 1


def test_failure_after_deactivation_bump_keeps_user_active(
    app_database, app_users, monkeypatch
):
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))
    seed_states(cursor, app_users.values())
    use_app_account(monkeypatch, connect_as_app)
    worker_id = app_users["worker"]
    real_bump = users_service.bump_auth_generation

    def bump_then_fail(bump_cursor, user_id):
        real_bump(bump_cursor, user_id)
        raise RuntimeError("Simulated failure after the generation bump")

    monkeypatch.setattr(users_service, "bump_auth_generation", bump_then_fail)

    with pytest.raises(RuntimeError) as error:
        deactivate_user(app_users["admin"], worker_id)

    assert str(error.value) == "Simulated failure after the generation bump"
    assert get_user_role(cursor, worker_id) == ("worker", True)
    assert get_generation(cursor, worker_id) == 1


def test_session_issued_before_bump_stops_matching(app_database, app_users, monkeypatch):
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))
    seed_states(cursor, app_users.values())
    use_app_account(monkeypatch, connect_as_app)
    worker_id = app_users["worker"]
    old_digest = token_bytes(32)
    insert_session(cursor, worker_id, old_digest, 1, "aal1", FUTURE)

    assert update_user(app_users["admin"], worker_id, {"role": "admin"}) is True

    old_session = select_session(cursor, old_digest)
    assert old_session["auth_generation"] != get_generation(cursor, worker_id)

    new_digest = token_bytes(32)
    assert insert_session(cursor, worker_id, new_digest, 2, "aal1", FUTURE) is not None
    new_session = select_session(cursor, new_digest)
    assert new_session["auth_generation"] == get_generation(cursor, worker_id)


def test_bump_on_user_without_ledger_gives_generation_one(migrated_cursor):
    user_id = insert_user(migrated_cursor, "bump.noledger.test@example.com")

    assert bump_auth_generation(migrated_cursor, user_id) == 1
    assert get_generation(migrated_cursor, user_id) == 1


# 7. PRIVILEGE MATRIX OF THE RUNTIME ROLES AND THE APPLICATION ACCOUNT


@pytest.mark.parametrize("capability", CAPABILITIES)
def test_grants_match_capability_table_exactly(migrated_cursor, runtime_roles, capability):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role(capability)
    privileges_by_table = postgres_permissions.get_runtime_privileges(capability)

    tables = fetch_column(
        migrated_cursor,
        "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename",
    )

    for table in tables:
        allowed = privileges_by_table.get(table, {})
        columns = fetch_column(
            migrated_cursor,
            "SELECT attname FROM pg_attribute "
            "WHERE attrelid = %s::regclass AND attnum > 0 AND NOT attisdropped "
            "ORDER BY attnum",
            (table,),
        )

        for column in columns:
            for privilege in ("SELECT", "INSERT", "UPDATE"):
                expected = column in allowed.get(privilege, ())
                migrated_cursor.execute(
                    "SELECT has_column_privilege(%s, %s, %s, %s)",
                    (role, table, column, privilege),
                )
                assert migrated_cursor.fetchone()[0] == expected, (table, column, privilege)

        for privilege in ("DELETE", "TRUNCATE", "TRIGGER"):
            expected = False
            if privilege == "DELETE":
                expected = allowed.get("DELETE", False)

            migrated_cursor.execute(
                "SELECT has_table_privilege(%s, %s, %s)",
                (role, table, privilege),
            )
            assert migrated_cursor.fetchone()[0] == expected, (table, privilege)


@pytest.mark.parametrize("capability", CAPABILITIES)
def test_no_runtime_role_can_update_ledger_sessions_tokens_or_markers(
    migrated_cursor, runtime_roles, capability
):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role(capability)
    tables = (
        "account_auth_state",
        "sessions",
        "one_time_tokens",
        "session_revocations",
        "one_time_token_consumptions",
    )

    for table in tables:
        migrated_cursor.execute(
            "SELECT has_any_column_privilege(%s, %s, 'UPDATE')", (role, table)
        )
        assert migrated_cursor.fetchone()[0] is False, table


@pytest.mark.parametrize(
    ("grant_sql", "capability", "message"),
    [
        ("GRANT UPDATE ON sessions TO {}", "auth", "excessive privilege: UPDATE on sessions"),
        (
            "GRANT DELETE ON account_auth_state TO {}",
            "auth",
            "excessive privilege: DELETE on account_auth_state",
        ),
        (
            "GRANT DELETE ON session_revocations TO {}",
            "auth",
            "excessive privilege: DELETE on session_revocations",
        ),
    ],
)
def test_runtime_check_rejects_forbidden_grants(
    migrated_cursor, runtime_roles, grant_sql, capability, message
):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role(capability)

    migrated_cursor.execute(sql.SQL(grant_sql).format(sql.Identifier(role)))

    assert_runtime_check_fails(migrated_cursor, role, capability, message)


@pytest.mark.parametrize(
    ("grant_sql", "message"),
    [
        ("GRANT UPDATE ON account_auth_state TO {}", "excessive privilege: UPDATE on account_auth_state"),
        ("GRANT DELETE ON account_auth_state TO {}", "excessive privilege: DELETE on account_auth_state"),
        ("GRANT SELECT ON session_revocations TO {}", "excessive privilege: SELECT on session_revocations"),
        ("GRANT SELECT ON password_credentials TO {}", "excessive privilege: SELECT on password_credentials"),
    ],
)
def test_app_check_rejects_forbidden_grants(app_database, grant_sql, message):
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))
    cursor.execute(sql.SQL(grant_sql).format(sql.Identifier(app_user)))

    with pytest.raises(RuntimeError) as error:
        postgres_permissions.check_app_permissions(cursor, app_user)

    assert message in str(error.value)
    assert "SECRET" not in str(error.value)


def test_app_column_grants_on_ledger_match_allowed_columns(app_database):
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))
    postgres_permissions.check_app_permissions(cursor, app_user)

    expected = {
        ("user_id", "SELECT"): True,
        ("auth_generation", "SELECT"): True,
        ("user_id", "INSERT"): True,
        ("auth_generation", "INSERT"): True,
        ("created_at", "SELECT"): False,
        ("id", "SELECT"): False,
        ("updated_at", "SELECT"): False,
        ("user_id", "UPDATE"): False,
        ("auth_generation", "UPDATE"): False,
    }

    for key, allowed in expected.items():
        column, privilege = key
        cursor.execute(
            "SELECT has_column_privilege(%s, 'account_auth_state', %s, %s)",
            (app_user, column, privilege),
        )
        assert cursor.fetchone()[0] is allowed, key


# 8. SECRETS: THE NEW REPOSITORY ERRORS CARRY NO CHAINED TEXT


def test_duplicate_digest_error_has_no_chained_exception(migrated_cursor):
    user_id = make_user_with_state(migrated_cursor, "secret.digest.test@example.com")
    digest = token_bytes(32)
    insert_session(migrated_cursor, user_id, digest, 1, "aal1", FUTURE)

    with pytest.raises(AuthStatementError) as error:
        insert_session(migrated_cursor, user_id, digest, 1, "aal1", FUTURE)

    assert error.value.sqlstate == psycopg.errors.UniqueViolation.sqlstate
    text = str(error.value) + repr(error.value)
    assert digest.hex() not in text
    assert error.value.__context__ is None
    assert error.value.__cause__ is None


def test_token_purpose_error_has_no_marker_or_chain(migrated_cursor):
    user_id = insert_user(migrated_cursor, "secret.purpose.test@example.com")
    marker = "SECRET-MARKER-PASSWORD"

    with pytest.raises(AuthStatementError) as error:
        insert_one_time_token(migrated_cursor, user_id, marker, token_bytes(32), FUTURE)

    assert error.value.sqlstate == psycopg.errors.CheckViolation.sqlstate
    text = str(error.value) + repr(error.value)
    assert marker not in text
    assert error.value.__context__ is None
    assert error.value.__cause__ is None
