"""Password authentication service on real PostgreSQL (SEC-16).

The service runs with the application account for the account directory step
and with the "auth" runtime role for the authentication snapshot. Every test
uses its own temporary test database and its own disposable login roles.
Argon2id runs for real. All passwords, emails and hashes are synthetic.

Concurrency is made deterministic: a change of the account is committed by a
separate connection inside the first Argon2id verification, which is the
window in which no connection and no row lock is held by the service.
"""

import logging
import threading

import psycopg
import pytest

from carelog.database import postgres_permissions
from carelog.database.repositories.advance_auth_generation import advance_auth_generation
from carelog.database.repositories.auth_statement import AuthStatementError
from carelog.database.repositories.delete_password_credential import (
    delete_password_credential,
)
from carelog.database.repositories.insert_account_auth_state import (
    insert_account_auth_state,
)
from carelog.database.repositories.insert_password_credential import (
    insert_password_credential,
)
from carelog.database.repositories.select_login_account import select_login_account
from carelog.database.repositories.update_password_credential import (
    update_password_credential,
)
from carelog.security import passwords
from carelog.security.passwords import DEFAULT_CONFIG, PasswordHashingConfig, hash_password
from carelog.security import password_authentication as authentication
from carelog.security.password_authentication import (
    EXTERNAL_REJECTED,
    AuthenticationUnavailableError,
    PasswordAuthenticationOutcome,
    authenticate_password,
)
from tests.postgres_helpers import assert_postgres_error, insert_user
from tests.test_auth_runtime_roles import runtime_roles
from tests.test_postgres_permissions import app_database, get_table_owner


PASSWORD = "synthetic sec16 passphrase 1"
WRONG_PASSWORD = "synthetic sec16 passphrase 2"
OTHER_PASSWORD = "synthetic sec16 passphrase 3"
EMAIL = "sec16.user@example.com"
UNKNOWN_EMAIL = "unknown.sec16@example.com"
BROKEN_PASSWORD = "synthetic sec16 broken 1"

CONCURRENT_CHANGES = (
    "generation",
    "deactivated",
    "password_changed",
    "credential_deleted",
    "credential_recreated",
    "deactivated_role_generation",
)

REJECTION_CASES = (
    "wrong_password",
    "unknown_user",
    "inactive_user",
    "no_credential",
    "legacy_real_hash",
    "legacy_text",
    "malformed_argon2id",
    "huge_memory_cost",
    "overlong_verifier",
)

EXPECTED_REASONS = {
    "wrong_password": "mismatch",
    "unknown_user": "unknown_account",
    "inactive_user": "inactive_account",
    "no_credential": "no_credential",
    "legacy_real_hash": "unsupported_format",
    "legacy_text": "unsupported_format",
    "malformed_argon2id": "corrupt_verifier",
    "huge_memory_cost": "corrupt_verifier",
    "overlong_verifier": "corrupt_verifier",
}


@pytest.fixture(scope="module")
def good_hash():
    return hash_password(PASSWORD)


@pytest.fixture(scope="module")
def other_hash():
    return hash_password(OTHER_PASSWORD)


class Environment:
    # The owner cursor (autocommit, owner of the tables), the database name
    # and the connection factories of the two database accounts.
    def __init__(self, cursor, database, connect_to_test_postgres, connect_as_app, auth_role, connect_as_auth):
        self.cursor = cursor
        self.database = database
        self.connect_to_test_postgres = connect_to_test_postgres
        self.connect_as_app = connect_as_app
        self.auth_role = auth_role
        self.connect_as_auth = connect_as_auth


class ConnectionTracker:
    # Wraps a connection factory. Each call must return a NEW connection.
    def __init__(self, connect):
        self.connect = connect
        self.connections = []

    def __call__(self):
        connection = self.connect()
        self.connections.append(connection)
        return connection

    def all_closed(self):
        closed = True
        for connection in self.connections:
            if not connection.closed:
                closed = False
        return closed

    def all_distinct(self):
        distinct = True
        for index in range(len(self.connections)):
            for other in range(index):
                if self.connections[index] is self.connections[other]:
                    distinct = False
        return distinct


@pytest.fixture
def auth_environment(migrated_cursor, connect_to_test_postgres, app_database, runtime_roles):
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))

    owner, create_role = runtime_roles
    auth_role, connect_as_auth = create_role("auth")

    database = cursor.connection.info.dbname
    return Environment(
        cursor,
        database,
        connect_to_test_postgres,
        connect_as_app,
        auth_role,
        connect_as_auth,
    )


def seed_user(cursor, email=EMAIL, is_active=True, role="worker"):
    # An account with its generation 1 ledger row and no password yet
    user_id = insert_user(cursor, email, role, is_active)
    insert_account_auth_state(cursor, user_id)
    return user_id


def seed_user_with_password(cursor, verifier, verifier_format="argon2id", is_active=True):
    user_id = seed_user(cursor, is_active=is_active)
    insert_password_credential(cursor, user_id, verifier, verifier_format)
    return user_id


def ledger_max(cursor, user_id):
    cursor.execute(
        "SELECT MAX(auth_generation) FROM account_auth_state WHERE user_id = %s",
        (user_id,),
    )
    return cursor.fetchone()[0]


def read_state(cursor, user_id):
    # Everything the service compares, read with the owner account
    cursor.execute("SELECT is_active, role FROM users WHERE id = %s", (user_id,))
    user = cursor.fetchone()
    cursor.execute(
        "SELECT id, version, verifier, verifier_format FROM password_credentials WHERE user_id = %s",
        (user_id,),
    )
    credential = cursor.fetchone()
    return (user, ledger_max(cursor, user_id), credential)


def credential_row_id(cursor, user_id):
    cursor.execute("SELECT id FROM password_credentials WHERE user_id = %s", (user_id,))
    return cursor.fetchone()[0]


def broken_auth_connect(env):
    # The "auth" connection with a wrong password: a real connection failure
    def connect():
        return env.connect_to_test_postgres(
            database=env.database,
            user=env.auth_role,
            password=BROKEN_PASSWORD,
        )

    return connect


def authenticate(env, identifier, password, config=DEFAULT_CONFIG):
    return authenticate_password(
        identifier, password, env.connect_as_app, env.connect_as_auth, config
    )


def run_before_verification(monkeypatch, action):
    # Runs action once, inside the first Argon2id verification, and then the
    # real verification. Returns the list of verified hashes.
    calls = []
    original = passwords.verify_secret

    def hooked(encoded, password_bytes, hash_type):
        calls.append(encoded)
        if len(calls) == 1:
            action()
        return original(encoded, password_bytes, hash_type)

    monkeypatch.setattr(passwords, "verify_secret", hooked)
    return calls


def advance_generation(cursor, user_id):
    current = ledger_max(cursor, user_id)
    new_generation = advance_auth_generation(cursor, user_id, current)
    assert new_generation == current + 1


def deactivate(cursor, user_id):
    cursor.execute("UPDATE users SET is_active = false WHERE id = %s", (user_id,))


def apply_change(cursor, user_id, change, other_hash):
    # Committed changes of another request, made with the owner account
    if change == "generation":
        advance_generation(cursor, user_id)
    elif change == "deactivated":
        deactivate(cursor, user_id)
    elif change == "password_changed":
        changed = update_password_credential(cursor, user_id, 1, other_hash, "argon2id")
        assert changed is True
    elif change == "credential_deleted":
        deleted = delete_password_credential(cursor, user_id)
        assert deleted is True
    elif change == "credential_recreated":
        delete_password_credential(cursor, user_id)
        insert_password_credential(cursor, user_id, other_hash, "argon2id")
    elif change == "deactivated_role_generation":
        cursor.execute(
            "UPDATE users SET is_active = false, role = 'admin' WHERE id = %s",
            (user_id,),
        )
        advance_generation(cursor, user_id)


def assert_secret_free(text, secrets):
    for secret in secrets:
        assert secret not in text


def seed_case(env, case, good_hash):
    # Returns (identifier, password, verifier text or None) for a rejection case
    cursor = env.cursor
    identifier = EMAIL
    password = PASSWORD
    verifier = None

    if case == "wrong_password":
        seed_user_with_password(cursor, good_hash)
        password = WRONG_PASSWORD
    elif case == "unknown_user":
        identifier = UNKNOWN_EMAIL
    elif case == "inactive_user":
        seed_user_with_password(cursor, good_hash, is_active=False)
    elif case == "no_credential":
        seed_user(cursor)
    elif case == "legacy_real_hash":
        verifier = good_hash
        seed_user_with_password(cursor, verifier, "legacy")
    elif case == "legacy_text":
        verifier = "legacy-synthetic-verifier-1"
        seed_user_with_password(cursor, verifier, "legacy")
    elif case == "malformed_argon2id":
        verifier = "$argon2id$v=19$m=19456,t=2,p=1$garbage"
        seed_user_with_password(cursor, verifier)
    elif case == "huge_memory_cost":
        verifier = "$argon2id$v=19$m=4194304,t=2,p=1$" + "A" * 22 + "$" + "A" * 43
        seed_user_with_password(cursor, verifier)
    elif case == "overlong_verifier":
        verifier = "$argon2id$" + "A" * 250
        seed_user_with_password(cursor, verifier)

    return identifier, password, verifier


# 1. SUCCESS


def test_correct_password_authenticates_active_user(auth_environment, good_hash):
    env = auth_environment
    user_id = seed_user_with_password(env.cursor, good_hash)
    advance_generation(env.cursor, user_id)

    outcome = authenticate(env, EMAIL, PASSWORD)

    assert outcome.reason == "verified"
    assert outcome.authenticated is True
    assert outcome.external_code == "authenticated"
    assert outcome.result.user_id == user_id
    assert outcome.result.auth_generation == ledger_max(env.cursor, user_id) == 2
    assert outcome.result.credential_version == 1
    assert outcome.result.credential_id == credential_row_id(env.cursor, user_id)
    assert outcome.result.password_verified is True
    assert outcome.result.mfa_required is True
    assert outcome.result.rehash_required is False


@pytest.mark.parametrize(
    "identifier",
    ["sec16.user@example.com", "SEC16.USER@EXAMPLE.COM", "  Sec16.User@Example.com \n"],
)
def test_identifier_matching_ignores_case_and_outer_whitespace(auth_environment, good_hash, identifier):
    env = auth_environment
    user_id = seed_user_with_password(env.cursor, good_hash)

    outcome = authenticate(env, identifier, PASSWORD)

    assert outcome.authenticated is True
    assert outcome.result.user_id == user_id


def test_database_refuses_a_credential_without_verifier(auth_environment):
    # The NULL verifier case of the service is covered by the unit tests. The
    # database itself never stores such a row, so it cannot occur in practice.
    env = auth_environment
    user_id = seed_user(env.cursor)

    with pytest.raises(AuthStatementError) as error:
        insert_password_credential(env.cursor, user_id, None, "argon2id")

    assert error.value.sqlstate == psycopg.errors.NotNullViolation.sqlstate


def test_directory_step_returns_only_id_and_active_flag(auth_environment, good_hash):
    env = auth_environment
    user_id = seed_user_with_password(env.cursor, good_hash)

    connection = env.connect_as_app()
    try:
        with connection.cursor() as cursor:
            result = select_login_account(cursor, EMAIL)
    finally:
        connection.close()

    assert sorted(result) == ["id", "is_active"]
    assert result == {"id": user_id, "is_active": True}


# 2. REJECTIONS ARE ALL THE SAME FOR THE CLIENT


@pytest.mark.parametrize("case", REJECTION_CASES)
def test_every_rejection_gives_the_same_external_code(auth_environment, good_hash, case):
    env = auth_environment
    identifier, password, verifier = seed_case(env, case, good_hash)

    outcome = authenticate(env, identifier, password)

    assert outcome.authenticated is False
    assert outcome.result is None
    assert outcome.external_code == EXTERNAL_REJECTED
    assert outcome.reason == EXPECTED_REASONS[case]


@pytest.mark.parametrize("case", REJECTION_CASES)
def test_rejection_texts_never_contain_password_verifier_or_email(auth_environment, good_hash, case):
    env = auth_environment
    identifier, password, verifier = seed_case(env, case, good_hash)

    outcome = authenticate(env, identifier, password)

    secrets = [PASSWORD, WRONG_PASSWORD, EMAIL, UNKNOWN_EMAIL]
    if verifier is not None:
        secrets.append(verifier)
    text = repr(outcome) + str(outcome.reason) + outcome.external_code
    assert_secret_free(text, secrets)


# 4. BACKEND FAILURES ARE NOT WRONG PASSWORDS


def test_auth_login_failure_is_unavailable_not_a_wrong_password(auth_environment, good_hash):
    env = auth_environment
    seed_user_with_password(env.cursor, good_hash)

    def connect_with_wrong_password():
        return env.connect_to_test_postgres(
            database=env.database,
            user=env.auth_role,
            password=BROKEN_PASSWORD,
        )

    with pytest.raises(AuthenticationUnavailableError) as error:
        authenticate_password(EMAIL, PASSWORD, env.connect_as_app, connect_with_wrong_password)

    assert error.value.code == "database"
    assert error.value.external_code == "temporarily_unavailable"
    assert error.value.__cause__ is None
    assert error.value.__context__ is None
    assert_secret_free(str(error.value) + repr(error.value), [PASSWORD, EMAIL, BROKEN_PASSWORD])


# 5. NO CONNECTION AND NO ROW LOCK DURING ARGON2ID


def test_no_connection_is_open_during_argon2id_and_no_row_lock_is_held(
    auth_environment, good_hash, monkeypatch
):
    env = auth_environment
    user_id = seed_user_with_password(env.cursor, good_hash)
    directory = ConnectionTracker(env.connect_as_app)
    auth = ConnectionTracker(env.connect_as_auth)
    observed = []

    def action():
        observed.append(directory.all_closed())
        observed.append(auth.all_closed())
        observed.append(len(directory.connections) + len(auth.connections))

        # A separate connection changes the credential row at once
        other = env.connect_to_test_postgres(database=env.database, autocommit=True)
        try:
            with other.cursor() as cursor:
                cursor.execute("SET lock_timeout = '1s'")
                cursor.execute(
                    "UPDATE password_credentials SET changed_at = changed_at "
                    "WHERE user_id = %s",
                    (user_id,),
                )
                observed.append(cursor.rowcount)
        finally:
            other.close()

    calls = run_before_verification(monkeypatch, action)

    outcome = authenticate_password(EMAIL, PASSWORD, directory, auth)

    assert outcome.authenticated is True
    assert len(calls) == 1
    # At the time of the hook the directory and the snapshot connections were
    # already closed by the service, so two connections had been opened.
    assert observed == [True, True, 2, 1]
    assert len(directory.connections) == 1
    assert len(auth.connections) == 2
    assert directory.all_distinct() and auth.all_distinct()
    assert directory.all_closed() and auth.all_closed()


# 6. CONCURRENT CHANGES: DETERMINISTIC INTERLEAVINGS


@pytest.mark.parametrize("change", CONCURRENT_CHANGES)
def test_change_committed_during_argon2id_is_rejected_as_stale_state(
    auth_environment, good_hash, other_hash, monkeypatch, change
):
    env = auth_environment
    user_id = seed_user_with_password(env.cursor, good_hash)
    state_before = read_state(env.cursor, user_id)

    def action():
        apply_change(env.cursor, user_id, change, other_hash)

    calls = run_before_verification(monkeypatch, action)

    outcome = authenticate(env, EMAIL, PASSWORD)

    assert len(calls) == 1
    assert calls[0] == good_hash.encode("ascii")
    assert read_state(env.cursor, user_id) != state_before
    assert outcome.authenticated is False
    assert outcome.reason == "stale_state"
    assert outcome.external_code == EXTERNAL_REJECTED


@pytest.mark.parametrize("change", CONCURRENT_CHANGES)
def test_change_committed_before_the_call_is_honored(auth_environment, good_hash, other_hash, change):
    env = auth_environment
    user_id = seed_user_with_password(env.cursor, good_hash)
    apply_change(env.cursor, user_id, change, other_hash)

    outcome = authenticate(env, EMAIL, PASSWORD)

    if change == "generation":
        assert outcome.authenticated is True
        assert outcome.result.auth_generation == 2
    elif change == "password_changed":
        assert outcome.reason == "mismatch"
    elif change == "credential_recreated":
        assert outcome.reason == "mismatch"
    else:
        assert outcome.authenticated is False
        assert outcome.result is None


def test_password_changed_before_call_accepts_only_the_new_password(auth_environment, good_hash, other_hash):
    env = auth_environment
    user_id = seed_user_with_password(env.cursor, good_hash)
    apply_change(env.cursor, user_id, "password_changed", other_hash)

    old_outcome = authenticate(env, EMAIL, PASSWORD)
    new_outcome = authenticate(env, EMAIL, OTHER_PASSWORD)

    assert old_outcome.reason == "mismatch"
    assert new_outcome.authenticated is True
    assert new_outcome.result.credential_version == 2


def test_stale_state_check_applies_when_generation_advances_during_verification(
    auth_environment, good_hash, monkeypatch
):
    # Regression check of the simplest race: the ledger row is the only change
    env = auth_environment
    user_id = seed_user_with_password(env.cursor, good_hash)

    def action():
        advance_generation(env.cursor, user_id)

    run_before_verification(monkeypatch, action)

    outcome = authenticate(env, EMAIL, PASSWORD)

    assert outcome.reason == "stale_state"
    assert ledger_max(env.cursor, user_id) == 2


def test_racing_authentications_never_return_a_stale_generation(auth_environment, good_hash):
    env = auth_environment
    user_id = seed_user_with_password(env.cursor, good_hash)
    worker_count = 4
    barrier = threading.Barrier(worker_count + 1, timeout=10)
    bumped = threading.Event()
    outcomes = [None] * worker_count
    bumped_before_start = [None] * worker_count
    errors = []

    def authenticate_worker(index):
        try:
            barrier.wait()
            # True only if the bump was committed before this call started
            bumped_before_start[index] = bumped.is_set()
            outcomes[index] = authenticate(env, EMAIL, PASSWORD)
        except Exception as error:
            errors.append(error)

    def bump_worker():
        try:
            barrier.wait()
            connection = env.connect_to_test_postgres(database=env.database, autocommit=True)
            try:
                with connection.cursor() as cursor:
                    advance_auth_generation(cursor, user_id, 1)
            finally:
                connection.close()
            bumped.set()
        except Exception as error:
            errors.append(error)

    threads = []
    for index in range(worker_count):
        threads.append(threading.Thread(target=authenticate_worker, args=(index,)))
    threads.append(threading.Thread(target=bump_worker))

    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)

    assert errors == []
    for thread in threads:
        assert not thread.is_alive()

    for index in range(worker_count):
        outcome = outcomes[index]
        assert outcome is not None
        if outcome.authenticated:
            assert outcome.result.auth_generation in (1, 2)
            assert outcome.result.credential_version == 1
            assert outcome.result.credential_id == credential_row_id(env.cursor, user_id)
            if bumped_before_start[index]:
                assert outcome.result.auth_generation == 2
        else:
            assert outcome.reason in ("stale_state", "mismatch")

    assert ledger_max(env.cursor, user_id) == 2


# 7. MUTATION GUARDS (the real code must reject what the mutant accepts)


def test_mutation_is_unchanged_always_true_accepts_stale_generation(
    auth_environment, good_hash, monkeypatch
):
    env = auth_environment
    user_id = seed_user_with_password(env.cursor, good_hash)

    def always_unchanged(current, user_id, credential, auth_generation):
        return True

    monkeypatch.setattr(authentication, "_is_unchanged", always_unchanged)

    def action():
        advance_generation(env.cursor, user_id)

    run_before_verification(monkeypatch, action)

    outcome = authenticate(env, EMAIL, PASSWORD)

    assert outcome.authenticated is True
    assert outcome.result.auth_generation == 1


def test_mutation_ignoring_inactivity_in_snapshot_accepts_deactivated_account(
    auth_environment, good_hash, monkeypatch
):
    env = auth_environment
    user_id = seed_user_with_password(env.cursor, good_hash)
    original_check = authentication._check_snapshot

    def ignore_inactivity(snapshot, user_id):
        reason = original_check(snapshot, user_id)
        if reason == authentication.REASON_INACTIVE_ACCOUNT:
            return None
        return reason

    monkeypatch.setattr(authentication, "_check_snapshot", ignore_inactivity)

    def action():
        deactivate(env.cursor, user_id)

    run_before_verification(monkeypatch, action)

    outcome = authenticate(env, EMAIL, PASSWORD)

    assert outcome.authenticated is True


def test_mutation_ignoring_format_verifies_legacy_row(auth_environment, good_hash, monkeypatch):
    env = auth_environment
    seed_user_with_password(env.cursor, good_hash, "legacy")
    original_check = authentication._check_snapshot
    original_verify = authentication.verify_credential

    def ignore_format(snapshot, user_id):
        reason = original_check(snapshot, user_id)
        if reason == authentication.REASON_UNSUPPORTED_FORMAT:
            return None
        return reason

    def format_blind_verify(password, credential, config=DEFAULT_CONFIG):
        if credential is None:
            return original_verify(password, credential, config)
        matched = passwords.verify_password(password, credential["verifier"])
        if matched:
            return authentication.CredentialVerification(True, "verified", False)
        return authentication.CredentialVerification(False, "mismatch", False)

    monkeypatch.setattr(authentication, "_check_snapshot", ignore_format)
    monkeypatch.setattr(authentication, "verify_credential", format_blind_verify)

    outcome = authenticate(env, EMAIL, PASSWORD)

    assert outcome.authenticated is True


def test_mutation_format_blind_verify_alone_still_rejects_legacy_row(
    auth_environment, good_hash, monkeypatch
):
    # Without the snapshot change the legacy row never reaches verify_credential
    env = auth_environment
    seed_user_with_password(env.cursor, good_hash, "legacy")
    original_verify = authentication.verify_credential

    def format_blind_verify(password, credential, config=DEFAULT_CONFIG):
        if credential is None:
            return original_verify(password, credential, config)
        matched = passwords.verify_password(password, credential["verifier"])
        if matched:
            return authentication.CredentialVerification(True, "verified", False)
        return authentication.CredentialVerification(False, "mismatch", False)

    monkeypatch.setattr(authentication, "verify_credential", format_blind_verify)

    outcome = authenticate(env, EMAIL, PASSWORD)

    assert outcome.authenticated is False
    assert outcome.reason == "unsupported_format"


# 8. LEAST PRIVILEGE


def test_auth_role_cannot_update_or_delete_the_generation_ledger(auth_environment, good_hash):
    env = auth_environment
    user_id = seed_user_with_password(env.cursor, good_hash)
    advance_generation(env.cursor, user_id)

    connection = env.connect_as_auth()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        assert_postgres_error(
            cursor,
            psycopg.errors.InsufficientPrivilege,
            "UPDATE account_auth_state SET auth_generation = 1 WHERE user_id = %s",
            (user_id,),
        )
        assert_postgres_error(
            cursor,
            psycopg.errors.InsufficientPrivilege,
            "DELETE FROM account_auth_state WHERE user_id = %s",
            (user_id,),
        )
        # Generation 1 exists, so a lower generation cannot be added either
        assert_postgres_error(
            cursor,
            psycopg.errors.UniqueViolation,
            "INSERT INTO account_auth_state (user_id, auth_generation) VALUES (%s, 1)",
            (user_id,),
        )

    assert ledger_max(env.cursor, user_id) == 2


def test_auth_role_cannot_read_user_email_or_display_name(auth_environment, good_hash):
    env = auth_environment
    seed_user_with_password(env.cursor, good_hash)

    connection = env.connect_as_auth()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        assert_postgres_error(cursor, psycopg.errors.InsufficientPrivilege, "SELECT email FROM users")
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege, "SELECT display_name FROM users"
        )


def test_application_role_cannot_read_password_credentials(auth_environment, good_hash):
    env = auth_environment
    seed_user_with_password(env.cursor, good_hash)

    connection = env.connect_as_app()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege, "SELECT verifier FROM password_credentials"
        )
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege, "SELECT * FROM password_credentials"
        )


def test_application_role_in_place_of_auth_fails_closed(auth_environment, good_hash):
    env = auth_environment
    seed_user_with_password(env.cursor, good_hash)

    with pytest.raises(AuthenticationUnavailableError) as error:
        authenticate_password(EMAIL, PASSWORD, env.connect_as_app, env.connect_as_app)

    assert error.value.code == "database"


# 10. REHASH READINESS


def test_other_approved_profile_asks_for_rehash_and_keeps_the_row(auth_environment):
    env = auth_environment
    stronger = PasswordHashingConfig(memory_cost_kib=65536, time_cost=3, parallelism=4)
    stronger_hash = hash_password(PASSWORD, stronger)
    user_id = seed_user_with_password(env.cursor, stronger_hash)
    row_before = read_state(env.cursor, user_id)

    outcome = authenticate(env, EMAIL, PASSWORD)

    assert outcome.authenticated is True
    assert outcome.result.rehash_required is True
    assert read_state(env.cursor, user_id) == row_before


def test_default_profile_does_not_ask_for_rehash(auth_environment, good_hash):
    env = auth_environment
    seed_user_with_password(env.cursor, good_hash)

    outcome = authenticate(env, EMAIL, PASSWORD)

    assert outcome.result.rehash_required is False


# 12. LOGGING


def test_no_log_record_contains_secrets_in_any_scenario(auth_environment, good_hash, caplog):
    caplog.set_level(logging.DEBUG)
    env = auth_environment
    seed_user_with_password(env.cursor, good_hash)

    authenticate(env, EMAIL, PASSWORD)
    authenticate(env, EMAIL, WRONG_PASSWORD)
    authenticate(env, UNKNOWN_EMAIL, PASSWORD)

    def broken_connect():
        return env.connect_to_test_postgres(
            database=env.database, user=env.auth_role, password=BROKEN_PASSWORD
        )

    with pytest.raises(AuthenticationUnavailableError):
        authenticate_password(EMAIL, PASSWORD, env.connect_as_app, broken_connect)

    secrets = [PASSWORD, WRONG_PASSWORD, EMAIL, good_hash, BROKEN_PASSWORD]
    for record in caplog.records:
        assert_secret_free(record.getMessage(), secrets)


# 1b. UNKNOWN AND INACTIVE IDENTIFIERS USE THE SAME CONNECTIONS (H1)


def test_unknown_identifier_opens_directory_and_snapshot_connections(auth_environment, good_hash):
    env = auth_environment
    seed_user_with_password(env.cursor, good_hash)
    directory = ConnectionTracker(env.connect_as_app)
    auth = ConnectionTracker(env.connect_as_auth)

    outcome = authenticate_password(UNKNOWN_EMAIL, PASSWORD, directory, auth)

    assert outcome.reason == "unknown_account"
    assert outcome.external_code == EXTERNAL_REJECTED
    assert len(directory.connections) == 1
    assert len(auth.connections) == 1
    assert directory.all_closed() and auth.all_closed()


def test_wrong_password_opens_the_same_two_connections(auth_environment, good_hash):
    env = auth_environment
    seed_user_with_password(env.cursor, good_hash)
    directory = ConnectionTracker(env.connect_as_app)
    auth = ConnectionTracker(env.connect_as_auth)

    outcome = authenticate_password(EMAIL, WRONG_PASSWORD, directory, auth)

    assert outcome.reason == "mismatch"
    assert len(directory.connections) == 1
    assert len(auth.connections) == 1


def test_unknown_identifier_with_broken_auth_connection_is_unavailable(auth_environment, good_hash):
    env = auth_environment
    seed_user_with_password(env.cursor, good_hash)

    with pytest.raises(AuthenticationUnavailableError) as error:
        authenticate_password(UNKNOWN_EMAIL, PASSWORD, env.connect_as_app, broken_auth_connect(env))

    assert error.value.code == "database"
    assert error.value.external_code == "temporarily_unavailable"


def test_inactive_identifier_with_broken_auth_connection_is_unavailable(auth_environment, good_hash):
    env = auth_environment
    user_id = seed_user(env.cursor, email="inactive.sec16@example.com", is_active=False)
    insert_password_credential(env.cursor, user_id, good_hash, "argon2id")

    with pytest.raises(AuthenticationUnavailableError) as error:
        authenticate_password(
            "inactive.sec16@example.com", PASSWORD, env.connect_as_app, broken_auth_connect(env)
        )

    assert error.value.code == "database"


# 6b. CREDENTIAL ID: DELETE AND RE-INSERT WITH THE SAME VERIFIER (M1)


def test_credential_recreated_with_same_verifier_during_argon2id_is_stale(
    auth_environment, good_hash, monkeypatch
):
    env = auth_environment
    user_id = seed_user_with_password(env.cursor, good_hash)
    old_id = credential_row_id(env.cursor, user_id)

    def action():
        delete_password_credential(env.cursor, user_id)
        insert_password_credential(env.cursor, user_id, good_hash, "argon2id")

    calls = run_before_verification(monkeypatch, action)

    outcome = authenticate(env, EMAIL, PASSWORD)

    new_state = read_state(env.cursor, user_id)[2]
    assert len(calls) == 1
    # Same version, verifier and format and the same generation, only the id differs
    assert new_state[0] != old_id
    assert new_state[1:] == (1, good_hash, "argon2id")
    assert outcome.reason == "stale_state"
    assert outcome.external_code == EXTERNAL_REJECTED


def without_credential_id_check(current, user_id, credential, auth_generation):
    # Mutant of _is_unchanged: the credential id is not compared
    if authentication._check_snapshot(current, user_id) is not None:
        return False
    now_credential = current["credential"]
    if now_credential["version"] != credential["version"]:
        return False
    if now_credential["verifier_format"] != credential["verifier_format"]:
        return False
    if now_credential["verifier"] != credential["verifier"]:
        return False
    if current["generation"]["auth_generation"] != auth_generation:
        return False
    return True


def test_mutation_without_credential_id_check_accepts_recreated_credential(
    auth_environment, good_hash, monkeypatch
):
    env = auth_environment
    user_id = seed_user_with_password(env.cursor, good_hash)
    old_id = credential_row_id(env.cursor, user_id)
    monkeypatch.setattr(authentication, "_is_unchanged", without_credential_id_check)

    def action():
        delete_password_credential(env.cursor, user_id)
        insert_password_credential(env.cursor, user_id, good_hash, "argon2id")

    run_before_verification(monkeypatch, action)

    outcome = authenticate(env, EMAIL, PASSWORD)

    # The mutant accepts the id of the deleted credential: only the id differs
    assert outcome.authenticated is True
    assert outcome.result.credential_id == old_id
    assert outcome.result.credential_id != credential_row_id(env.cursor, user_id)
