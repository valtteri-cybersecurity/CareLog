"""Unit tests of the password authentication service (SEC-16). No database.

The four read steps of the service are replaced by fakes that read a small
in-memory store. The connection factories return new fake connections. The
Argon2id backend is wrapped to count the verifications that really run. All
passwords, emails and hashes are synthetic.
"""

import ast
import copy
import dataclasses
import inspect
import logging
import pickle

import psycopg
import pytest
from argon2.exceptions import VerificationError

from carelog.database.repositories.auth_statement import AuthStatementError
from carelog.security import passwords
from carelog.security.credential_verification import DUMMY_VERIFIER
from carelog.config.errors import ConfigurationError, DatabaseConnectionError
from carelog.security.passwords import (
    PasswordConfigError,
    PasswordHashingConfig,
    hash_password,
)
from carelog.security import password_authentication as authentication
from carelog.security.password_authentication import (
    EXTERNAL_AUTHENTICATED,
    EXTERNAL_REJECTED,
    EXTERNAL_UNAVAILABLE,
    UNAVAILABLE_ERROR,
    AuthenticationUnavailableError,
    PasswordAuthenticationOutcome,
    PasswordAuthenticationResult,
    authenticate_password,
    login_rate_limit_key,
    normalize_login_identifier,
)


PASSWORD = "synthetic sec16 passphrase 1"
WRONG_PASSWORD = "synthetic sec16 passphrase 2"
EMAIL = "sec16.user@example.com"
MARKER = "SECRET-MARKER-SEC16"
DUMMY_CALL = DUMMY_VERIFIER.encode("ascii")


@pytest.fixture(scope="module")
def good_hash():
    return hash_password(PASSWORD)


class FakeConnection:
    def __init__(self, store):
        self.store = store
        self.closed = False
        self.rolled_back = False

    def cursor(self):
        return FakeCursor(self.store)

    def rollback(self):
        self.rolled_back = True

    def close(self):
        self.closed = True


class FakeCursor:
    def __init__(self, store):
        self.store = store

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False


class FakeStore:
    # Rows of the four reads. Keys are the same as the repositories return.
    def __init__(self):
        self.accounts = {}
        self.users = {}
        self.credentials = {}
        self.generations = {}
        self.connections = []
        self.connect_failure = None
        self.fail_on = None
        self.failure = None

    def check_failure(self, reader_name):
        if self.fail_on == reader_name:
            raise self.failure


def add_account(
    store,
    user_id,
    email=EMAIL,
    verifier=None,
    verifier_format="argon2id",
    is_active=True,
    has_credential=True,
    generation=1,
):
    store.accounts[email.lower()] = {"id": user_id, "is_active": is_active}
    store.users[user_id] = {"id": user_id, "role": "worker", "is_active": is_active}
    store.generations[user_id] = {"user_id": user_id, "auth_generation": generation}
    if has_credential:
        store.credentials[user_id] = {
            "id": 1000 + user_id,
            "user_id": user_id,
            "verifier": verifier,
            "verifier_format": verifier_format,
            "version": 1,
            "changed_at": None,
        }


def fake_login_account(cursor, email):
    cursor.store.check_failure("select_login_account")
    account = cursor.store.accounts.get(email.lower())
    if account is None:
        return None
    return {"id": account["id"], "is_active": account["is_active"]}


def fake_user(cursor, user_id):
    cursor.store.check_failure("select_user")
    row = cursor.store.users.get(user_id)
    if row is None:
        return None
    return dict(row)


def fake_credential(cursor, user_id):
    cursor.store.check_failure("select_password_credential")
    row = cursor.store.credentials.get(user_id)
    if row is None:
        return None
    return dict(row)


def fake_generation(cursor, user_id):
    cursor.store.check_failure("select_account_auth_state")
    row = cursor.store.generations.get(user_id)
    if row is None:
        return None
    return dict(row)


@pytest.fixture
def fake_db(monkeypatch):
    store = FakeStore()

    def connect():
        if store.connect_failure is not None:
            raise store.connect_failure
        connection = FakeConnection(store)
        store.connections.append(connection)
        return connection

    monkeypatch.setattr(authentication, "select_login_account", fake_login_account)
    monkeypatch.setattr(authentication, "select_user", fake_user)
    monkeypatch.setattr(authentication, "select_password_credential", fake_credential)
    monkeypatch.setattr(authentication, "select_account_auth_state", fake_generation)

    store.connect = connect
    return store


class VerifyRecorder:
    # Counts the Argon2id verifications that really run. The real backend
    # answers, unless an error is given.
    def __init__(self, monkeypatch, error=None):
        self.calls = []
        self.error = error
        self.original = passwords.verify_secret
        monkeypatch.setattr(passwords, "verify_secret", self)

    def __call__(self, encoded, password_bytes, hash_type):
        self.calls.append(encoded)
        if self.error is not None:
            raise self.error
        return self.original(encoded, password_bytes, hash_type)


def run(fake_db, identifier, password, config=None):
    if config is None:
        return authenticate_password(identifier, password, fake_db.connect, fake_db.connect)
    return authenticate_password(identifier, password, fake_db.connect, fake_db.connect, config)


def assert_all_connections_closed(store):
    for connection in store.connections:
        assert connection.closed is True


def exception_chain_text(error):
    # The text of an exception and of every exception it is chained to
    text = ""
    current = error
    while current is not None:
        text = text + str(current) + repr(current)
        following = current.__cause__
        if following is None:
            following = current.__context__
        current = following
    return text


# 1. INPUT IS CHECKED BEFORE ANY CONNECTION OR ARGON2ID WORK


@pytest.mark.parametrize(
    "identifier, password",
    [
        (5, PASSWORD),
        (None, PASSWORD),
        (b"sec16.user@example.com", PASSWORD),
        ("", PASSWORD),
        ("   ", PASSWORD),
        ("sec16\x00user@example.com", PASSWORD),
        ("not-an-email", PASSWORD),
        ("two@@example.com", PASSWORD),
        ("sec16 user@example.com", PASSWORD),
        ("@example.com", PASSWORD),
        ("user@", PASSWORD),
        ("a" * 250 + "@example.com", PASSWORD),
        ("a" * 1025, PASSWORD),
        (EMAIL, 5),
        (EMAIL, None),
        (EMAIL, b"bytes"),
        (EMAIL, ""),
        (EMAIL, "a\x00b"),
        (EMAIL, "x" * 1025),
        (EMAIL, "é" * 513),
        (EMAIL, "\ud800"),
    ],
)
def test_unusable_input_is_refused_without_connection_or_argon2(
    fake_db, good_hash, monkeypatch, identifier, password
):
    add_account(fake_db, 1, verifier=good_hash)
    recorder = VerifyRecorder(monkeypatch)

    outcome = run(fake_db, identifier, password)

    assert outcome.reason == "invalid_input"
    assert outcome.authenticated is False
    assert outcome.external_code == EXTERNAL_REJECTED
    assert fake_db.connections == []
    assert recorder.calls == []


def test_identifier_normalization_strips_and_keeps_case():
    assert normalize_login_identifier("  Sec16.User@Example.com \n") == "Sec16.User@Example.com"
    assert normalize_login_identifier(EMAIL) == EMAIL
    assert normalize_login_identifier("bad identifier") is None
    assert normalize_login_identifier(None) is None


# 2. REJECTIONS ARE THE SAME FOR THE CLIENT


@pytest.mark.parametrize(
    "verifier_format",
    ["legacy", "bcrypt", "ARGON2ID", "argon2id ", "", "argon2"],
)
def test_unknown_or_legacy_format_is_refused_and_only_dummy_is_verified(
    fake_db, good_hash, monkeypatch, verifier_format
):
    add_account(fake_db, 1, verifier=good_hash, verifier_format=verifier_format)
    recorder = VerifyRecorder(monkeypatch)

    outcome = run(fake_db, EMAIL, PASSWORD)

    assert outcome.reason == "unsupported_format"
    assert outcome.external_code == EXTERNAL_REJECTED
    assert recorder.calls == [DUMMY_CALL]
    assert good_hash.encode("ascii") not in recorder.calls


@pytest.mark.parametrize(
    "verifier",
    [
        "",
        "not-a-hash",
        "$argon2id$v=19$m=19456,t=2,p=1$" + "A" * 22,
        "$argon2id$" + "A" * 300,
        "$argon2id$v=19$m=4194304,t=2,p=1$" + "A" * 22 + "$" + "A" * 43,
        "$argon2id$v=19$m=8192,t=1,p=1$" + "A" * 22 + "$" + "A" * 43,
        "$2b$12$" + "A" * 53,
        b"bytes",
        42,
    ],
)
def test_corrupt_argon2id_verifier_is_refused_before_argon2(fake_db, monkeypatch, verifier):
    add_account(fake_db, 1, verifier=verifier)
    recorder = VerifyRecorder(monkeypatch)

    outcome = run(fake_db, EMAIL, PASSWORD)

    assert outcome.reason == "corrupt_verifier"
    assert outcome.external_code == EXTERNAL_REJECTED
    assert recorder.calls == [DUMMY_CALL]


# 3. DUMMY AND UNIFORM COMPUTATION PATH


def test_unknown_user_runs_exactly_one_dummy_verification(fake_db, monkeypatch):
    recorder = VerifyRecorder(monkeypatch)

    outcome = run(fake_db, "unknown.sec16@example.com", PASSWORD)

    assert outcome.reason == "unknown_account"
    assert recorder.calls == [DUMMY_CALL]


def test_inactive_user_runs_exactly_one_dummy_verification(fake_db, good_hash, monkeypatch):
    add_account(fake_db, 1, verifier=good_hash, is_active=False)
    recorder = VerifyRecorder(monkeypatch)

    outcome = run(fake_db, EMAIL, PASSWORD)

    assert outcome.reason == "inactive_account"
    assert recorder.calls == [DUMMY_CALL]


def test_missing_credential_runs_exactly_one_dummy_verification(fake_db, monkeypatch):
    add_account(fake_db, 1, has_credential=False)
    recorder = VerifyRecorder(monkeypatch)

    outcome = run(fake_db, EMAIL, PASSWORD)

    assert outcome.reason == "no_credential"
    assert recorder.calls == [DUMMY_CALL]


def test_null_verifier_runs_exactly_one_dummy_verification(fake_db, monkeypatch):
    add_account(fake_db, 1, verifier=None)
    recorder = VerifyRecorder(monkeypatch)

    outcome = run(fake_db, EMAIL, PASSWORD)

    assert outcome.reason == "no_verifier"
    assert recorder.calls == [DUMMY_CALL]


def test_wrong_password_runs_exactly_one_real_verification(fake_db, good_hash, monkeypatch):
    add_account(fake_db, 1, verifier=good_hash)
    recorder = VerifyRecorder(monkeypatch)

    outcome = run(fake_db, EMAIL, WRONG_PASSWORD)

    assert outcome.reason == "mismatch"
    assert recorder.calls == [good_hash.encode("ascii")]


def test_correct_password_runs_exactly_one_real_verification(fake_db, good_hash, monkeypatch):
    add_account(fake_db, 1, verifier=good_hash)
    recorder = VerifyRecorder(monkeypatch)

    outcome = run(fake_db, EMAIL, PASSWORD)

    assert outcome.authenticated is True
    assert recorder.calls == [good_hash.encode("ascii")]


def test_every_refusal_has_the_same_external_shape(fake_db, good_hash, monkeypatch):
    VerifyRecorder(monkeypatch)
    outcomes = []

    add_account(fake_db, 1, verifier=good_hash)
    outcomes.append(run(fake_db, "unknown.sec16@example.com", PASSWORD))
    outcomes.append(run(fake_db, EMAIL, WRONG_PASSWORD))

    for outcome in outcomes:
        assert outcome.authenticated is False
        assert outcome.result is None
        assert outcome.external_code == EXTERNAL_REJECTED


# 4. BACKEND FAILURES ARE NOT WRONG PASSWORDS


def test_connection_failure_is_unavailable_database(fake_db, good_hash):
    add_account(fake_db, 1, verifier=good_hash)
    fake_db.connect_failure = psycopg.OperationalError("synthetic connection " + MARKER)

    with pytest.raises(AuthenticationUnavailableError) as error:
        run(fake_db, EMAIL, PASSWORD)

    assert error.value.code == "database"
    assert error.value.external_code == EXTERNAL_UNAVAILABLE
    assert str(error.value) == UNAVAILABLE_ERROR
    assert error.value.__cause__ is None
    assert error.value.__context__ is None
    assert MARKER not in exception_chain_text(error.value)


@pytest.mark.parametrize("reader", ["select_login_account", "select_user", "select_password_credential", "select_account_auth_state"])
@pytest.mark.parametrize(
    "failure",
    [
        psycopg.errors.InsufficientPrivilege("SQL DETAIL " + MARKER + " (" + "x" * 5 + ")"),
        psycopg.OperationalError("connection lost " + MARKER),
        AuthStatementError("42501"),
    ],
)
def test_read_failure_is_unavailable_database_never_wrong_password(fake_db, good_hash, reader, failure):
    add_account(fake_db, 1, verifier=good_hash)
    fake_db.fail_on = reader
    fake_db.failure = failure

    with pytest.raises(AuthenticationUnavailableError) as error:
        run(fake_db, EMAIL, PASSWORD)

    assert error.value.code == "database"
    assert error.value.external_code == EXTERNAL_UNAVAILABLE
    assert error.value.__cause__ is None
    assert error.value.__context__ is None
    assert_secret_free_chain(error.value, [MARKER, PASSWORD, EMAIL])
    assert_all_connections_closed(fake_db)


def test_recheck_read_failure_after_argon2_is_unavailable_database(fake_db, good_hash, monkeypatch):
    add_account(fake_db, 1, verifier=good_hash)
    original = passwords.verify_secret

    def fail_the_recheck(encoded, password_bytes, hash_type):
        result = original(encoded, password_bytes, hash_type)
        fake_db.fail_on = "select_user"
        fake_db.failure = psycopg.OperationalError("recheck " + MARKER)
        return result

    monkeypatch.setattr(passwords, "verify_secret", fail_the_recheck)

    with pytest.raises(AuthenticationUnavailableError) as error:
        run(fake_db, EMAIL, PASSWORD)

    assert error.value.code == "database"
    assert MARKER not in exception_chain_text(error.value)


@pytest.mark.parametrize(
    "backend_error, code",
    [
        (VerificationError("synthetic backend " + MARKER), "crypto"),
        (MemoryError("synthetic memory " + MARKER), "crypto"),
    ],
)
def test_crypto_backend_failure_is_unavailable_crypto(fake_db, good_hash, monkeypatch, backend_error, code):
    add_account(fake_db, 1, verifier=good_hash)
    VerifyRecorder(monkeypatch, error=backend_error)

    with pytest.raises(AuthenticationUnavailableError) as error:
        run(fake_db, EMAIL, PASSWORD)

    assert error.value.code == code
    assert error.value.external_code == EXTERNAL_UNAVAILABLE
    assert error.value.__cause__ is None
    assert error.value.__context__ is None
    assert_secret_free_chain(error.value, [MARKER, PASSWORD, EMAIL, good_hash])


def test_crypto_failure_on_dummy_path_is_unavailable_crypto(fake_db, monkeypatch):
    VerifyRecorder(monkeypatch, error=VerificationError("synthetic backend"))

    with pytest.raises(AuthenticationUnavailableError) as error:
        run(fake_db, "unknown.sec16@example.com", PASSWORD)

    assert error.value.code == "crypto"


def assert_secret_free_chain(error, secrets):
    text = exception_chain_text(error)
    for secret in secrets:
        assert secret not in text


# 5. ORDER OF STEPS AND CONNECTIONS


def test_each_step_opens_its_own_connection_and_closes_it(fake_db, good_hash):
    add_account(fake_db, 1, verifier=good_hash)

    outcome = run(fake_db, EMAIL, PASSWORD)

    assert outcome.authenticated is True
    # Directory step, snapshot step and recheck step: one connection each
    assert len(fake_db.connections) == 3
    assert_all_connections_closed(fake_db)
    for connection in fake_db.connections:
        assert connection.rolled_back is True


@pytest.mark.parametrize("path", ["unknown", "inactive", "no_credential", "wrong_password", "corrupt"])
def test_every_refusal_path_opens_directory_and_snapshot_connections(fake_db, good_hash, monkeypatch, path):
    # The snapshot step runs for every valid input, so all refusal paths
    # open the same two connections.
    identifier = EMAIL
    password = PASSWORD
    if path == "unknown":
        identifier = "unknown.sec16@example.com"
    elif path == "inactive":
        add_account(fake_db, 1, verifier=good_hash, is_active=False)
    elif path == "no_credential":
        add_account(fake_db, 1, has_credential=False)
    elif path == "wrong_password":
        add_account(fake_db, 1, verifier=good_hash)
        password = WRONG_PASSWORD
    elif path == "corrupt":
        add_account(fake_db, 1, verifier="$argon2id$v=19$m=4194304,t=2,p=1$" + "A" * 22 + "$" + "A" * 43)
    VerifyRecorder(monkeypatch)

    outcome = run(fake_db, identifier, password)

    assert outcome.authenticated is False
    assert len(fake_db.connections) == 2
    assert_all_connections_closed(fake_db)


@pytest.mark.parametrize("identifier", ["unknown.sec16@example.com", "inactive.sec16@example.com", EMAIL])
def test_auth_connect_failure_is_unavailable_database_for_every_identifier(fake_db, good_hash, monkeypatch, identifier):
    # Unknown, inactive and active identifiers fail the same way when the
    # "auth" connection fails. Only the directory connection is healthy.
    add_account(fake_db, 1, email=EMAIL, verifier=good_hash)
    add_account(fake_db, 2, email="inactive.sec16@example.com", verifier=good_hash, is_active=False)
    VerifyRecorder(monkeypatch)
    failing_auth_connect = failing_connect(MARKER)

    with pytest.raises(AuthenticationUnavailableError) as error:
        authenticate_password(identifier, PASSWORD, fake_db.connect, failing_auth_connect)

    assert error.value.code == "database"
    assert error.value.external_code == EXTERNAL_UNAVAILABLE
    assert MARKER not in exception_chain_text(error.value)


def failing_connect(marker):
    def connect():
        raise psycopg.OperationalError("auth connection " + marker)

    return connect


def test_auth_connect_failure_with_active_user_is_unavailable_database(fake_db, good_hash):
    add_account(fake_db, 1, verifier=good_hash)

    with pytest.raises(AuthenticationUnavailableError) as error:
        authenticate_password(EMAIL, PASSWORD, fake_db.connect, failing_connect(MARKER))

    assert error.value.code == "database"


# 6. RESULT CONTRACT


def make_result(**changes):
    values = {
        "user_id": 1,
        "auth_generation": 2,
        "credential_id": 1001,
        "credential_version": 1,
        "password_verified": True,
        "mfa_required": True,
        "rehash_required": False,
    }
    for name in changes:
        values[name] = changes[name]
    return PasswordAuthenticationResult(**values)


def result_field_names():
    names = []
    for field in dataclasses.fields(PasswordAuthenticationResult):
        names.append(field.name)
    return names


def test_result_is_frozen_and_has_no_dict():
    result = make_result()

    with pytest.raises(AttributeError):
        result.user_id = 2
    assert not hasattr(result, "__dict__")


def test_result_has_exactly_the_expected_fields():
    names = result_field_names()

    assert names == [
        "user_id",
        "auth_generation",
        "credential_id",
        "credential_version",
        "password_verified",
        "mfa_required",
        "rehash_required",
    ]


@pytest.mark.parametrize(
    "changes",
    [
        {"mfa_required": False},
        {"password_verified": False},
        {"user_id": True},
        {"auth_generation": "2"},
        {"credential_version": None},
        {"credential_id": "1001"},
        {"credential_id": True},
        {"rehash_required": 1},
    ],
)
def test_invalid_result_is_refused(changes):
    with pytest.raises(ValueError):
        make_result(**changes)


def test_outcome_verified_needs_a_result_and_other_reasons_have_none():
    with pytest.raises(ValueError):
        PasswordAuthenticationOutcome("verified", None)
    with pytest.raises(ValueError):
        PasswordAuthenticationOutcome("mismatch", make_result())

    rejected = PasswordAuthenticationOutcome("mismatch", None)
    accepted = PasswordAuthenticationOutcome("verified", make_result())

    assert rejected.external_code == EXTERNAL_REJECTED
    assert accepted.external_code == EXTERNAL_AUTHENTICATED
    assert accepted.authenticated is True


def test_unavailable_error_survives_copy_and_pickle_with_its_code():
    error = AuthenticationUnavailableError("crypto")

    copied = copy.copy(error)
    restored = pickle.loads(pickle.dumps(error))

    assert copied.code == "crypto"
    assert restored.code == "crypto"
    assert str(restored) == UNAVAILABLE_ERROR


# 11. MFA AND TENANT BOUNDARY, NO FRAMEWORK, NO CACHE OR THREAD


def code_names():
    # Names and imports of the module code. The docstring is not part of it.
    tree = ast.parse(inspect.getsource(authentication))
    names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.append(node.id)
        if isinstance(node, ast.Attribute):
            names.append(node.attr)
        if isinstance(node, ast.alias):
            names.append(node.name)
        if isinstance(node, ast.ImportFrom):
            if node.module is not None:
                names.append(node.module)
    return names


def test_result_has_no_session_token_role_or_tenant_field():
    names = result_field_names()

    for forbidden in ("session", "token", "role", "organization", "tenant"):
        for name in names:
            assert forbidden not in name


def test_module_does_not_import_fastapi():
    names = code_names()

    for name in names:
        assert "fastapi" not in name
    assert not hasattr(authentication, "fastapi")


def test_module_code_has_no_sleep_cache_or_thread_usage():
    names = code_names()

    for name in names:
        assert "cache" not in name
        assert "thread" not in name.lower()
        assert name != "sleep"
    source = inspect.getsource(authentication)
    assert "time.sleep" not in source
    assert "lru_cache" not in source


# 12. LOGGING (the service logs nothing, so no record can hold a secret)


def test_refusals_and_failures_emit_no_secret_in_log_records(fake_db, good_hash, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    add_account(fake_db, 1, verifier=good_hash)
    VerifyRecorder(monkeypatch)

    run(fake_db, EMAIL, PASSWORD)
    run(fake_db, EMAIL, WRONG_PASSWORD)
    run(fake_db, "unknown.sec16@example.com", PASSWORD)

    for record in caplog.records:
        text = record.getMessage()
        assert PASSWORD not in text
        assert WRONG_PASSWORD not in text
        assert EMAIL not in text
        assert good_hash not in text


# 13. CREDENTIAL ID IN THE RESULT


def test_success_result_carries_the_credential_row_id(fake_db, good_hash):
    add_account(fake_db, 1, verifier=good_hash)

    outcome = run(fake_db, EMAIL, PASSWORD)

    assert outcome.result.credential_id == 1000 + 1
    assert outcome.result.credential_version == 1


# 14. EVERY INTEGRITY BRANCH OF THE SNAPSHOT CHECK (M3)


def apply_integrity_break(store, case):
    # Changes one row of the fake store so that the snapshot check refuses it
    if case == "missing_user_row":
        del store.users[1]
    elif case == "user_id_mismatch":
        store.users[1]["id"] = 99
    elif case == "missing_ledger_row":
        del store.generations[1]
    elif case == "ledger_row_of_other_user":
        store.generations[1]["user_id"] = 2
    elif case == "generation_string":
        store.generations[1]["auth_generation"] = "2"
    elif case == "generation_bool":
        store.generations[1]["auth_generation"] = True
    elif case == "generation_zero":
        store.generations[1]["auth_generation"] = 0
    elif case == "generation_negative":
        store.generations[1]["auth_generation"] = -1
    elif case == "credential_of_other_account":
        store.credentials[1]["user_id"] = 2
    elif case == "credential_id_string":
        store.credentials[1]["id"] = "1001"
    elif case == "credential_id_bool":
        store.credentials[1]["id"] = True
    elif case == "credential_version_none":
        store.credentials[1]["version"] = None
    elif case == "credential_version_string":
        store.credentials[1]["version"] = "1"


@pytest.mark.parametrize(
    "case",
    [
        "missing_user_row",
        "user_id_mismatch",
        "missing_ledger_row",
        "ledger_row_of_other_user",
        "generation_string",
        "generation_bool",
        "generation_zero",
        "generation_negative",
        "credential_of_other_account",
        "credential_id_string",
        "credential_id_bool",
        "credential_version_none",
        "credential_version_string",
    ],
)
def test_integrity_break_is_refused_as_integrity_error(fake_db, good_hash, monkeypatch, case):
    add_account(fake_db, 1, verifier=good_hash)
    apply_integrity_break(fake_db, case)
    recorder = VerifyRecorder(monkeypatch)

    outcome = run(fake_db, EMAIL, PASSWORD)

    assert outcome.reason == "integrity_error"
    assert outcome.authenticated is False
    assert outcome.external_code == EXTERNAL_REJECTED
    assert recorder.calls == [DUMMY_CALL]


@pytest.mark.parametrize("value", [1, "true", None])
@pytest.mark.parametrize("location", ["account_and_user", "user_only"])
def test_non_true_active_flag_is_refused_as_inactive(fake_db, good_hash, monkeypatch, value, location):
    add_account(fake_db, 1, verifier=good_hash)
    if location == "account_and_user":
        fake_db.accounts[EMAIL.lower()]["is_active"] = value
        fake_db.users[1]["is_active"] = value
    elif location == "user_only":
        fake_db.users[1]["is_active"] = value
    recorder = VerifyRecorder(monkeypatch)

    outcome = run(fake_db, EMAIL, PASSWORD)

    assert outcome.reason == "inactive_account"
    assert outcome.external_code == EXTERNAL_REJECTED
    assert recorder.calls == [DUMMY_CALL]


@pytest.mark.parametrize(
    "error",
    [
        ConfigurationError("synthetic configuration"),
        DatabaseConnectionError("synthetic connection"),
        OSError("synthetic os error"),
    ],
)
def test_connection_factory_errors_are_unavailable_database(fake_db, good_hash, error):
    add_account(fake_db, 1, verifier=good_hash)

    def raising_connect():
        raise error

    with pytest.raises(AuthenticationUnavailableError) as raised:
        authenticate_password(EMAIL, PASSWORD, raising_connect, fake_db.connect)

    assert raised.value.code == "database"
    assert raised.value.__cause__ is None
    assert raised.value.__context__ is None


# 15. LOGIN RATE LIMIT KEY (M2)


@pytest.mark.parametrize(
    "variant",
    [
        "sec16.user@example.com",
        "Sec16.User@Example.com",
        "SEC16.USER@EXAMPLE.COM",
        "  sec16.user@example.com\n",
        "\tSec16.User@example.COM  ",
    ],
)
def test_rate_limit_key_is_the_same_for_case_and_whitespace_variants(variant):
    assert login_rate_limit_key(variant) == "sec16.user@example.com"


@pytest.mark.parametrize(
    "identifier",
    [5, None, b"sec16.user@example.com", "", "   ", "sec16 user@example.com", "a" * 1025, "x\x00@example.com"],
)
def test_rate_limit_key_is_none_for_invalid_input(identifier):
    assert login_rate_limit_key(identifier) is None


def test_rate_limit_key_does_no_database_access(monkeypatch):
    def no_database(cursor, value):
        raise AssertionError("the rate limit key must not read the database")

    monkeypatch.setattr(authentication, "select_login_account", no_database)
    monkeypatch.setattr(authentication, "select_user", no_database)

    assert login_rate_limit_key(EMAIL) == "sec16.user@example.com"


# 16. CONFIGURATION IS CHECKED BEFORE ANY WORK (L1)


class ConfigLookalike(PasswordHashingConfig):
    pass


@pytest.mark.parametrize(
    "config",
    [None, "config", {"memory_cost_kib": 19456}, object(), ConfigLookalike(19456, 2, 1)],
)
@pytest.mark.parametrize("password", [PASSWORD, WRONG_PASSWORD, "", 5])
def test_non_config_is_refused_before_any_connection_or_argon2(fake_db, good_hash, monkeypatch, config, password):
    add_account(fake_db, 1, verifier=good_hash)
    recorder = VerifyRecorder(monkeypatch)

    with pytest.raises(PasswordConfigError):
        authenticate_password(EMAIL, password, fake_db.connect, fake_db.connect, config)

    assert fake_db.connections == []
    assert recorder.calls == []


# 17. OUTCOME CONTRACT (L4)


@pytest.mark.parametrize(
    "reason, result",
    [
        ("verified", object()),
        ("verified", {"user_id": 1}),
        ("bogus", None),
        ("", None),
        ("VERIFIED", None),
        ("stale_state", make_result()),
    ],
)
def test_outcome_refuses_unknown_reason_or_wrong_result_type(reason, result):
    with pytest.raises(ValueError):
        PasswordAuthenticationOutcome(reason, result)
