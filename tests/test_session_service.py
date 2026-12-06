"""Session service on real PostgreSQL (SEC-17).

The service runs with the "auth" runtime role of runtime_roles for every
session step. Seeding, committed concurrent changes and the owner checks use
the owner connection of the test database (autocommit). The application
account is used for the users service and for the least privilege checks.
Every test uses its own temporary test database and disposable login roles.
Synthetic data only: no real person, email or verifier.

Concurrency is made deterministic: a change is committed by a separate
connection right before the statement of the service runs (the statement is
wrapped), or the invariants are checked after all threads have finished.

Single use is durable (SEC-25): the transaction of issue_session consumes a
stored challenge and records the accepted TOTP time step before the session
row is written, so a second MfaEvidence for the same challenge or the same
step cannot issue another session. The helpers below seed an authenticator and
a challenge with the owner connection.
"""

import threading
from datetime import datetime
from datetime import timedelta
from datetime import timezone

import psycopg
import pytest

from carelog.database import postgres_permissions
from carelog.database.repositories.advance_auth_generation import advance_auth_generation
from carelog.database.repositories.auth_statement import AuthStatementError
from carelog.database.repositories.delete_expired_auth_records import (
    delete_expired_auth_records,
)
from carelog.database.repositories.delete_password_credential import (
    delete_password_credential,
)
from carelog.database.repositories.insert_account_auth_state import (
    insert_account_auth_state,
)
from carelog.database.repositories.insert_authenticated_session import (
    insert_authenticated_session,
)
from carelog.database.repositories.insert_password_credential import (
    insert_password_credential,
)
from carelog.database.repositories.select_session_state import select_session_state
from carelog.database.repositories.update_password_credential import (
    update_password_credential,
)
from carelog.security import password_authentication as authentication
from carelog.security import session_service as service
from carelog.security.passwords import hash_password
from carelog.security.password_authentication import PasswordAuthenticationResult
from carelog.security.session_policy import ASSURANCE_AAL1
from carelog.security.session_policy import ASSURANCE_AAL2
from carelog.security.session_policy import ASSURANCE_AAL3
from carelog.security.session_policy import DEVELOPMENT_POLICY
from carelog.security.session_policy import SessionPolicy
from carelog.security.session_policy import to_database_time
from carelog.security.tokens import generate_token
from carelog.security.tokens import hash_token
from carelog.security.totp import get_time_step
from carelog.services.users import deactivate_user
from carelog.services.users import update_user
from tests.postgres_helpers import assert_postgres_error
from tests.postgres_helpers import insert_user
from tests.test_auth_runtime_roles import runtime_roles
from tests.test_postgres_permissions import app_database
from tests.test_postgres_permissions import app_users
from tests.test_postgres_permissions import get_table_owner


PASSWORD = "synthetic sec17 passphrase 1"
OTHER_PASSWORD = "synthetic sec17 passphrase 2"
EMAIL = "sec17.user@example.com"
OTHER_EMAIL = "sec17.other@example.com"
BROKEN_PASSWORD = "synthetic sec17 broken 1"

# A synthetic argon2id verifier text. The database checks only its prefix.
VERIFIER = "$argon2id$v=19$m=19456,t=2,p=1$" + "A" * 22 + "$" + "A" * 43
OTHER_VERIFIER = "$argon2id$v=19$m=19456,t=2,p=1$" + "B" * 22 + "$" + "B" * 43

POLICY = DEVELOPMENT_POLICY
WIDE_POLICY = SessionPolicy(
    absolute_lifetime=timedelta(hours=8),
    max_active_sessions=20,
    minimum_issue_assurance=ASSURANCE_AAL2,
    max_issue_attempts=3,
)

CHANGE_SCENARIOS = (
    "generation",
    "deactivated",
    "password_changed",
    "credential_deleted",
    "credential_recreated_same_verifier",
)

EVIDENCE_REFUSALS = (
    "none",
    "true",
    "dict",
    "object",
    "string",
    "other_user",
    "other_generation",
    "expired",
    "aal1",
)


class FakeClock:
    # A clock that tests advance. It returns an aware UTC datetime.
    def __init__(self, start):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, delta):
        self.now = self.now + delta


class Environment:
    # The owner cursor (autocommit), the database name and the account factories
    def __init__(
        self,
        cursor,
        database,
        connect_as_app,
        connect_as_auth,
        app_user,
        auth_role,
        connect_to_test_postgres,
    ):
        self.cursor = cursor
        self.database = database
        self.connect_as_app = connect_as_app
        self.connect_as_auth = connect_as_auth
        self.app_user = app_user
        self.auth_role = auth_role
        self.connect_to_test_postgres = connect_to_test_postgres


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


class CommitThenFailConnection:
    # Performs the real commit, then fails as if the answer was lost
    def __init__(self, connection):
        self.connection = connection
        self.closed = False

    def cursor(self):
        return self.connection.cursor()

    def commit(self):
        self.connection.commit()
        raise psycopg.OperationalError("synthetic answer lost after commit")

    def rollback(self):
        self.connection.rollback()

    def close(self):
        self.closed = True
        self.connection.close()


@pytest.fixture
def clock():
    return FakeClock(datetime.now(timezone.utc).replace(microsecond=0))


@pytest.fixture
def env(migrated_cursor, app_database, runtime_roles, connect_to_test_postgres):
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))

    owner, create_role = runtime_roles
    auth_role, connect_as_auth = create_role("auth")

    database = cursor.connection.info.dbname
    return Environment(
        cursor,
        database,
        connect_as_app,
        connect_as_auth,
        app_user,
        auth_role,
        connect_to_test_postgres,
    )


# HELPERS


def seed_authenticator(cursor, clock, user_id, revoke_others=True):
    # An active authenticator. By default older active authenticators of the
    # user are revoked first, so exactly one stays active. The race tests keep
    # them (revoke_others=False), so every parallel issuer has its own active
    # authenticator and really reaches the session insert. The envelope
    # columns hold placeholder bytes: the session service never opens a seed.
    if revoke_others:
        cursor.execute(
            "SELECT id FROM mfa_authenticators AS a WHERE a.user_id = %s "
            "AND NOT EXISTS (SELECT 1 FROM mfa_authenticator_revocations AS r "
            "WHERE r.authenticator_id = a.id)",
            (user_id,),
        )
        for row in cursor.fetchall():
            cursor.execute(
                "INSERT INTO mfa_authenticator_revocations (authenticator_id) VALUES (%s)",
                (row[0],),
            )
    created_at = to_database_time(clock.now)
    cursor.execute(
        "INSERT INTO mfa_authenticators (user_id, kind, aad_version, dek_id, "
        "provider_id, kek_id, kek_version, wrapped_key, payload, created_at, "
        "enrollment_expires_at) VALUES (%s, 'totp', 1, %s, 'test', 'test', 1, "
        "%s, %s, %s, %s) RETURNING id, version",
        (
            user_id,
            b"\x02" * 16,
            b"\x03" * 8,
            b"\x04" * 8,
            created_at,
            created_at + timedelta(days=1),
        ),
    )
    authenticator_id, version = cursor.fetchone()
    cursor.execute(
        "INSERT INTO mfa_authenticator_activations (authenticator_id, user_id, "
        "sequence) SELECT %s, %s, COALESCE(MAX(sequence), 0) + 1 "
        "FROM mfa_authenticator_activations WHERE user_id = %s",
        (authenticator_id, user_id, user_id),
    )
    return authenticator_id, version


def seed_challenge(cursor, clock, result, digest=None, issued_at=None):
    # A stored challenge for the result of the password step
    if digest is None:
        digest = hash_token(generate_token(), purpose="mfa-challenge")
    if issued_at is None:
        issued_at = clock.now
    cursor.execute(
        "INSERT INTO mfa_challenges (user_id, purpose, challenge_digest, "
        "credential_id, credential_version, auth_generation, issued_at, "
        "expires_at) VALUES (%s, 'mfa-login', %s, %s, %s, %s, %s, %s)",
        (
            result.user_id,
            digest,
            result.credential_id,
            result.credential_version,
            result.auth_generation,
            to_database_time(issued_at),
            to_database_time(issued_at + timedelta(minutes=5)),
        ),
    )
    return digest


def make_evidence(
    clock,
    user_id,
    generation,
    level=ASSURANCE_AAL2,
    expires_in=timedelta(minutes=5),
    **changes,
):
    # Evidence that is not backed by database rows. It is used by the tests
    # that are refused before any database work. Values can be replaced.
    values = {
        "issued_at": clock.now,
        "challenge_digest": b"\x01" * 32,
        "credential_id": 10,
        "credential_version": 1,
        "authenticator_id": 5,
        "authenticator_version": 1,
        "time_step": get_time_step(clock.now),
    }
    for name in changes:
        values[name] = changes[name]
    return service.build_mfa_evidence(
        user_id=user_id,
        auth_generation=generation,
        assurance_level=level,
        expires_at=clock.now + expires_in,
        **values,
    )


def make_backed_evidence(
    env, clock, result, authenticator=None, digest=None, revoke_others=True, **changes
):
    # Evidence for the result, backed by a stored challenge and an active
    # authenticator. A new authenticator is made unless one is given.
    if authenticator is None:
        authenticator = seed_authenticator(
            env.cursor, clock, result.user_id, revoke_others
        )
    digest = seed_challenge(env.cursor, clock, result, digest)
    return make_evidence(
        clock,
        result.user_id,
        result.auth_generation,
        challenge_digest=digest,
        credential_id=result.credential_id,
        credential_version=result.credential_version,
        authenticator_id=authenticator[0],
        authenticator_version=authenticator[1],
        **changes,
    )


def seed_user(cursor, email, is_active=True):
    user_id = insert_user(cursor, email, "worker", is_active)
    insert_account_auth_state(cursor, user_id)
    return user_id


def seed_user_with_credential(cursor, email, verifier=VERIFIER):
    user_id = seed_user(cursor, email)
    insert_password_credential(cursor, user_id, verifier, "argon2id")
    return user_id


def ledger_max(cursor, user_id):
    cursor.execute(
        "SELECT MAX(auth_generation) FROM account_auth_state WHERE user_id = %s",
        (user_id,),
    )
    return cursor.fetchone()[0]


def ledger_rows(cursor, user_id):
    cursor.execute(
        "SELECT auth_generation FROM account_auth_state WHERE user_id = %s ORDER BY auth_generation",
        (user_id,),
    )
    rows = []
    for row in cursor.fetchall():
        rows.append(row[0])
    return rows


def session_count(cursor, user_id):
    cursor.execute("SELECT COUNT(*) FROM sessions WHERE user_id = %s", (user_id,))
    return cursor.fetchone()[0]


def session_id_for(cursor, digest):
    cursor.execute("SELECT id FROM sessions WHERE token_digest = %s", (digest,))
    return cursor.fetchone()[0]


def result_for(cursor, user_id):
    # The result that SEC-16 gives for the current state of the account
    cursor.execute(
        "SELECT id, version FROM password_credentials WHERE user_id = %s",
        (user_id,),
    )
    credential_id, version = cursor.fetchone()
    return PasswordAuthenticationResult(
        user_id=user_id,
        auth_generation=ledger_max(cursor, user_id),
        credential_id=credential_id,
        credential_version=version,
        password_verified=True,
        mfa_required=True,
        rehash_required=False,
    )


def issue(env, result, clock, policy=POLICY, connect=None):
    evidence = make_backed_evidence(env, clock, result)
    if connect is None:
        connect = env.connect_as_auth
    return service.issue_session(result, evidence, connect, policy, clock)


def issue_token(env, result, clock, policy=POLICY):
    outcome = issue(env, result, clock, policy)
    assert outcome.reason == service.REASON_ISSUED
    return outcome.issued.token


def validate(env, token, clock, policy=POLICY, required=ASSURANCE_AAL2):
    return service.validate_session(token, env.connect_as_auth, policy, clock, required)


def digest_of(token):
    return hash_token(token, purpose="session")


def insert_session_row(cursor, user_id, digest, generation, created_at, expires_at, level=ASSURANCE_AAL2):
    # Direct SQL of the owner, used to create rows that the service would never write
    cursor.execute(
        "INSERT INTO sessions (user_id, token_digest, auth_generation, assurance_level, "
        "created_at, expires_at) VALUES (%s, %s, %s, %s, %s, %s)",
        (
            user_id,
            digest,
            generation,
            level,
            to_database_time(created_at),
            to_database_time(expires_at),
        ),
    )


def apply_change(env, user_id, change):
    # A change that another request committed, made with the owner connection
    cursor = env.cursor
    if change == "generation":
        current = ledger_max(cursor, user_id)
        assert advance_auth_generation(cursor, user_id, current) == current + 1
    elif change == "deactivated":
        cursor.execute("UPDATE users SET is_active = false WHERE id = %s", (user_id,))
    elif change == "password_changed":
        assert update_password_credential(cursor, user_id, 1, OTHER_VERIFIER, "argon2id") is True
    elif change == "credential_deleted":
        assert delete_password_credential(cursor, user_id) is True
    elif change == "credential_recreated_same_verifier":
        assert delete_password_credential(cursor, user_id) is True
        insert_password_credential(cursor, user_id, VERIFIER, "argon2id")


def change_before_insert(monkeypatch, env, user_id, change, insert_function):
    # Commits the change once, right before the wrapped insert statement runs,
    # then runs the real statement (or the given weaker mutant).
    calls = []

    def hooked(cursor, *arguments):
        calls.append(cursor)
        if len(calls) == 1:
            apply_change(env, user_id, change)
        return insert_function(cursor, *arguments)

    monkeypatch.setattr(service, "insert_authenticated_session", hooked)
    return calls


def run_workers(workers):
    # Runs each zero-argument worker in its own thread, all starting together.
    # Each result is ("ok", value) or ("error", exception). The threads are
    # joined before this returns.
    barrier = threading.Barrier(len(workers), timeout=20)
    results = [None] * len(workers)

    def run(index):
        try:
            barrier.wait()
            results[index] = ("ok", workers[index]())
        except Exception as error:
            results[index] = ("error", error)

    threads = []
    for index in range(len(workers)):
        threads.append(threading.Thread(target=run, args=(index,)))
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    for thread in threads:
        assert not thread.is_alive()
    return results


def run_statement(connect, statement, values=()):
    # Runs one statement in autocommit with the given connection
    connection = connect()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        cursor.execute(statement, values)


def record_generated_tokens(monkeypatch):
    real_generate = service.generate_token
    generated = []

    def recording_generate():
        token = real_generate()
        generated.append(token)
        return token

    monkeypatch.setattr(service, "generate_token", recording_generate)
    return generated


def use_app_account(monkeypatch, connect_as_app):
    monkeypatch.setattr("carelog.services.users.get_postgres_connection", connect_as_app)


def assert_secret_free(text, secrets):
    for secret in secrets:
        assert secret not in text


def broken_auth_connect(env):
    # The "auth" login with a wrong password: a real connection failure
    def connect():
        return env.connect_to_test_postgres(
            database=env.database,
            user=env.auth_role,
            password=BROKEN_PASSWORD,
        )

    return connect


# A. ISSUING


def test_issued_token_is_stored_only_as_digest_in_every_column(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    token = issue_token(env, result_for(env.cursor, user_id), clock)

    digest = digest_of(token)
    session_id = session_id_for(env.cursor, digest)
    env.cursor.execute("SELECT * FROM sessions WHERE id = %s", (session_id,))
    columns = []
    for description in env.cursor.description:
        columns.append(description.name)
    row = env.cursor.fetchone()

    assert len(token) == 43
    assert len(columns) >= 6
    for value in row:
        if isinstance(value, bytes):
            assert token.encode("ascii") not in value
        else:
            assert token not in str(value)
    assert row[columns.index("token_digest")] == digest

    env.cursor.execute("SELECT * FROM sessions")
    table_text = repr(env.cursor.fetchall())
    assert token not in table_text
    assert token.encode("ascii") not in table_text.encode("ascii")


def test_issue_returns_descriptor_with_policy_lifetime(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)

    outcome = issue(env, result_for(env.cursor, user_id), clock)

    assert outcome.reason == service.REASON_ISSUED
    assert outcome.external_code == service.EXTERNAL_ISSUED
    descriptor = outcome.issued.descriptor
    assert descriptor.user_id == user_id
    assert descriptor.auth_generation == 1
    assert descriptor.assurance_level == ASSURANCE_AAL2
    assert descriptor.expires_at == clock.now + POLICY.absolute_lifetime
    assert descriptor.session_id == session_id_for(env.cursor, digest_of(outcome.issued.token))


def test_refused_issue_writes_no_session_row(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    result = result_for(env.cursor, user_id)
    env.cursor.execute("UPDATE users SET is_active = false WHERE id = %s", (user_id,))

    outcome = issue(env, result, clock)

    assert outcome.reason == service.REASON_INACTIVE_ACCOUNT
    assert outcome.issued is None
    assert session_count(env.cursor, user_id) == 0


def test_token_is_not_returned_when_the_commit_result_is_unknown(env, clock, monkeypatch):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    result = result_for(env.cursor, user_id)
    generated = record_generated_tokens(monkeypatch)

    def connect_commit_then_fail():
        return CommitThenFailConnection(env.connect_as_auth())

    with pytest.raises(service.SessionCommitUnknownError) as error:
        issue(env, result, clock, connect=connect_commit_then_fail)

    assert len(generated) == 1
    assert_secret_free(str(error.value) + repr(error.value) + repr(error.value.args), generated)
    assert_token_not_in_frames(error.value, generated[0])
    # The row may exist (the commit happened), but no caller holds its token
    assert session_count(env.cursor, user_id) == 1
    assert session_id_for(env.cursor, digest_of(generated[0])) > 0


def collect_frame_values(traceback):
    # Local values of the service frames of a traceback, one level into dicts
    values = []
    current = traceback
    while current is not None:
        if current.tb_frame.f_code.co_filename == service.__file__:
            for value in current.tb_frame.f_locals.values():
                if isinstance(value, dict):
                    for item in value.values():
                        values.append(item)
                values.append(value)
        current = current.tb_next
    return values


def assert_token_not_in_frames(error, token):
    for value in collect_frame_values(error.__traceback__):
        if isinstance(value, str):
            assert token not in value


# B. ATOMIC CHECKS WITH COMMITTED CONCURRENT CHANGES


@pytest.mark.parametrize("change", CHANGE_SCENARIOS)
def test_change_committed_right_before_the_insert_is_refused(env, clock, monkeypatch, change):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    result = result_for(env.cursor, user_id)
    calls = change_before_insert(monkeypatch, env, user_id, change, insert_authenticated_session)

    outcome = issue(env, result, clock)

    expected = service.REASON_STALE_STATE
    if change == "deactivated":
        expected = service.REASON_INACTIVE_ACCOUNT
    assert len(calls) == 1
    assert outcome.reason == expected
    assert outcome.issued is None
    assert session_count(env.cursor, user_id) == 0


def test_stale_generation_is_not_replaced_by_the_newest_one(env, clock, monkeypatch):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    result = result_for(env.cursor, user_id)
    change_before_insert(monkeypatch, env, user_id, "generation", insert_authenticated_session)

    outcome = issue(env, result, clock)

    assert outcome.reason == service.REASON_STALE_STATE
    assert ledger_rows(env.cursor, user_id) == [1, 2]
    assert session_count(env.cursor, user_id) == 0


def test_credential_of_another_user_is_refused(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    other_id = seed_user_with_credential(env.cursor, OTHER_EMAIL, OTHER_VERIFIER)
    other_result = result_for(env.cursor, other_id)
    forged = PasswordAuthenticationResult(
        user_id=user_id,
        auth_generation=1,
        credential_id=other_result.credential_id,
        credential_version=other_result.credential_version,
        password_verified=True,
        mfa_required=True,
        rehash_required=False,
    )

    outcome = issue(env, forged, clock)

    assert outcome.reason == service.REASON_STALE_STATE
    assert session_count(env.cursor, user_id) == 0
    assert session_count(env.cursor, other_id) == 0


def test_session_limit_refuses_and_writes_nothing(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    one_session = SessionPolicy(timedelta(hours=8), 1, ASSURANCE_AAL2, 3)
    issue_token(env, result_for(env.cursor, user_id), clock, one_session)

    outcome = issue(env, result_for(env.cursor, user_id), clock, one_session)

    assert outcome.reason == service.REASON_NOT_ISSUED
    assert session_count(env.cursor, user_id) == 1


def test_revoked_and_expired_sessions_do_not_count_toward_the_limit(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    one_session = SessionPolicy(timedelta(hours=8), 1, ASSURANCE_AAL2, 3)
    first = issue_token(env, result_for(env.cursor, user_id), clock, one_session)
    assert service.revoke_session(first, env.connect_as_auth, one_session) is True

    second = issue_token(env, result_for(env.cursor, user_id), clock, one_session)
    # The check constraint needs expires_at after created_at, so both move back
    env.cursor.execute(
        "UPDATE sessions SET created_at = %s, expires_at = %s WHERE token_digest = %s",
        (
            to_database_time(clock.now - timedelta(hours=9)),
            to_database_time(clock.now - timedelta(hours=1)),
            digest_of(second),
        ),
    )

    third = issue(env, result_for(env.cursor, user_id), clock, one_session)

    assert third.reason == service.REASON_ISSUED
    assert session_count(env.cursor, user_id) == 3


def test_concurrent_issue_and_revoke_all_leaves_no_valid_session(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    result = result_for(env.cursor, user_id)

    def make_issuer():
        # The rows of the evidence are seeded here, in the main thread. The
        # worker only calls the service.
        evidence = make_backed_evidence(env, clock, result, revoke_others=False)

        def issuer():
            return service.issue_session(
                result, evidence, env.connect_as_auth, WIDE_POLICY, clock
            )

        return issuer

    def revoker():
        return service.revoke_all_sessions(user_id, env.connect_as_auth, WIDE_POLICY)

    workers = []
    for _ in range(4):
        workers.append(make_issuer())
    workers.append(revoker)
    results = run_workers(workers)

    for kind, value in results:
        assert kind == "ok"
    assert isinstance(results[4][1], int)
    assert ledger_max(env.cursor, user_id) == 2

    issued_tokens = []
    for index in range(4):
        outcome = results[index][1]
        assert outcome.reason in service.ISSUE_REASONS
        if outcome.issued is not None:
            issued_tokens.append(outcome.issued.token)

    # Every session of the older generation is dead, also the concurrent ones
    for token in issued_tokens:
        assert validate(env, token, clock, WIDE_POLICY).valid is False


def test_concurrent_issue_and_generation_bump_stops_every_older_session(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    result = result_for(env.cursor, user_id)

    def make_issuer():
        # The rows of the evidence are seeded here, in the main thread. The
        # worker only calls the service.
        evidence = make_backed_evidence(env, clock, result, revoke_others=False)

        def issuer():
            return service.issue_session(
                result, evidence, env.connect_as_auth, WIDE_POLICY, clock
            )

        return issuer

    def bumper():
        connection = env.connect_as_auth()
        try:
            with connection.cursor() as cursor:
                generation = advance_auth_generation(cursor, user_id, 1)
            connection.commit()
            return generation
        finally:
            connection.close()

    workers = []
    for _ in range(3):
        workers.append(make_issuer())
    workers.append(bumper)
    results = run_workers(workers)

    for kind, value in results:
        assert kind == "ok"
    assert results[3][1] == 2
    current = ledger_max(env.cursor, user_id)
    assert current == 2

    for index in range(3):
        outcome = results[index][1]
        if outcome.issued is not None:
            checked = validate(env, outcome.issued.token, clock, WIDE_POLICY)
            # A valid session must be of the current generation; here none is
            assert checked.valid is False


# C. MFA BOUNDARY


@pytest.mark.parametrize("kind", EVIDENCE_REFUSALS)
def test_every_non_mfa_evidence_is_refused_without_connection_or_row(env, clock, kind):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    other_id = seed_user_with_credential(env.cursor, OTHER_EMAIL, OTHER_VERIFIER)
    result = result_for(env.cursor, user_id)
    tracker = ConnectionTracker(env.connect_as_auth)

    evidence = None
    if kind == "true":
        evidence = True
    if kind == "dict":
        evidence = {"user_id": user_id, "aal": "aal2"}
    if kind == "object":
        evidence = object()
    if kind == "string":
        evidence = "aal2"
    if kind == "other_user":
        evidence = make_evidence(clock, other_id, 1)
    if kind == "other_generation":
        evidence = make_evidence(clock, user_id, 2)
    if kind == "expired":
        evidence = make_evidence(clock, user_id, 1, expires_in=timedelta(seconds=-1))
    if kind == "aal1":
        evidence = make_evidence(clock, user_id, 1, level=ASSURANCE_AAL1)

    outcome = service.issue_session(result, evidence, tracker, POLICY, clock)

    assert outcome.issued is None
    assert outcome.reason in (service.REASON_MFA_REQUIRED, service.REASON_INVALID_EVIDENCE, service.REASON_STALE_STATE)
    assert tracker.connections == []
    assert session_count(env.cursor, user_id) == 0


def test_evidence_stays_used_after_a_failed_first_attempt(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    result = result_for(env.cursor, user_id)
    evidence = make_backed_evidence(env, clock, result)

    with pytest.raises(service.SessionUnavailableError) as error:
        service.issue_session(result, evidence, broken_auth_connect(env), POLICY, clock)

    assert error.value.code == service.UNAVAILABLE_DATABASE

    tracker = ConnectionTracker(env.connect_as_auth)
    second = service.issue_session(result, evidence, tracker, POLICY, clock)

    assert second.reason == service.REASON_INVALID_EVIDENCE
    assert tracker.connections == []
    assert session_count(env.cursor, user_id) == 0


def test_challenge_gives_at_most_one_session_across_evidence_objects(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    result = result_for(env.cursor, user_id)
    authenticator = seed_authenticator(env.cursor, clock, user_id)
    digest = seed_challenge(env.cursor, clock, result)

    outcomes = []
    for step_offset in (0, 1):
        evidence = make_backed_evidence_for_challenge(
            env, clock, result, authenticator, digest, step_offset
        )
        outcomes.append(service.issue_session(result, evidence, env.connect_as_auth, POLICY, clock))

    assert outcomes[0].reason == service.REASON_ISSUED
    assert outcomes[1].reason == service.REASON_INVALID_EVIDENCE
    assert session_count(env.cursor, user_id) == 1


def test_time_step_cannot_be_used_twice_with_different_challenges(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    result = result_for(env.cursor, user_id)
    authenticator = seed_authenticator(env.cursor, clock, user_id)

    first = service.issue_session(
        result,
        make_backed_evidence(env, clock, result, authenticator),
        env.connect_as_auth,
        POLICY,
        clock,
    )
    second = service.issue_session(
        result,
        make_backed_evidence(env, clock, result, authenticator),
        env.connect_as_auth,
        POLICY,
        clock,
    )

    assert first.reason == service.REASON_ISSUED
    assert second.reason == service.REASON_INVALID_EVIDENCE
    assert session_count(env.cursor, user_id) == 1


def make_backed_evidence_for_challenge(env, clock, result, authenticator, digest, step_offset):
    # A new evidence object for an existing challenge. The step differs, so
    # only the single use of the challenge can refuse it.
    return make_evidence(
        clock,
        result.user_id,
        result.auth_generation,
        challenge_digest=digest,
        credential_id=result.credential_id,
        credential_version=result.credential_version,
        authenticator_id=authenticator[0],
        authenticator_version=authenticator[1],
        time_step=get_time_step(clock.now) + step_offset,
    )


def test_end_to_end_password_then_mfa_issues_and_validates(env, clock):
    good_hash = hash_password(PASSWORD)
    user_id = seed_user(env.cursor, EMAIL)
    insert_password_credential(env.cursor, user_id, good_hash, "argon2id")

    password_outcome = authentication.authenticate_password(
        EMAIL, PASSWORD, env.connect_as_app, env.connect_as_auth
    )
    assert password_outcome.authenticated is True
    result = password_outcome.result

    password_only = service.issue_session(result, None, env.connect_as_auth, POLICY, clock)
    assert password_only.reason == service.REASON_MFA_REQUIRED
    assert session_count(env.cursor, user_id) == 0

    issued = issue(env, result, clock)
    assert issued.reason == service.REASON_ISSUED
    checked = validate(env, issued.issued.token, clock)
    assert checked.valid is True
    assert checked.descriptor.user_id == user_id


# D. VALIDATION


class CountingCursor:
    # Wraps a real cursor and records every statement that it runs
    def __init__(self, cursor, statements):
        self.cursor = cursor
        self.statements = statements

    def __enter__(self):
        return self

    def __exit__(self, exc_type, error, traceback):
        return self.cursor.__exit__(exc_type, error, traceback)

    def execute(self, query, params=()):
        self.statements.append(query)
        return self.cursor.execute(query, params)

    def fetchone(self):
        return self.cursor.fetchone()


class CountingConnection:
    def __init__(self, connection, statements):
        self.connection = connection
        self.statements = statements

    def cursor(self):
        return CountingCursor(self.connection.cursor(), self.statements)

    def commit(self):
        self.connection.commit()

    def rollback(self):
        self.connection.rollback()

    def close(self):
        self.connection.close()


def with_generation(result, generation):
    return PasswordAuthenticationResult(
        user_id=result.user_id,
        auth_generation=generation,
        credential_id=result.credential_id,
        credential_version=result.credential_version,
        password_verified=True,
        mfa_required=True,
        rehash_required=False,
    )


def test_valid_session_is_described_without_token_or_digest(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    token = issue_token(env, result_for(env.cursor, user_id), clock)

    outcome = validate(env, token, clock)

    assert outcome.reason == service.REASON_VALID
    assert outcome.external_code == service.EXTERNAL_VALID
    assert outcome.descriptor.user_id == user_id
    assert outcome.descriptor.auth_generation == 1
    assert token not in repr(outcome)


def test_validation_uses_exactly_one_statement_against_postgres(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    token = issue_token(env, result_for(env.cursor, user_id), clock)
    statements = []

    def connect_counting():
        return CountingConnection(env.connect_as_auth(), statements)

    outcome = service.validate_session(token, connect_counting, POLICY, clock)

    assert outcome.valid is True
    assert len(statements) == 1


def test_unknown_token_is_not_found_with_one_connection(env, clock):
    tracker = ConnectionTracker(env.connect_as_auth)

    outcome = service.validate_session(generate_token(), tracker, POLICY, clock)

    assert outcome.reason == service.REASON_NOT_FOUND
    assert outcome.external_code == service.EXTERNAL_INVALID
    assert len(tracker.connections) == 1
    assert tracker.all_closed()


def test_expired_by_clock_is_refused(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    token = issue_token(env, result_for(env.cursor, user_id), clock)
    clock.advance(POLICY.absolute_lifetime + timedelta(seconds=1))

    outcome = validate(env, token, clock)

    assert outcome.reason == service.REASON_EXPIRED


def test_expired_by_policy_although_stored_expiry_is_far_in_the_future(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    token = generate_token()
    insert_session_row(
        env.cursor,
        user_id,
        digest_of(token),
        1,
        clock.now - timedelta(hours=9),
        clock.now + timedelta(days=365),
    )

    outcome = validate(env, token, clock)

    assert outcome.reason == service.REASON_EXPIRED


def test_stricter_policy_expires_a_session_with_a_longer_stored_expiry(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    token = issue_token(env, result_for(env.cursor, user_id), clock)
    clock.advance(timedelta(minutes=2))
    strict = SessionPolicy(timedelta(minutes=1), 5, ASSURANCE_AAL2, 3)

    outcome = validate(env, token, clock, strict)

    assert outcome.reason == service.REASON_EXPIRED


def test_revoked_session_is_refused(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    token = issue_token(env, result_for(env.cursor, user_id), clock)
    assert service.revoke_session(token, env.connect_as_auth, POLICY) is True

    outcome = validate(env, token, clock)

    assert outcome.reason == service.REASON_REVOKED


def test_deactivated_user_makes_old_sessions_invalid(env, clock, app_users, monkeypatch):
    for user_id in app_users.values():
        insert_account_auth_state(env.cursor, user_id)
    worker = app_users["worker"]
    insert_password_credential(env.cursor, worker, VERIFIER, "argon2id")
    token = issue_token(env, result_for(env.cursor, worker), clock)
    use_app_account(monkeypatch, env.connect_as_app)

    assert deactivate_user(app_users["admin"], worker) is True

    outcome = validate(env, token, clock)
    assert outcome.reason == service.REASON_INACTIVE_ACCOUNT
    assert outcome.external_code == service.EXTERNAL_INVALID


def test_role_change_through_user_service_stops_old_sessions(env, clock, app_users, monkeypatch):
    for user_id in app_users.values():
        insert_account_auth_state(env.cursor, user_id)
    worker = app_users["worker"]
    insert_password_credential(env.cursor, worker, VERIFIER, "argon2id")
    token = issue_token(env, result_for(env.cursor, worker), clock)
    use_app_account(monkeypatch, env.connect_as_app)

    assert update_user(app_users["admin"], worker, {"role": "admin"}) is True

    outcome = validate(env, token, clock)
    assert outcome.reason == service.REASON_STALE_GENERATION


def test_password_change_with_generation_bump_stops_old_sessions(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    old_result = result_for(env.cursor, user_id)
    token = issue_token(env, old_result, clock)

    apply_change(env, user_id, "password_changed")
    current = ledger_max(env.cursor, user_id)
    assert advance_auth_generation(env.cursor, user_id, current) == current + 1

    assert validate(env, token, clock).reason == service.REASON_STALE_GENERATION
    assert issue(env, old_result, clock).reason == service.REASON_STALE_STATE


def test_assurance_below_the_required_level_is_refused(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    token = issue_token(env, result_for(env.cursor, user_id), clock)

    too_high = validate(env, token, clock, required=ASSURANCE_AAL3)
    enough = validate(env, token, clock, required=ASSURANCE_AAL2)

    assert too_high.reason == service.REASON_ASSURANCE_TOO_LOW
    assert enough.valid is True


def test_unknown_required_assurance_is_refused_before_any_connection(env, clock):
    tracker = ConnectionTracker(env.connect_as_auth)

    with pytest.raises(ValueError) as error:
        service.validate_session(generate_token(), tracker, POLICY, clock, "aal9")

    assert str(error.value) == service.ARGUMENT_ERROR
    assert tracker.connections == []


def test_every_refusal_has_the_same_external_code(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    token = issue_token(env, result_for(env.cursor, user_id), clock)
    assert validate(env, token, clock).external_code == service.EXTERNAL_VALID

    assert service.revoke_session(token, env.connect_as_auth, POLICY) is True
    refusals = [
        validate(env, token, clock),
        validate(env, generate_token(), clock),
        validate(env, "A" * 42, clock),
    ]
    for outcome in refusals:
        assert outcome.external_code == service.EXTERNAL_INVALID
        assert outcome.descriptor is None


def test_wrong_auth_login_is_unavailable_never_valid(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    token = issue_token(env, result_for(env.cursor, user_id), clock)

    with pytest.raises(service.SessionUnavailableError) as error:
        service.validate_session(token, broken_auth_connect(env), POLICY, clock)

    assert error.value.code == service.UNAVAILABLE_DATABASE
    assert error.value.external_code == service.EXTERNAL_UNAVAILABLE
    assert error.value.__cause__ is None
    assert error.value.__context__ is None


# E. REVOCATION


def test_revoke_is_idempotent_and_unknown_tokens_look_the_same(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    token = issue_token(env, result_for(env.cursor, user_id), clock)

    assert service.revoke_session(token, env.connect_as_auth, POLICY) is True
    assert service.revoke_session(token, env.connect_as_auth, POLICY) is False
    assert service.revoke_session(generate_token(), env.connect_as_auth, POLICY) is False
    assert service.revoke_session("A" * 42, env.connect_as_auth, POLICY) is False
    assert validate(env, token, clock).reason == service.REASON_REVOKED


def test_auth_role_cannot_remove_or_change_a_revocation(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    token = issue_token(env, result_for(env.cursor, user_id), clock)
    assert service.revoke_session(token, env.connect_as_auth, POLICY) is True

    connection = env.connect_as_auth()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        assert_postgres_error(
            cursor, psycopg.errors.InsufficientPrivilege, "DELETE FROM session_revocations"
        )
        assert_postgres_error(
            cursor,
            psycopg.errors.InsufficientPrivilege,
            "UPDATE session_revocations SET revoked_at = CURRENT_TIMESTAMP",
        )
        assert_postgres_error(cursor, psycopg.errors.InsufficientPrivilege, "DELETE FROM sessions")

    assert validate(env, token, clock).reason == service.REASON_REVOKED


def test_maintenance_cleanup_keeps_revocations_of_unexpired_sessions(env, clock, runtime_roles):
    owner, create_role = runtime_roles
    maintenance_role, connect_as_maintenance = create_role("auth_maintenance")
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    revoked = issue_token(env, result_for(env.cursor, user_id), clock)
    assert service.revoke_session(revoked, env.connect_as_auth, POLICY) is True
    active = issue_token(env, result_for(env.cursor, user_id), clock)
    expired = generate_token()
    insert_session_row(
        env.cursor,
        user_id,
        digest_of(expired),
        1,
        clock.now - timedelta(hours=9),
        clock.now - timedelta(hours=1),
    )

    connection = connect_as_maintenance()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        deleted = delete_expired_auth_records(cursor)

    assert deleted["sessions"] == 1
    assert validate(env, revoked, clock).reason == service.REASON_REVOKED
    assert validate(env, active, clock).valid is True
    assert validate(env, expired, clock).reason == service.REASON_NOT_FOUND


def test_validation_starting_after_a_committed_revoke_is_invalid(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    token = issue_token(env, result_for(env.cursor, user_id), clock)
    revoked_event = threading.Event()
    observed = []

    def revoker():
        revoked = service.revoke_session(token, env.connect_as_auth, POLICY)
        # Set only after the revoke returned, so the commit is done
        revoked_event.set()
        return revoked

    def validator():
        for _ in range(20):
            started_after = revoked_event.is_set()
            outcome = validate(env, token, clock)
            observed.append((started_after, outcome.reason))
        return None

    results = run_workers([revoker, validator])

    assert results[0] == ("ok", True)
    assert results[1] == ("ok", None)
    for started_after, reason in observed:
        if started_after:
            assert reason == service.REASON_REVOKED
    assert validate(env, token, clock).reason == service.REASON_REVOKED


def test_revoke_all_marks_every_session_and_appends_one_generation(env, clock):
    user_a = seed_user_with_credential(env.cursor, EMAIL)
    user_b = seed_user_with_credential(env.cursor, OTHER_EMAIL, OTHER_VERIFIER)
    tokens_a = []
    for _ in range(3):
        tokens_a.append(issue_token(env, result_for(env.cursor, user_a), clock, WIDE_POLICY))
    token_b = issue_token(env, result_for(env.cursor, user_b), clock, WIDE_POLICY)

    count = service.revoke_all_sessions(user_a, env.connect_as_auth, WIDE_POLICY)

    assert count == 3
    assert ledger_rows(env.cursor, user_a) == [1, 2]
    for token in tokens_a:
        assert validate(env, token, clock, WIDE_POLICY).reason == service.REASON_REVOKED
    assert validate(env, token_b, clock, WIDE_POLICY).valid is True


def test_second_revoke_all_returns_zero_but_still_appends_a_generation(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    issue_token(env, result_for(env.cursor, user_id), clock, WIDE_POLICY)
    assert service.revoke_all_sessions(user_id, env.connect_as_auth, WIDE_POLICY) == 1

    # Documented behaviour: every call appends a generation, also an idempotent one
    assert service.revoke_all_sessions(user_id, env.connect_as_auth, WIDE_POLICY) == 0
    assert ledger_rows(env.cursor, user_id) == [1, 2, 3]


@pytest.mark.parametrize("bad_id", [True, False, 0, "1", None])
def test_revoke_all_rejects_bad_user_id_without_connection(env, bad_id):
    tracker = ConnectionTracker(env.connect_as_auth)

    with pytest.raises(ValueError):
        service.revoke_all_sessions(bad_id, tracker, POLICY)

    assert tracker.connections == []


def test_revoke_all_for_unknown_user_returns_zero_and_writes_nothing(env):
    assert service.revoke_all_sessions(987654, env.connect_as_auth, POLICY) == 0

    env.cursor.execute("SELECT COUNT(*) FROM account_auth_state WHERE user_id = %s", (987654,))
    assert env.cursor.fetchone()[0] == 0


def test_concurrent_revoke_all_never_loses_or_duplicates_a_generation(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    issue_token(env, result_for(env.cursor, user_id), clock, WIDE_POLICY)
    issue_token(env, result_for(env.cursor, user_id), clock, WIDE_POLICY)

    def make_revoker():
        def revoker():
            return service.revoke_all_sessions(user_id, env.connect_as_auth, WIDE_POLICY)

        return revoker

    workers = []
    for _ in range(5):
        workers.append(make_revoker())
    results = run_workers(workers)

    successes = 0
    revoked_total = 0
    for kind, value in results:
        if kind == "ok":
            successes += 1
            revoked_total += value
        else:
            # A bounded conflict is the only allowed failure
            assert isinstance(value, service.SessionUnavailableError)
            assert value.code == service.UNAVAILABLE_CONFLICT

    assert successes >= 1
    assert ledger_rows(env.cursor, user_id) == list(range(1, successes + 2))
    assert revoked_total == 2


# G. LEAST PRIVILEGE


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE sessions SET assurance_level = 'aal3'",
        "DELETE FROM sessions",
        "UPDATE account_auth_state SET auth_generation = 9",
        "DELETE FROM account_auth_state",
        "DELETE FROM session_revocations",
    ],
)
def test_auth_role_cannot_change_or_remove_session_state(env, clock, statement):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    issue_token(env, result_for(env.cursor, user_id), clock)

    connection = env.connect_as_auth()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        assert_postgres_error(cursor, psycopg.errors.InsufficientPrivilege, statement)


@pytest.mark.parametrize(
    "statement",
    [
        "SELECT * FROM sessions",
        "SELECT * FROM session_revocations",
        "SELECT * FROM password_credentials",
        "SELECT verifier FROM password_credentials",
        "DELETE FROM session_revocations",
        "INSERT INTO sessions (user_id) VALUES (1)",
    ],
)
def test_application_role_cannot_touch_session_or_credential_tables(env, statement):
    connection = env.connect_as_app()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        assert_postgres_error(cursor, psycopg.errors.InsufficientPrivilege, statement)


@pytest.mark.parametrize("capability", ["identity", "auth_maintenance", "mfa"])
def test_other_runtime_roles_are_denied_the_session_statements(env, clock, runtime_roles, capability):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role(capability)
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    digest = digest_of(generate_token())
    expires_at = clock.now + POLICY.absolute_lifetime

    connection = connect_as_role()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        with pytest.raises(AuthStatementError) as insert_error:
            insert_authenticated_session(
                cursor, user_id, 1, 1, 1, digest, ASSURANCE_AAL2, to_database_time(expires_at), 5
            )
        assert insert_error.value.sqlstate == psycopg.errors.InsufficientPrivilege.sqlstate

        with pytest.raises(AuthStatementError) as select_error:
            select_session_state(cursor, digest)
        assert select_error.value.sqlstate == psycopg.errors.InsufficientPrivilege.sqlstate

    assert session_count(env.cursor, user_id) == 0


@pytest.mark.parametrize("capability", ["identity", "auth_maintenance", "mfa", "application"])
def test_wrong_role_in_the_service_fails_closed(env, clock, runtime_roles, capability):
    owner, create_role = runtime_roles
    if capability == "application":
        connect = env.connect_as_app
    else:
        role, connect = create_role(capability)
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    result = result_for(env.cursor, user_id)

    with pytest.raises(service.SessionUnavailableError) as issue_error:
        issue(env, result, clock, connect=connect)
    assert issue_error.value.code == service.UNAVAILABLE_DATABASE
    assert session_count(env.cursor, user_id) == 0

    with pytest.raises(service.SessionUnavailableError) as validate_error:
        service.validate_session(generate_token(), connect, POLICY, clock)
    assert validate_error.value.code == service.UNAVAILABLE_DATABASE


# H. SEC-14 OPEN FINDINGS (explicit, visible)


@pytest.mark.xfail(
    strict=True,
    raises=pytest.fail.Exception,
    reason="SEC-14 open: the auth role can append a ledger row at the BIGINT maximum",
)
def test_auth_role_cannot_append_generation_at_bigint_maximum(env):
    # Any database error is the secure outcome; only "no error" is the open finding
    user_id = seed_user(env.cursor, EMAIL)

    connection = env.connect_as_auth()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        with pytest.raises(psycopg.Error):
            cursor.execute(
                "INSERT INTO account_auth_state (user_id, auth_generation) "
                "VALUES (%s, 9223372036854775807)",
                (user_id,),
            )


@pytest.mark.xfail(
    strict=True,
    raises=pytest.fail.Exception,
    reason="SEC-14 open: the auth role can insert a session with a future generation",
)
def test_auth_role_cannot_insert_session_with_future_generation(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)

    connection = env.connect_as_auth()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        with pytest.raises(psycopg.Error):
            cursor.execute(
                "INSERT INTO sessions (user_id, token_digest, auth_generation, "
                "assurance_level, expires_at) VALUES (%s, %s, 2, 'aal2', %s)",
                (
                    user_id,
                    digest_of(generate_token()),
                    to_database_time(clock.now + POLICY.absolute_lifetime),
                ),
            )


def test_session_with_unsafe_generation_is_integrity_error_service_mitigation(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    token = generate_token()
    over = service.MAX_SAFE_GENERATION + 1
    insert_session_row(
        env.cursor,
        user_id,
        digest_of(token),
        over,
        clock.now,
        clock.now + POLICY.absolute_lifetime,
    )

    assert validate(env, token, clock).reason == service.REASON_INTEGRITY_ERROR


def test_session_inserted_with_future_generation_does_not_validate_now(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    token = generate_token()
    # Known open finding (SEC-14): this row is accepted by the database. Nothing
    # ties the session generation to an existing ledger row. Once a legitimate
    # bump makes generation 2 the current one, this session WOULD validate.
    insert_session_row(
        env.cursor,
        user_id,
        digest_of(token),
        2,
        clock.now,
        clock.now + POLICY.absolute_lifetime,
    )

    assert validate(env, token, clock).reason == service.REASON_STALE_GENERATION


def test_generation_at_the_safe_maximum_is_an_integrity_error(env, clock):
    # Regression of the corrected boundary: the limit is ">=", as documented
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    token = generate_token()
    maximum = service.MAX_SAFE_GENERATION
    env.cursor.execute(
        "INSERT INTO account_auth_state (user_id, auth_generation) VALUES (%s, %s)",
        (user_id, maximum),
    )
    insert_session_row(
        env.cursor,
        user_id,
        digest_of(token),
        maximum,
        clock.now,
        clock.now + POLICY.absolute_lifetime,
    )

    assert validate(env, token, clock).reason == service.REASON_INTEGRITY_ERROR

    tracker = ConnectionTracker(env.connect_as_auth)
    at_maximum = with_generation(result_for(env.cursor, user_id), maximum)
    assert issue(env, at_maximum, clock, connect=tracker).reason == service.REASON_STALE_STATE
    assert tracker.connections == []


def test_generation_above_the_safe_maximum_stops_issue_and_keeps_revocation(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    old_result = result_for(env.cursor, user_id)
    token = issue_token(env, old_result, clock, WIDE_POLICY)
    over = service.MAX_SAFE_GENERATION + 1
    env.cursor.execute(
        "INSERT INTO account_auth_state (user_id, auth_generation) VALUES (%s, %s)",
        (user_id, over),
    )

    assert validate(env, token, clock, WIDE_POLICY).reason == service.REASON_INTEGRITY_ERROR
    assert issue(env, old_result, clock, WIDE_POLICY).reason == service.REASON_STALE_STATE

    tracker = ConnectionTracker(env.connect_as_auth)
    unsafe = with_generation(old_result, over)
    outcome = issue(env, unsafe, clock, WIDE_POLICY, connect=tracker)
    assert outcome.reason == service.REASON_STALE_STATE
    assert tracker.connections == []
    assert session_count(env.cursor, user_id) == 1

    count = service.revoke_all_sessions(user_id, env.connect_as_auth, WIDE_POLICY)
    assert count == 1
    assert validate(env, token, clock, WIDE_POLICY).reason == service.REASON_REVOKED
    assert ledger_rows(env.cursor, user_id) == [1, over]


# I. MUTATION GUARDS (the real checks must reject what the mutant accepts)


def test_mutation_without_generation_check_validates_stale_session(env, clock, monkeypatch):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    token = issue_token(env, result_for(env.cursor, user_id), clock)
    apply_change(env, user_id, "generation")

    assert validate(env, token, clock).reason == service.REASON_STALE_GENERATION

    original_judge = service._judge_session

    def judge_without_generation(state, policy, now, required_assurance):
        patched = dict(state)
        patched["current_generation"] = state["auth_generation"]
        return original_judge(patched, policy, now, required_assurance)

    monkeypatch.setattr(service, "_judge_session", judge_without_generation)

    assert validate(env, token, clock).valid is True


def test_mutation_without_revocation_check_validates_revoked_session(env, clock, monkeypatch):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    token = issue_token(env, result_for(env.cursor, user_id), clock)
    assert service.revoke_session(token, env.connect_as_auth, POLICY) is True

    assert validate(env, token, clock).reason == service.REASON_REVOKED

    original_judge = service._judge_session

    def judge_without_revocation(state, policy, now, required_assurance):
        patched = dict(state)
        patched["revoked_at"] = None
        return original_judge(patched, policy, now, required_assurance)

    monkeypatch.setattr(service, "_judge_session", judge_without_revocation)

    assert validate(env, token, clock).valid is True


def weak_insert(cursor, user_id, credential_id, credential_version, expected_generation,
                token_digest, assurance_level, expires_at, max_active_sessions):
    # Mutant: no check of the account, the credential, the generation or the limit
    cursor.execute(
        "INSERT INTO sessions (user_id, token_digest, auth_generation, assurance_level, expires_at) "
        "SELECT %s, %s, MAX(auth_generation), %s, %s "
        "FROM account_auth_state WHERE user_id = %s "
        "RETURNING id, created_at",
        (user_id, token_digest, assurance_level, expires_at, user_id),
    )
    row = cursor.fetchone()
    return (row[0], row[1])


@pytest.mark.parametrize("change", CHANGE_SCENARIOS)
def test_mutation_weak_insert_wrongly_issues_after_a_stale_change(env, clock, monkeypatch, change):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    result = result_for(env.cursor, user_id)
    change_before_insert(monkeypatch, env, user_id, change, weak_insert)

    outcome = issue(env, result, clock)

    # The weak statement issues, so the stale scenarios of section B are sensitive
    assert outcome.reason == service.REASON_ISSUED


# M1. THE SESSION LIMIT COUNTS ONLY THE CURRENT GENERATION


def test_limit_counts_only_sessions_of_the_current_generation(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    old_tokens = []
    for _ in range(POLICY.max_active_sessions):
        old_tokens.append(issue_token(env, result_for(env.cursor, user_id), clock))
    assert issue(env, result_for(env.cursor, user_id), clock).reason == service.REASON_NOT_ISSUED

    # A new generation by a legitimate bump: the old sessions stay in the table
    current = ledger_max(env.cursor, user_id)
    assert advance_auth_generation(env.cursor, user_id, current) == current + 1

    fresh = issue(env, result_for(env.cursor, user_id), clock)

    assert fresh.reason == service.REASON_ISSUED
    assert session_count(env.cursor, user_id) == POLICY.max_active_sessions + 1
    for token in old_tokens:
        assert validate(env, token, clock).reason == service.REASON_STALE_GENERATION


# L4. DEFAULT REQUIRED ASSURANCE IS AAL2


def test_aal1_session_needs_an_explicit_aal1_requirement(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    token = generate_token()
    insert_session_row(
        env.cursor,
        user_id,
        digest_of(token),
        1,
        clock.now,
        clock.now + POLICY.absolute_lifetime,
        level=ASSURANCE_AAL1,
    )

    assert validate(env, token, clock).reason == service.REASON_ASSURANCE_TOO_LOW
    assert validate(env, token, clock, required=ASSURANCE_AAL1).valid is True


# L5. ONLY UNEXPIRED SESSIONS ARE REVOKED


def insert_expired_session(env, user_id, token, clock):
    insert_session_row(
        env.cursor,
        user_id,
        digest_of(token),
        1,
        clock.now - timedelta(hours=9),
        clock.now - timedelta(hours=1),
    )


def marker_count(cursor, user_id):
    cursor.execute(
        "SELECT COUNT(*) FROM session_revocations AS r "
        "JOIN sessions AS s ON s.id = r.session_id WHERE s.user_id = %s",
        (user_id,),
    )
    return cursor.fetchone()[0]


def test_revoke_session_ignores_an_expired_session_and_writes_no_marker(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    token = generate_token()
    insert_expired_session(env, user_id, token, clock)

    assert service.revoke_session(token, env.connect_as_auth, POLICY) is False
    assert marker_count(env.cursor, user_id) == 0


def test_revoke_all_counts_only_unexpired_sessions(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    active = []
    for _ in range(2):
        active.append(issue_token(env, result_for(env.cursor, user_id), clock, WIDE_POLICY))
    insert_expired_session(env, user_id, generate_token(), clock)

    count = service.revoke_all_sessions(user_id, env.connect_as_auth, WIDE_POLICY)

    assert count == 2
    assert marker_count(env.cursor, user_id) == 2
    assert ledger_rows(env.cursor, user_id) == [1, 2]
    for token in active:
        assert validate(env, token, clock, WIDE_POLICY).reason == service.REASON_REVOKED


def test_expired_session_deleted_during_revoke_all_does_not_raise(env, clock, runtime_roles):
    owner, create_role = runtime_roles
    maintenance_role, connect_as_maintenance = create_role("auth_maintenance")
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    for _ in range(3):
        issue_token(env, result_for(env.cursor, user_id), clock, WIDE_POLICY)
    for _ in range(3):
        insert_expired_session(env, user_id, generate_token(), clock)

    def revoker():
        return service.revoke_all_sessions(user_id, env.connect_as_auth, WIDE_POLICY)

    def cleaner():
        connection = connect_as_maintenance()
        connection.autocommit = True
        try:
            with connection.cursor() as cursor:
                return delete_expired_auth_records(cursor)
        finally:
            connection.close()

    results = run_workers([revoker, cleaner])

    assert results[0] == ("ok", 3)
    assert results[1][0] == "ok"
    assert ledger_rows(env.cursor, user_id) == [1, 2]
    # Only the three unexpired sessions got markers, whatever the cleanup did
    assert marker_count(env.cursor, user_id) == 3
