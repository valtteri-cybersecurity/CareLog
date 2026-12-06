"""Unit tests of the session service (SEC-17). No database.

The repository statements are replaced by fakes in the session service
module, or run on a fake cursor that counts the statements. Connections are
in-memory fakes that record every call. Time comes from a fake clock that the
tests advance. All tokens, verifiers, identifiers and evidence are synthetic.
"""

import ast
import copy
import dataclasses
import inspect
import logging
import pickle
import sys
from datetime import datetime
from datetime import timedelta
from datetime import timezone

import psycopg
import pytest

from carelog.database.repositories.auth_statement import AuthStatementError
from carelog.security import password_authentication as authentication
from carelog.security import session_policy
from carelog.security import session_service as service
from carelog.security.password_authentication import PasswordAuthenticationResult
from carelog.security.session_policy import ASSURANCE_AAL1
from carelog.security.session_policy import ASSURANCE_AAL2
from carelog.security.session_policy import ASSURANCE_AAL3
from carelog.security.session_policy import DEVELOPMENT_POLICY
from carelog.security.session_policy import MAX_EVIDENCE_LIFETIME
from carelog.security.session_policy import SessionPolicy
from carelog.security.session_policy import to_database_time
from carelog.security.totp import get_step_bounds
from carelog.security.tokens import generate_token
from carelog.security.tokens import hash_token


BASE_TIME = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
PASSWORD_SECRET = "SECRET-PASSWORD-SESSION-UNIT"
VERIFIER_SECRET = "$argon2id$v=19$m=19456,t=2,p=1$SECRET-VERIFIER-UNIT"

# Positions of the insert arguments that the service passes to the repository
ARGUMENT_USER_ID = 0
ARGUMENT_CREDENTIAL_ID = 1
ARGUMENT_CREDENTIAL_VERSION = 2
ARGUMENT_GENERATION = 3
ARGUMENT_DIGEST = 4
ARGUMENT_ASSURANCE = 5
ARGUMENT_EXPIRES_AT = 6
ARGUMENT_MAX_SESSIONS = 7

# Tokens of the wrong form. None of them may reach the database.
class StrSubclass(str):
    pass


MALFORMED_TOKENS = (
    "",
    "A" * 42,
    "A" * 44,
    "+" + "A" * 42,
    "/" + "A" * 42,
    "!" + "A" * 42,
    " " + "A" * 41 + " ",
    "A" * 42 + "\x00",
    "A" * 1000000,
    b"A" * 43,
    None,
    12345,
    StrSubclass("A" * 43),
)


class FakeClock:
    # A clock that tests advance. It returns an aware UTC datetime.
    def __init__(self, start):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, delta):
        self.now = self.now + delta


class FakeCursor:
    def __init__(self, connection):
        self.connection = connection

    def __enter__(self):
        return self

    def __exit__(self, exc_type, error, traceback):
        return False

    def execute(self, query, params=()):
        self.connection.execute_count += 1
        if self.connection.execute_error is not None:
            raise self.connection.execute_error

    def fetchone(self):
        return self.connection.row


class FakeConnection:
    # An in-memory connection. It counts its calls and can fail the commit.
    def __init__(self, commit_error, row, execute_error=None):
        self.commit_error = commit_error
        self.row = row
        self.execute_error = execute_error
        self.execute_count = 0
        self.commit_count = 0
        self.rollback_count = 0
        self.closed = False

    def cursor(self):
        return FakeCursor(self)

    def commit(self):
        self.commit_count += 1
        if self.commit_error is not None:
            raise self.commit_error

    def rollback(self):
        self.rollback_count += 1

    def close(self):
        self.closed = True


class ConnectionFactory:
    # Each call returns a NEW fake connection, and every connection is kept.
    def __init__(self, commit_error=None, row=None, connect_error=None, execute_error=None):
        self.commit_error = commit_error
        self.row = row
        self.connect_error = connect_error
        self.execute_error = execute_error
        self.attempts = 0
        self.connections = []

    def __call__(self):
        self.attempts += 1
        if self.connect_error is not None:
            raise self.connect_error
        connection = FakeConnection(self.commit_error, self.row, self.execute_error)
        self.connections.append(connection)
        return connection

    def all_closed(self):
        closed = True
        for connection in self.connections:
            if not connection.closed:
                closed = False
        return closed


class FakeInsert:
    # Replaces insert_authenticated_session in the service module. The list
    # holds one item per call: a return value or an exception to raise. The
    # last item is used for every later call.
    def __init__(self, items):
        self.items = items
        self.calls = []

    def __call__(self, cursor, *arguments):
        self.calls.append(arguments)
        index = len(self.calls) - 1
        item = self.items[-1]
        if index < len(self.items):
            item = self.items[index]
        if isinstance(item, Exception):
            raise item
        return item


def make_result(user_id=1, generation=1, credential_id=10, version=1):
    return PasswordAuthenticationResult(
        user_id=user_id,
        auth_generation=generation,
        credential_id=credential_id,
        credential_version=version,
        password_verified=True,
        mfa_required=True,
        rehash_required=False,
    )


def evidence_values(clock, **changes):
    # The values after the key, in the order of the MfaEvidence constructor.
    values = {
        "user_id": 1,
        "auth_generation": 1,
        "assurance_level": ASSURANCE_AAL2,
        "expires_at": clock.now + timedelta(minutes=5),
        "issued_at": clock.now,
        "challenge_digest": b"\x01" * 32,
        "credential_id": 10,
        "credential_version": 1,
        "authenticator_id": 5,
        "authenticator_version": 1,
        "time_step": get_step_bounds(clock.now)[1],
    }
    for name in changes:
        values[name] = changes[name]
    return (
        values["user_id"],
        values["auth_generation"],
        values["assurance_level"],
        values["expires_at"],
        values["issued_at"],
        values["challenge_digest"],
        values["credential_id"],
        values["credential_version"],
        values["authenticator_id"],
        values["authenticator_version"],
        values["time_step"],
    )


def make_evidence(clock, user_id=1, generation=1, level=ASSURANCE_AAL2, expires_in=timedelta(minutes=5), **changes):
    values = evidence_values(
        clock,
        user_id=user_id,
        auth_generation=generation,
        assurance_level=level,
        expires_at=clock.now + expires_in,
        **changes,
    )
    return service.MfaEvidence(service._EVIDENCE_KEY, *values)


def make_state(clock, **changes):
    # A row as select_session_state returns it. The changes replace fields.
    state = {
        "id": 7,
        "user_id": 1,
        "auth_generation": 1,
        "assurance_level": ASSURANCE_AAL2,
        "created_at": to_database_time(clock.now),
        "expires_at": to_database_time(clock.now + DEVELOPMENT_POLICY.absolute_lifetime),
        "revoked_at": None,
        "user_is_active": True,
        "current_generation": 1,
    }
    for key in changes:
        state[key] = changes[key]
    return state


def install_insert(monkeypatch, items):
    insert = FakeInsert(items)
    monkeypatch.setattr(service, "insert_authenticated_session", insert)
    # The durable steps of the transaction succeed here. Their own tests are
    # in tests/test_session_service.py, against a real database.

    def consume(cursor, *arguments):
        return {"id": 1}

    def record_step(cursor, *arguments):
        return 1

    monkeypatch.setattr(service, "consume_mfa_challenge", consume)
    monkeypatch.setattr(service, "insert_active_totp_step", record_step)
    return insert


def install_state(monkeypatch, state):
    def reader(cursor, digest):
        return state

    monkeypatch.setattr(service, "select_session_state", reader)


def assert_no_secret(text, secrets):
    for secret in secrets:
        assert secret not in text


def record_generated_tokens(monkeypatch):
    # Keeps the real generator, and records every token that it creates
    real_generate = service.generate_token
    generated = []

    def recording_generate():
        token = real_generate()
        generated.append(token)
        return token

    monkeypatch.setattr(service, "generate_token", recording_generate)
    return generated


def refusal_reason(monkeypatch, reason):
    def diagnose(cursor, result):
        return reason

    monkeypatch.setattr(service, "_diagnose_refusal", diagnose)


# A. ISSUING


def test_issue_success_returns_token_descriptor_and_digest_only(monkeypatch):
    clock = FakeClock(BASE_TIME)
    insert = install_insert(monkeypatch, [(7, BASE_TIME)])
    factory = ConnectionFactory()

    outcome = service.issue_session(
        make_result(), make_evidence(clock), factory, DEVELOPMENT_POLICY, clock
    )

    assert outcome.reason == service.REASON_ISSUED
    assert outcome.external_code == service.EXTERNAL_ISSUED
    issued = outcome.issued
    assert len(issued.token) == 43
    descriptor = issued.descriptor
    assert descriptor.session_id == 7
    assert descriptor.user_id == 1
    assert descriptor.auth_generation == 1
    assert descriptor.assurance_level == ASSURANCE_AAL2
    assert descriptor.expires_at == BASE_TIME + DEVELOPMENT_POLICY.absolute_lifetime

    arguments = insert.calls[0]
    assert arguments[ARGUMENT_DIGEST] == hash_token(issued.token, purpose="session")
    assert arguments[ARGUMENT_DIGEST] != issued.token.encode("ascii")
    assert arguments[ARGUMENT_EXPIRES_AT] == to_database_time(descriptor.expires_at)
    assert arguments[ARGUMENT_MAX_SESSIONS] == DEVELOPMENT_POLICY.max_active_sessions

    assert len(factory.connections) == 1
    assert factory.connections[0].commit_count == 1
    assert factory.all_closed()


def test_token_is_returned_only_when_the_commit_succeeded(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_insert(monkeypatch, [(7, BASE_TIME)])
    factory = ConnectionFactory(commit_error=psycopg.OperationalError("synthetic commit"))
    generated = record_generated_tokens(monkeypatch)

    with pytest.raises(service.SessionCommitUnknownError) as error:
        service.issue_session(make_result(), make_evidence(clock), factory, DEVELOPMENT_POLICY, clock)

    assert len(generated) == 1
    assert_no_secret(str(error.value) + repr(error.value) + repr(error.value.args), generated)
    assert error.value.code == service.UNAVAILABLE_COMMIT_UNKNOWN
    assert error.value.external_code == service.EXTERNAL_UNAVAILABLE


def test_unknown_commit_result_makes_exactly_one_insert_attempt(monkeypatch):
    clock = FakeClock(BASE_TIME)
    insert = install_insert(monkeypatch, [(7, BASE_TIME)])
    factory = ConnectionFactory(commit_error=psycopg.OperationalError("synthetic commit"))

    with pytest.raises(service.SessionCommitUnknownError):
        service.issue_session(make_result(), make_evidence(clock), factory, DEVELOPMENT_POLICY, clock)

    # No automatic retry: no second usable session can be created
    assert len(insert.calls) == 1
    assert len(factory.connections) == 1
    assert factory.connections[0].commit_count == 1
    assert factory.all_closed()


def test_commit_error_has_no_chained_exception_and_fixed_text(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_insert(monkeypatch, [(7, BASE_TIME)])
    factory = ConnectionFactory(commit_error=psycopg.OperationalError("DETAIL: secret row"))

    with pytest.raises(service.SessionCommitUnknownError) as error:
        service.issue_session(make_result(), make_evidence(clock), factory, DEVELOPMENT_POLICY, clock)

    assert error.value.__cause__ is None
    assert error.value.__context__ is None
    assert str(error.value) == service.COMMIT_UNKNOWN_ERROR
    assert "secret row" not in str(error.value) + repr(error.value)


def test_serialization_failure_at_commit_retries_with_new_token_digest(monkeypatch):
    clock = FakeClock(BASE_TIME)
    insert = install_insert(monkeypatch, [(7, BASE_TIME)])
    factory = ConnectionFactory(commit_error=psycopg.errors.SerializationFailure("synthetic"))

    with pytest.raises(service.SessionUnavailableError) as error:
        service.issue_session(make_result(), make_evidence(clock), factory, DEVELOPMENT_POLICY, clock)

    attempts = DEVELOPMENT_POLICY.max_issue_attempts
    assert error.value.code == service.UNAVAILABLE_CONFLICT
    assert len(insert.calls) == attempts
    digests = []
    for arguments in insert.calls:
        digests.append(arguments[ARGUMENT_DIGEST])
    assert len(set(digests)) == attempts
    assert factory.all_closed()


def test_serialization_failure_during_execute_is_retried_then_issued(monkeypatch):
    clock = FakeClock(BASE_TIME)
    insert = install_insert(
        monkeypatch,
        [AuthStatementError("40001"), (8, BASE_TIME)],
    )
    factory = ConnectionFactory()

    outcome = service.issue_session(
        make_result(), make_evidence(clock), factory, DEVELOPMENT_POLICY, clock
    )

    assert outcome.reason == service.REASON_ISSUED
    assert outcome.issued.descriptor.session_id == 8
    assert len(insert.calls) == 2
    assert insert.calls[0][ARGUMENT_DIGEST] != insert.calls[1][ARGUMENT_DIGEST]
    assert factory.connections[1].commit_count == 1


def test_other_database_error_during_execute_is_unavailable(monkeypatch):
    clock = FakeClock(BASE_TIME)
    insert = install_insert(monkeypatch, [psycopg.OperationalError("synthetic")])
    factory = ConnectionFactory()

    with pytest.raises(service.SessionUnavailableError) as error:
        service.issue_session(make_result(), make_evidence(clock), factory, DEVELOPMENT_POLICY, clock)

    assert error.value.code == service.UNAVAILABLE_DATABASE
    assert len(insert.calls) == 1
    assert factory.connections[0].commit_count == 0
    assert factory.all_closed()


def test_connection_factory_failure_is_unavailable_database(monkeypatch):
    clock = FakeClock(BASE_TIME)
    insert = install_insert(monkeypatch, [(7, BASE_TIME)])
    factory = ConnectionFactory(connect_error=psycopg.OperationalError("synthetic connect"))

    with pytest.raises(service.SessionUnavailableError) as error:
        service.issue_session(make_result(), make_evidence(clock), factory, DEVELOPMENT_POLICY, clock)

    assert error.value.code == service.UNAVAILABLE_DATABASE
    assert factory.attempts == 1
    assert insert.calls == []


@pytest.mark.parametrize("scenario", ["success", "refusal", "commit_unknown", "execute_error"])
def test_every_issue_path_closes_its_connection(monkeypatch, scenario):
    clock = FakeClock(BASE_TIME)
    if scenario == "success":
        install_insert(monkeypatch, [(7, BASE_TIME)])
        factory = ConnectionFactory()
    if scenario == "refusal":
        install_insert(monkeypatch, [None])
        refusal_reason(monkeypatch, service.REASON_NOT_ISSUED)
        factory = ConnectionFactory()
    if scenario == "commit_unknown":
        install_insert(monkeypatch, [(7, BASE_TIME)])
        factory = ConnectionFactory(commit_error=psycopg.OperationalError("synthetic"))
    if scenario == "execute_error":
        install_insert(monkeypatch, [psycopg.OperationalError("synthetic")])
        factory = ConnectionFactory()

    try:
        service.issue_session(make_result(), make_evidence(clock), factory, DEVELOPMENT_POLICY, clock)
    except service.SessionUnavailableError:
        pass

    assert len(factory.connections) >= 1
    assert factory.all_closed()


def test_refusal_creates_no_token_and_no_commit(monkeypatch):
    clock = FakeClock(BASE_TIME)
    insert = install_insert(monkeypatch, [None])
    refusal_reason(monkeypatch, service.REASON_STALE_STATE)
    factory = ConnectionFactory()
    generated = record_generated_tokens(monkeypatch)

    outcome = service.issue_session(
        make_result(), make_evidence(clock), factory, DEVELOPMENT_POLICY, clock
    )

    assert outcome.reason == service.REASON_STALE_STATE
    assert outcome.issued is None
    assert outcome.external_code == service.EXTERNAL_NOT_ISSUED
    assert len(insert.calls) == 1
    assert len(generated) == 1
    assert factory.connections[0].commit_count == 0
    assert factory.connections[0].rollback_count == 1


# C. MFA BOUNDARY


@pytest.mark.parametrize(
    "evidence",
    [None, True, False, {"aal": "aal2"}, object(), "aal2", 1],
)
def test_non_evidence_values_are_refused_as_mfa_required(monkeypatch, evidence):
    clock = FakeClock(BASE_TIME)
    insert = install_insert(monkeypatch, [(7, BASE_TIME)])
    factory = ConnectionFactory()

    outcome = service.issue_session(make_result(), evidence, factory, DEVELOPMENT_POLICY, clock)

    assert outcome.reason == service.REASON_MFA_REQUIRED
    assert outcome.issued is None
    assert factory.attempts == 0
    assert insert.calls == []


def test_evidence_for_another_user_is_refused_without_connection(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_insert(monkeypatch, [(7, BASE_TIME)])
    factory = ConnectionFactory()

    outcome = service.issue_session(
        make_result(user_id=1), make_evidence(clock, user_id=2), factory, DEVELOPMENT_POLICY, clock
    )

    assert outcome.reason == service.REASON_INVALID_EVIDENCE
    assert factory.attempts == 0


def test_evidence_for_another_generation_is_stale_without_connection(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_insert(monkeypatch, [(7, BASE_TIME)])
    factory = ConnectionFactory()

    outcome = service.issue_session(
        make_result(generation=1), make_evidence(clock, generation=2), factory, DEVELOPMENT_POLICY, clock
    )

    assert outcome.reason == service.REASON_STALE_STATE
    assert factory.attempts == 0


def test_expired_evidence_is_refused_without_connection(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_insert(monkeypatch, [(7, BASE_TIME)])
    factory = ConnectionFactory()
    evidence = make_evidence(clock, expires_in=timedelta(seconds=1))
    clock.advance(timedelta(seconds=2))

    outcome = service.issue_session(make_result(), evidence, factory, DEVELOPMENT_POLICY, clock)

    assert outcome.reason == service.REASON_INVALID_EVIDENCE
    assert factory.attempts == 0


def test_aal1_evidence_is_below_the_issue_minimum(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_insert(monkeypatch, [(7, BASE_TIME)])
    factory = ConnectionFactory()

    outcome = service.issue_session(
        make_result(), make_evidence(clock, level=ASSURANCE_AAL1), factory, DEVELOPMENT_POLICY, clock
    )

    assert outcome.reason == service.REASON_MFA_REQUIRED
    assert factory.attempts == 0


def test_result_with_forged_mfa_required_cannot_be_built():
    with pytest.raises(ValueError) as error:
        PasswordAuthenticationResult(
            user_id=1,
            auth_generation=1,
            credential_id=10,
            credential_version=1,
            password_verified=True,
            mfa_required=False,
            rehash_required=False,
        )

    assert str(error.value) == authentication.RESULT_ERROR


def test_result_without_password_verification_cannot_be_built():
    with pytest.raises(ValueError):
        PasswordAuthenticationResult(
            user_id=1,
            auth_generation=1,
            credential_id=10,
            credential_version=1,
            password_verified=False,
            mfa_required=True,
            rehash_required=False,
        )


@pytest.mark.parametrize(
    "fake_result",
    [
        {"user_id": 1, "auth_generation": 1, "credential_id": 10, "credential_version": 1},
        ("1", 1),
        None,
    ],
)
def test_non_password_result_is_refused_without_connection(monkeypatch, fake_result):
    clock = FakeClock(BASE_TIME)
    install_insert(monkeypatch, [(7, BASE_TIME)])
    factory = ConnectionFactory()

    outcome = service.issue_session(
        fake_result, make_evidence(clock), factory, DEVELOPMENT_POLICY, clock
    )

    assert outcome.reason == service.REASON_INVALID_EVIDENCE
    assert factory.attempts == 0


def test_evidence_is_consumed_by_a_failed_first_attempt(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_insert(monkeypatch, [(7, BASE_TIME)])
    evidence = make_evidence(clock)
    failing = ConnectionFactory(connect_error=psycopg.OperationalError("synthetic"))

    with pytest.raises(service.SessionUnavailableError):
        service.issue_session(make_result(), evidence, failing, DEVELOPMENT_POLICY, clock)

    working = ConnectionFactory()
    outcome = service.issue_session(make_result(), evidence, working, DEVELOPMENT_POLICY, clock)

    assert outcome.reason == service.REASON_INVALID_EVIDENCE
    assert working.attempts == 0


def test_evidence_cannot_be_built_without_the_private_key():
    clock = FakeClock(BASE_TIME)
    for wrong_key in (None, object(), "key"):
        with pytest.raises(ValueError) as error:
            service.MfaEvidence(wrong_key, *evidence_values(clock))
        assert str(error.value) == service.EVIDENCE_ERROR


def test_evidence_rejects_wrong_types_and_naive_or_offset_expiry():
    clock = FakeClock(BASE_TIME)
    key = service._EVIDENCE_KEY
    with pytest.raises(ValueError):
        service.MfaEvidence(key, *evidence_values(clock, user_id="1"))
    with pytest.raises(ValueError):
        service.MfaEvidence(key, *evidence_values(clock, auth_generation=True))
    with pytest.raises(ValueError):
        service.MfaEvidence(key, *evidence_values(clock, assurance_level="aal0"))
    with pytest.raises(ValueError):
        service.MfaEvidence(key, *evidence_values(clock, expires_at=datetime(2026, 12, 6, 12, 0, 0)))
    with pytest.raises(ValueError):
        offset = timezone(timedelta(hours=2))
        service.MfaEvidence(
            key, *evidence_values(clock, expires_at=datetime(2026, 12, 6, 12, 0, 0, tzinfo=offset))
        )


def test_evidence_attributes_cannot_be_changed():
    clock = FakeClock(BASE_TIME)
    evidence = make_evidence(clock)

    with pytest.raises(AttributeError):
        evidence.user_id = 2
    with pytest.raises(AttributeError):
        evidence.auth_generation = 2
    with pytest.raises(AttributeError):
        del evidence.user_id
    assert evidence.user_id == 1


def test_evidence_cannot_be_copied_or_pickled():
    clock = FakeClock(BASE_TIME)
    evidence = make_evidence(clock)

    with pytest.raises(TypeError):
        copy.copy(evidence)
    with pytest.raises(TypeError):
        copy.deepcopy(evidence)
    with pytest.raises(TypeError):
        pickle.dumps(evidence)


def test_evidence_repr_is_fixed_and_shows_no_identifier():
    clock = FakeClock(BASE_TIME)
    evidence = service.MfaEvidence(
        service._EVIDENCE_KEY, *evidence_values(clock, user_id=424242, auth_generation=3)
    )

    assert repr(evidence) == "MfaEvidence()"
    assert "424242" not in repr(evidence)


def test_evidence_is_one_shot_in_memory():
    clock = FakeClock(BASE_TIME)
    evidence = make_evidence(clock)

    assert evidence.consume() is True
    assert evidence.consume() is False


def test_early_type_refusals_do_not_consume_the_evidence(monkeypatch):
    # Documented: the type checks of issue_session run before consume()
    clock = FakeClock(BASE_TIME)
    install_insert(monkeypatch, [(7, BASE_TIME)])
    evidence = make_evidence(clock)
    factory = ConnectionFactory()

    for bad_result in (None, {"user_id": 1}, "result"):
        outcome = service.issue_session(bad_result, evidence, factory, DEVELOPMENT_POLICY, clock)
        assert outcome.reason == service.REASON_INVALID_EVIDENCE

    assert evidence.consume() is True
    assert evidence.consume() is False


def test_call_past_the_type_checks_burns_the_evidence(monkeypatch):
    # Documented: a refusal after the type checks still uses the evidence up
    clock = FakeClock(BASE_TIME)
    install_insert(monkeypatch, [(7, BASE_TIME)])
    evidence = make_evidence(clock, user_id=2)
    factory = ConnectionFactory()

    first = service.issue_session(make_result(user_id=1), evidence, factory, DEVELOPMENT_POLICY, clock)
    second = service.issue_session(make_result(user_id=2), evidence, factory, DEVELOPMENT_POLICY, clock)

    assert first.reason == service.REASON_INVALID_EVIDENCE
    assert second.reason == service.REASON_INVALID_EVIDENCE
    assert factory.attempts == 0


def test_evidence_lifetime_is_capped_at_the_maximum(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_insert(monkeypatch, [(7, BASE_TIME)])
    factory = ConnectionFactory()
    too_long = make_evidence(clock, expires_in=MAX_EVIDENCE_LIFETIME + timedelta(seconds=1))
    at_limit = make_evidence(clock, expires_in=MAX_EVIDENCE_LIFETIME)

    refused = service.issue_session(make_result(), too_long, factory, DEVELOPMENT_POLICY, clock)
    accepted = service.issue_session(make_result(), at_limit, factory, DEVELOPMENT_POLICY, clock)

    assert refused.reason == service.REASON_INVALID_EVIDENCE
    assert accepted.reason == service.REASON_ISSUED
    assert factory.attempts == 1


def test_just_expired_evidence_is_refused(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_insert(monkeypatch, [(7, BASE_TIME)])
    factory = ConnectionFactory()
    expired = make_evidence(clock, expires_in=timedelta(seconds=0))

    outcome = service.issue_session(make_result(), expired, factory, DEVELOPMENT_POLICY, clock)

    assert outcome.reason == service.REASON_INVALID_EVIDENCE
    assert factory.attempts == 0


def test_default_required_assurance_is_aal2(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_state(monkeypatch, make_state(clock, assurance_level=ASSURANCE_AAL1))

    outcome = service.validate_session(generate_token(), ConnectionFactory(), DEVELOPMENT_POLICY, clock)

    assert outcome.reason == service.REASON_ASSURANCE_TOO_LOW


# L1. NO TOKEN REACHABLE FROM AN ERROR OR A REFUSAL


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


def test_commit_unknown_error_holds_no_token_in_its_frames(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_insert(monkeypatch, [(7, BASE_TIME)])
    factory = ConnectionFactory(commit_error=psycopg.OperationalError("synthetic"))
    generated = record_generated_tokens(monkeypatch)

    with pytest.raises(service.SessionCommitUnknownError) as error:
        service.issue_session(make_result(), make_evidence(clock), factory, DEVELOPMENT_POLICY, clock)

    assert len(generated) == 1
    assert_token_not_in_frames(error.value, generated[0])


def test_unavailable_error_holds_no_token_in_its_frames(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_insert(monkeypatch, [psycopg.OperationalError("synthetic")])
    factory = ConnectionFactory()
    generated = record_generated_tokens(monkeypatch)

    with pytest.raises(service.SessionUnavailableError) as error:
        service.issue_session(make_result(), make_evidence(clock), factory, DEVELOPMENT_POLICY, clock)

    assert len(generated) == 1
    assert_token_not_in_frames(error.value, generated[0])


def test_refusal_path_clears_the_token_in_the_issue_frame(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_insert(monkeypatch, [None])
    generated = record_generated_tokens(monkeypatch)
    captured = []

    def diagnose_capturing(cursor, result):
        frame = sys._getframe(1)
        while frame is not None and frame.f_code.co_name != "issue_session":
            frame = frame.f_back
        captured.append(frame)
        return service.REASON_STALE_STATE

    monkeypatch.setattr(service, "_diagnose_refusal", diagnose_capturing)

    outcome = service.issue_session(
        make_result(), make_evidence(clock), ConnectionFactory(), DEVELOPMENT_POLICY, clock
    )

    assert outcome.issued is None
    assert len(generated) == 1
    assert len(captured) == 1
    assert captured[0].f_locals["context"]["token"] is None
    for value in captured[0].f_locals.values():
        if isinstance(value, str):
            assert generated[0] not in value
        if isinstance(value, dict):
            for item in value.values():
                if isinstance(item, str):
                    assert generated[0] not in item


# D. VALIDATION (unit)


@pytest.mark.parametrize("token", MALFORMED_TOKENS)
def test_malformed_token_is_invalid_with_zero_connections(token):
    clock = FakeClock(BASE_TIME)
    factory = ConnectionFactory()

    outcome = service.validate_session(token, factory, DEVELOPMENT_POLICY, clock)

    assert outcome.reason == service.REASON_INVALID_TOKEN
    assert outcome.valid is False
    assert outcome.external_code == service.EXTERNAL_INVALID
    assert factory.attempts == 0


def test_valid_state_gives_descriptor_with_policy_expiry(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_state(monkeypatch, make_state(clock))
    factory = ConnectionFactory()

    outcome = service.validate_session(generate_token(), factory, DEVELOPMENT_POLICY, clock)

    assert outcome.reason == service.REASON_VALID
    assert outcome.external_code == service.EXTERNAL_VALID
    descriptor = outcome.descriptor
    assert descriptor.session_id == 7
    assert descriptor.user_id == 1
    assert descriptor.auth_generation == 1
    assert descriptor.expires_at == BASE_TIME + DEVELOPMENT_POLICY.absolute_lifetime
    assert factory.connections[0].commit_count == 0
    assert factory.all_closed()


@pytest.mark.parametrize(
    "changes, reason",
    [
        ({"revoked_at": BASE_TIME}, service.REASON_REVOKED),
        ({"user_is_active": False}, service.REASON_INACTIVE_ACCOUNT),
        ({"user_is_active": None}, service.REASON_INACTIVE_ACCOUNT),
        ({"current_generation": 2}, service.REASON_STALE_GENERATION),
        ({"current_generation": 0, "auth_generation": 0}, service.REASON_INTEGRITY_ERROR),
        ({"current_generation": service.MAX_SAFE_GENERATION + 1, "auth_generation": 1}, service.REASON_INTEGRITY_ERROR),
        ({"auth_generation": service.MAX_SAFE_GENERATION + 1}, service.REASON_INTEGRITY_ERROR),
        ({"expires_at": "not a time"}, service.REASON_INTEGRITY_ERROR),
        ({"assurance_level": ASSURANCE_AAL1}, service.REASON_ASSURANCE_TOO_LOW),
        ({"assurance_level": "bogus"}, service.REASON_ASSURANCE_TOO_LOW),
    ],
)
def test_state_refusals_have_their_internal_reason(monkeypatch, changes, reason):
    clock = FakeClock(BASE_TIME)
    install_state(monkeypatch, make_state(clock, **changes))

    # The service requires aal2 here, so an aal1 session is refused
    outcome = service.validate_session(
        generate_token(), ConnectionFactory(), DEVELOPMENT_POLICY, clock, ASSURANCE_AAL2
    )

    assert outcome.reason == reason
    assert outcome.descriptor is None
    assert outcome.external_code == service.EXTERNAL_INVALID


def test_missing_session_is_not_found(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_state(monkeypatch, None)

    outcome = service.validate_session(generate_token(), ConnectionFactory(), DEVELOPMENT_POLICY, clock)

    assert outcome.reason == service.REASON_NOT_FOUND
    assert outcome.external_code == service.EXTERNAL_INVALID


def test_expiry_by_clock_after_the_policy_lifetime(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_state(monkeypatch, make_state(clock))
    clock.advance(DEVELOPMENT_POLICY.absolute_lifetime + timedelta(seconds=1))

    outcome = service.validate_session(generate_token(), ConnectionFactory(), DEVELOPMENT_POLICY, clock)

    assert outcome.reason == service.REASON_EXPIRED


def test_expiry_by_policy_counts_from_created_at_even_with_far_future_expiry(monkeypatch):
    clock = FakeClock(BASE_TIME)
    created = BASE_TIME - timedelta(hours=9)
    far_future = BASE_TIME + timedelta(days=365)
    install_state(
        monkeypatch,
        make_state(clock, created_at=to_database_time(created), expires_at=to_database_time(far_future)),
    )

    outcome = service.validate_session(generate_token(), ConnectionFactory(), DEVELOPMENT_POLICY, clock)

    assert outcome.reason == service.REASON_EXPIRED


def test_stricter_policy_expires_a_session_that_the_stored_expiry_keeps(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_state(monkeypatch, make_state(clock))
    clock.advance(timedelta(minutes=2))
    strict = SessionPolicy(
        absolute_lifetime=timedelta(minutes=1),
        max_active_sessions=5,
        minimum_issue_assurance=ASSURANCE_AAL2,
        max_issue_attempts=3,
    )

    outcome = service.validate_session(generate_token(), ConnectionFactory(), strict, clock)

    assert outcome.reason == service.REASON_EXPIRED


def test_required_assurance_above_the_session_level_is_too_low(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_state(monkeypatch, make_state(clock))

    outcome = service.validate_session(
        generate_token(), ConnectionFactory(), DEVELOPMENT_POLICY, clock, ASSURANCE_AAL3
    )

    assert outcome.reason == service.REASON_ASSURANCE_TOO_LOW


def test_unknown_required_assurance_is_a_programming_error(monkeypatch):
    clock = FakeClock(BASE_TIME)
    factory = ConnectionFactory()

    with pytest.raises(ValueError) as error:
        service.validate_session(generate_token(), factory, DEVELOPMENT_POLICY, clock, "aal9")

    assert str(error.value) == service.ARGUMENT_ERROR
    assert factory.attempts == 0


def test_validation_uses_exactly_one_select_statement():
    clock = FakeClock(BASE_TIME)
    row = (
        7,
        1,
        1,
        ASSURANCE_AAL2,
        to_database_time(BASE_TIME),
        to_database_time(BASE_TIME + DEVELOPMENT_POLICY.absolute_lifetime),
        None,
        True,
        1,
    )
    factory = ConnectionFactory(row=row)

    outcome = service.validate_session(generate_token(), factory, DEVELOPMENT_POLICY, clock)

    assert outcome.reason == service.REASON_VALID
    assert len(factory.connections) == 1
    assert factory.connections[0].execute_count == 1


@pytest.mark.parametrize(
    "error",
    [
        psycopg.OperationalError("synthetic"),
        psycopg.InterfaceError("synthetic"),
        psycopg.errors.UndefinedTable("synthetic"),
        psycopg.errors.InsufficientPrivilege("synthetic"),
    ],
)
def test_database_error_during_validation_is_unavailable_never_valid(error):
    clock = FakeClock(BASE_TIME)
    factory = ConnectionFactory(execute_error=error)

    with pytest.raises(service.SessionUnavailableError) as raised:
        service.validate_session(generate_token(), factory, DEVELOPMENT_POLICY, clock)

    assert raised.value.code == service.UNAVAILABLE_DATABASE
    assert factory.all_closed()


def test_connect_failure_during_validation_is_unavailable(monkeypatch):
    clock = FakeClock(BASE_TIME)
    factory = ConnectionFactory(connect_error=psycopg.OperationalError("synthetic"))

    with pytest.raises(service.SessionUnavailableError) as error:
        service.validate_session(generate_token(), factory, DEVELOPMENT_POLICY, clock)

    assert error.value.code == service.UNAVAILABLE_DATABASE


def test_serialization_failure_during_validation_is_bounded_conflict(monkeypatch):
    clock = FakeClock(BASE_TIME)
    factory = ConnectionFactory(connect_error=None)

    def conflicting_state(cursor, digest):
        raise AuthStatementError("40001")

    monkeypatch.setattr(service, "select_session_state", conflicting_state)

    with pytest.raises(service.SessionUnavailableError) as error:
        service.validate_session(generate_token(), factory, DEVELOPMENT_POLICY, clock)

    assert error.value.code == service.UNAVAILABLE_CONFLICT
    assert factory.attempts == DEVELOPMENT_POLICY.max_issue_attempts


def test_validation_outcome_cannot_be_forged():
    with pytest.raises(ValueError):
        service.SessionValidationOutcome(service.REASON_VALID, None)
    with pytest.raises(ValueError):
        service.SessionValidationOutcome(service.REASON_EXPIRED, object())
    with pytest.raises(ValueError):
        service.SessionValidationOutcome("made_up", None)


def test_issue_outcome_cannot_be_forged():
    with pytest.raises(ValueError):
        service.SessionIssueOutcome(service.REASON_ISSUED, None)
    with pytest.raises(ValueError):
        service.SessionIssueOutcome(service.REASON_NOT_ISSUED, "token")


# E. REVOCATION (unit)


@pytest.mark.parametrize("token", MALFORMED_TOKENS)
def test_revoke_malformed_token_is_false_with_zero_connections(token):
    factory = ConnectionFactory()

    assert service.revoke_session(token, factory, DEVELOPMENT_POLICY) is False
    assert factory.attempts == 0


@pytest.mark.parametrize("user_id", [True, False, 0, -1, "1", None, 1.0])
def test_revoke_all_rejects_bad_user_id_with_zero_connections(user_id):
    factory = ConnectionFactory()

    with pytest.raises(ValueError) as error:
        service.revoke_all_sessions(user_id, factory, DEVELOPMENT_POLICY)

    assert str(error.value) == service.ARGUMENT_ERROR
    assert factory.attempts == 0


# F. POLICY AND CLOCK


def test_development_policy_values_and_limits():
    policy = DEVELOPMENT_POLICY

    assert policy.absolute_lifetime == timedelta(hours=8)
    assert policy.max_active_sessions == 5
    assert policy.minimum_issue_assurance == ASSURANCE_AAL2
    assert policy.max_issue_attempts == 3


def test_policy_limits_at_the_boundaries_are_accepted():
    SessionPolicy(timedelta(minutes=1), 1, ASSURANCE_AAL2, 1)
    SessionPolicy(timedelta(hours=12), 20, ASSURANCE_AAL3, 5)


@pytest.mark.parametrize(
    "lifetime",
    [timedelta(hours=12, seconds=1), timedelta(seconds=59), 3600.0, 3600, True, None],
)
def test_policy_rejects_lifetime_outside_the_system_limits(lifetime):
    with pytest.raises(ValueError) as error:
        SessionPolicy(lifetime, 5, ASSURANCE_AAL2, 3)

    assert str(error.value) == session_policy.POLICY_ERROR


@pytest.mark.parametrize("max_sessions", [0, 21, True, False, 1.0, "5"])
def test_policy_rejects_bad_session_limit(max_sessions):
    with pytest.raises(ValueError):
        SessionPolicy(timedelta(hours=8), max_sessions, ASSURANCE_AAL2, 3)


@pytest.mark.parametrize("attempts", [0, 6, True, 2.0])
def test_policy_rejects_bad_issue_attempts(attempts):
    with pytest.raises(ValueError):
        SessionPolicy(timedelta(hours=8), 5, ASSURANCE_AAL2, attempts)


@pytest.mark.parametrize("level", [ASSURANCE_AAL1, "bogus", None, ""])
def test_policy_rejects_minimum_issue_assurance_below_system_minimum(level):
    with pytest.raises(ValueError):
        SessionPolicy(timedelta(hours=8), 5, level, 3)


def test_policy_is_frozen():
    with pytest.raises(dataclasses.FrozenInstanceError):
        DEVELOPMENT_POLICY.max_active_sessions = 20


def test_wrong_policy_type_is_refused_by_every_operation():
    clock = FakeClock(BASE_TIME)
    fake_policies = ({"absolute_lifetime": timedelta(hours=8)}, None, "policy")
    for fake_policy in fake_policies:
        factory = ConnectionFactory()
        with pytest.raises(ValueError):
            service.issue_session(make_result(), None, factory, fake_policy, clock)
        with pytest.raises(ValueError):
            service.validate_session(generate_token(), factory, fake_policy, clock)
        with pytest.raises(ValueError):
            service.revoke_session(generate_token(), factory, fake_policy)
        with pytest.raises(ValueError):
            service.revoke_all_sessions(1, factory, fake_policy)
        assert factory.attempts == 0


def test_policy_subclass_is_refused():
    class SubPolicy(SessionPolicy):
        pass

    sub = SubPolicy(timedelta(hours=8), 5, ASSURANCE_AAL2, 3)
    factory = ConnectionFactory()

    with pytest.raises(ValueError):
        service.validate_session(generate_token(), factory, sub, FakeClock(BASE_TIME))
    assert factory.attempts == 0


def naive_clock():
    return datetime(2026, 12, 6, 12, 0, 0)


def offset_clock():
    return datetime(2026, 12, 6, 14, 0, 0, tzinfo=timezone(timedelta(hours=2)))


def text_clock():
    return "2026-12-06T12:00:00Z"


def date_clock():
    return BASE_TIME.date()


@pytest.mark.parametrize("bad_clock", [naive_clock, offset_clock, text_clock, date_clock])
def test_invalid_clock_is_refused_before_any_connection(bad_clock):
    factory = ConnectionFactory()

    with pytest.raises(ValueError) as error:
        service.validate_session(generate_token(), factory, DEVELOPMENT_POLICY, bad_clock)
    assert str(error.value) == session_policy.CLOCK_ERROR

    with pytest.raises(ValueError):
        service.issue_session(make_result(), None, factory, DEVELOPMENT_POLICY, bad_clock)

    assert factory.attempts == 0


def test_clock_reader_returns_utc_value_only():
    assert session_policy.read_clock(FakeClock(BASE_TIME)) == BASE_TIME
    assert session_policy.to_database_time(BASE_TIME) == datetime(2026, 12, 6, 12, 0, 0)


def test_client_cannot_choose_lifetime_or_assurance_in_the_signatures():
    issue_names = list(inspect.signature(service.issue_session).parameters.keys())
    validate_names = list(inspect.signature(service.validate_session).parameters.keys())
    revoke_names = list(inspect.signature(service.revoke_session).parameters.keys())

    assert issue_names == ["result", "evidence", "auth_connect", "policy", "clock"]
    assert validate_names == ["token", "auth_connect", "policy", "clock", "required_assurance"]
    assert revoke_names == ["token", "auth_connect", "policy"]
    for name in issue_names:
        assert name not in ("lifetime", "expires_at", "assurance_level", "generation", "user_id")


# J. STATELESS, NO SECRETS, STRUCTURE


def module_path(module):
    return module.__file__


def read_syntax_tree(module):
    with open(module_path(module), encoding="utf-8") as source:
        return ast.parse(source.read())


def collect_names(tree):
    names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.module is not None:
                names.append(node.module)
            for alias in node.names:
                names.append(alias.name)
        elif isinstance(node, ast.Attribute):
            names.append(node.attr)
        elif isinstance(node, ast.Name):
            names.append(node.id)
    return names


FORBIDDEN_NAME_PARTS = ("fastapi", "jwt", "refresh", "threading", "lru_cache", "sleep", "environ")
FORBIDDEN_NODE_TYPES = (
    ast.Lambda,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
    ast.IfExp,
    ast.NamedExpr,
)


@pytest.mark.parametrize("module", [service, session_policy])
def test_module_is_stateless_and_has_no_forbidden_dependency(module):
    tree = read_syntax_tree(module)
    names = collect_names(tree)

    for name in names:
        lowered = name.lower()
        for part in FORBIDDEN_NAME_PARTS:
            assert part not in lowered

    for node in ast.walk(tree):
        assert not isinstance(node, FORBIDDEN_NODE_TYPES)


@pytest.mark.parametrize("module", [service, session_policy])
def test_module_has_no_module_level_mutable_state(module):
    tree = read_syntax_tree(module)
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    assert not isinstance(node.value, (ast.List, ast.Dict, ast.Set))


def test_exceptions_carry_no_chained_exception_or_secret(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_insert(monkeypatch, [psycopg.OperationalError("SECRET DETAIL 1")])
    generated = record_generated_tokens(monkeypatch)
    factory = ConnectionFactory()

    with pytest.raises(service.SessionUnavailableError) as error:
        service.issue_session(make_result(), make_evidence(clock), factory, DEVELOPMENT_POLICY, clock)

    assert error.value.__cause__ is None
    assert error.value.__context__ is None
    text = str(error.value) + repr(error.value) + repr(error.value.args)
    assert "SECRET DETAIL 1" not in text
    assert_no_secret(text, generated)
    assert_no_secret(text, [VERIFIER_SECRET, PASSWORD_SECRET])


def test_issued_session_repr_excludes_the_token(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_insert(monkeypatch, [(7, BASE_TIME)])
    generated = record_generated_tokens(monkeypatch)

    outcome = service.issue_session(
        make_result(), make_evidence(clock), ConnectionFactory(), DEVELOPMENT_POLICY, clock
    )

    text = repr(outcome.issued) + repr(outcome)
    assert_no_secret(text, generated)
    assert "token=" not in text


def test_results_are_frozen_and_slotted(monkeypatch):
    clock = FakeClock(BASE_TIME)
    descriptor = service.SessionDescriptor(7, 1, 1, ASSURANCE_AAL2, BASE_TIME)
    issued = service.IssuedSession("A" * 43, descriptor)
    outcome = service.SessionIssueOutcome(service.REASON_ISSUED, issued)
    validation = service.SessionValidationOutcome(service.REASON_VALID, descriptor)
    evidence = make_evidence(clock)

    for value in (descriptor, issued, outcome, validation):
        assert dataclasses.is_dataclass(value)
        assert value.__dataclass_params__.frozen is True
        assert hasattr(value, "__dict__") is False
        first_field = dataclasses.fields(value)[0].name
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(value, first_field, None)

    assert hasattr(evidence, "__dict__") is False


def test_no_secret_is_logged_at_debug_level(monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    clock = FakeClock(BASE_TIME)
    install_insert(monkeypatch, [(7, BASE_TIME)])
    generated = record_generated_tokens(monkeypatch)
    factory = ConnectionFactory()

    outcome = service.issue_session(make_result(), make_evidence(clock), factory, DEVELOPMENT_POLICY, clock)
    token = outcome.issued.token
    digest_hex = hash_token(token, purpose="session").hex()
    install_state(monkeypatch, make_state(clock))
    service.validate_session(token, ConnectionFactory(), DEVELOPMENT_POLICY, clock)

    secrets = [token, digest_hex, PASSWORD_SECRET, VERIFIER_SECRET]
    assert len(generated) == 1
    for record in caplog.records:
        assert_no_secret(record.getMessage(), secrets)


# Mutation guards of the unit level


def test_mutation_unit_ignoring_revoked_marker_validates_revoked_state(monkeypatch):
    clock = FakeClock(BASE_TIME)
    install_state(monkeypatch, make_state(clock, revoked_at=BASE_TIME))
    original_judge = service._judge_session

    def judge_without_revocation(state, policy, now, required_assurance):
        patched = dict(state)
        patched["revoked_at"] = None
        return original_judge(patched, policy, now, required_assurance)

    monkeypatch.setattr(service, "_judge_session", judge_without_revocation)

    outcome = service.validate_session(generate_token(), ConnectionFactory(), DEVELOPMENT_POLICY, clock)

    # The mutant accepts a revoked session, so the revocation test is sensitive
    assert outcome.reason == service.REASON_VALID
