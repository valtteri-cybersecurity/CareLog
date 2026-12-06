"""Multi-factor authentication on real PostgreSQL (SEC-25).

Covers enrollment, login with a TOTP code, replay protection, durable single
use of the challenge, recovery codes, role privileges and fail closed paths.
The services run with the "auth", "mfa" and "mfa_maintenance" runtime roles of
runtime_roles. Seeding and owner checks use the owner connection (autocommit).
The rate limiter uses an in-memory store, because the limiter has its own
tests. All keys, seeds, accounts and codes are synthetic.
"""

import base64
import threading
from datetime import datetime
from datetime import timedelta
from datetime import timezone
from pathlib import Path

import psycopg
import pytest

from carelog.database.repositories.consume_mfa_challenge import consume_mfa_challenge
from carelog.security import mfa_enrollment
from carelog.security import mfa_recovery
from carelog.security import mfa_service
from carelog.security import session_service
from carelog.security.authentication_gate import AuthenticationRateLimitedError
from carelog.security.dev_key_provider import DevKeyProvider
from carelog.security.dev_keyring import DevKey
from carelog.security.dev_keyring import DevKeyring
from carelog.security.key_management import KEY_PURPOSE_AUTHENTICATOR_SEED
from carelog.security.mfa_policy import DEVELOPMENT_ACCOUNT_RECOVERY_POLICY
from carelog.security.mfa_policy import DEVELOPMENT_MFA_VERIFY_POLICY
from carelog.security.rate_limit_source import trusted_source_from_ingress_address
from carelog.security.rate_limiter import DistributedRateLimiter
from carelog.security.rate_limiter import RateLimitPseudonymizer
from carelog.security.rate_limiter import StoreDecision
from carelog.security.rate_limiter import STORE_ALLOWED
from carelog.security.rate_limiter import STORE_LIMITED
from carelog.security.tokens import generate_token
from carelog.security.tokens import hash_token
from carelog.security.totp import compute_totp
from carelog.security.totp import get_time_step
from tests.postgres_helpers import assert_postgres_error
from tests.security.test_rate_limiter_unit import FakeStore
from tests.test_auth_runtime_roles import runtime_roles
from tests.test_session_service import EMAIL
from tests.test_session_service import FakeClock
from tests.test_session_service import WIDE_POLICY
from tests.test_session_service import result_for
from tests.test_session_service import seed_user_with_credential
from tests.test_session_service import session_count

SCOPE_ID = bytes(range(1, 17))
SEED_KEY_BYTES = bytes(range(33, 65))
OTHER_SEED_KEY_BYTES = bytes(range(65, 97))
DIGEST_KEY = bytes(range(100, 132))
SOURCE = trusted_source_from_ingress_address("192.0.2.10")
THREADS = 4


class Environment:
    def __init__(self, cursor, auth, mfa, maintenance, provider):
        self.cursor = cursor
        self.auth = auth
        self.mfa = mfa
        self.maintenance = maintenance
        self.provider = provider


class Counting:
    # Wraps a connection factory and counts the connections that it made
    def __init__(self, connect):
        self.connect = connect
        self.count = 0

    def __call__(self):
        self.count += 1
        return self.connect()


def make_provider(key_bytes=SEED_KEY_BYTES):
    key = DevKey(
        key_purpose=KEY_PURPOSE_AUTHENTICATOR_SEED,
        kek_id="mfa-test-kek",
        kek_version=1,
        key_bytes=key_bytes,
    )
    return DevKeyProvider(keyring=DevKeyring(environment="test", keys=(key,)))


@pytest.fixture
def clock():
    return FakeClock(datetime.now(timezone.utc).replace(microsecond=0))


@pytest.fixture
def env(migrated_cursor, runtime_roles):
    owner, create_role = runtime_roles
    auth_role, connect_auth = create_role("auth")
    mfa_role, connect_mfa = create_role("mfa")
    maintenance_role, connect_maintenance = create_role("mfa_maintenance")
    return Environment(
        migrated_cursor, connect_auth, connect_mfa, connect_maintenance, make_provider()
    )


def make_limiter(clock, policy_value=DEVELOPMENT_MFA_VERIFY_POLICY, store=None):
    if store is None:
        store = FakeStore()
    return DistributedRateLimiter(
        store=store,
        policy=policy_value,
        pseudonymizer=RateLimitPseudonymizer(key=b"k" * 32),
        clock=clock,
        sleep=no_sleep,
        random_fraction=half,
    )


def no_sleep(seconds):
    return None


def half():
    return 0.5


def authorization_for(user_id):
    # Only a test makes this: no production code has the private key.
    return mfa_enrollment.TrustedActivationAuthorization(mfa_enrollment._ACTIVATION_KEY, user_id)


def seed_bytes(pending):
    text = pending.seed_text
    padding = "=" * (-len(text) % 8)
    return base64.b32decode(text + padding)


def code_at(seed, clock, offset=0):
    return compute_totp(seed, get_time_step(clock.now) + offset)


def activate(env, clock, user_id, limiter=None):
    # Enrolls and activates the first authenticator. Returns the seed.
    if limiter is None:
        limiter = make_limiter(clock)
    authorization = authorization_for(user_id)
    started = mfa_enrollment.begin_first_enrollment(
        authorization, env.auth, env.mfa, env.provider, SCOPE_ID, WIDE_POLICY, clock
    )
    assert started.reason == mfa_enrollment.REASON_STARTED
    seed = seed_bytes(started.pending)
    outcome = mfa_enrollment.confirm_enrollment(
        authorization,
        started.pending.authenticator_id,
        code_at(seed, clock),
        SOURCE,
        limiter,
        env.auth,
        env.mfa,
        env.provider,
        SCOPE_ID,
        WIDE_POLICY,
        clock,
    )
    assert outcome.reason == mfa_enrollment.REASON_ACTIVATED
    return seed, started.pending.authenticator_id


def login(env, clock, result, seed, limiter=None, code=None, challenge=None):
    # One full second factor step. The clock moves on first, so the code is
    # of a newer time step than the one that the enrollment used.
    if limiter is None:
        limiter = make_limiter(clock)
    if challenge is None:
        outcome = mfa_service.start_mfa_challenge(result, env.auth, WIDE_POLICY, clock)
        assert outcome.external_code == mfa_service.EXTERNAL_CHALLENGE_ISSUED
        challenge = outcome.challenge
    if code is None:
        code = code_at(seed, clock)
    return mfa_service.complete_mfa_login(
        result,
        challenge.token,
        code,
        SOURCE,
        limiter,
        env.mfa,
        env.auth,
        env.provider,
        SCOPE_ID,
        WIDE_POLICY,
        clock,
    )


def login_with_session(env, clock, user_id, seed):
    clock.advance(timedelta(seconds=30))
    result = result_for(env.cursor, user_id)
    outcome = login(env, clock, result, seed)
    assert outcome.reason == session_service.REASON_ISSUED
    return outcome.issued.token


def prepared_user(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    seed, authenticator_id = activate(env, clock, user_id)
    return user_id, seed, authenticator_id


def count_rows(cursor, table, user_id=None):
    if user_id is None:
        cursor.execute("SELECT COUNT(*) FROM " + table)
    else:
        cursor.execute("SELECT COUNT(*) FROM " + table + " WHERE user_id = %s", (user_id,))
    return cursor.fetchone()[0]


# ENROLLMENT


def test_first_enrollment_is_blocked_without_a_trusted_authorization(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)

    for bad in (None, user_id, "authorization", object()):
        outcome = mfa_enrollment.begin_first_enrollment(
            bad, env.auth, env.mfa, env.provider, SCOPE_ID, WIDE_POLICY, clock
        )
        assert outcome.reason == mfa_enrollment.REASON_STEP_UP_REQUIRED

    assert count_rows(env.cursor, "mfa_authenticators") == 0


def test_authorization_cannot_be_built_without_the_private_key():
    for bad_key in (None, object(), "key"):
        with pytest.raises(ValueError):
            mfa_enrollment.TrustedActivationAuthorization(bad_key, 1)


def test_no_production_code_creates_an_activation_authorization():
    root = Path(session_service.__file__).resolve().parents[1]
    offenders = []
    for path in sorted(root.rglob("*.py")):
        if path.name == "mfa_enrollment.py":
            continue
        text = path.read_text(encoding="utf-8")
        if "TrustedActivationAuthorization(" in text:
            offenders.append(str(path))
        if "_ACTIVATION_KEY" in text:
            offenders.append(str(path))

    assert offenders == []


def test_seed_is_stored_only_as_an_envelope(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    seed, authenticator_id = activate(env, clock, user_id)

    env.cursor.execute(
        "SELECT wrapped_key, payload, dek_id FROM mfa_authenticators WHERE id = %s",
        (authenticator_id,),
    )
    wrapped_key, payload, dek_id = env.cursor.fetchone()

    assert seed not in bytes(payload)
    assert seed not in bytes(wrapped_key)
    assert seed not in bytes(dek_id)
    assert len(bytes(payload)) > len(seed)


def test_pending_enrollment_does_not_authenticate_and_expires(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    started = mfa_enrollment.begin_first_enrollment(
        authorization_for(user_id), env.auth, env.mfa, env.provider, SCOPE_ID, WIDE_POLICY, clock
    )
    seed = seed_bytes(started.pending)

    # No activation marker: a challenge cannot be issued for the account
    result = result_for(env.cursor, user_id)
    refused = mfa_service.start_mfa_challenge(result, env.auth, WIDE_POLICY, clock)
    assert refused.external_code == mfa_service.EXTERNAL_CHALLENGE_REFUSED

    # After the enrollment time the code activates nothing
    clock.advance(mfa_enrollment.ENROLLMENT_LIFETIME + timedelta(seconds=1))
    outcome = mfa_enrollment.confirm_enrollment(
        authorization_for(user_id),
        started.pending.authenticator_id,
        code_at(seed, clock),
        SOURCE,
        make_limiter(clock),
        env.auth,
        env.mfa,
        env.provider,
        SCOPE_ID,
        WIDE_POLICY,
        clock,
    )
    assert outcome.reason == mfa_enrollment.REASON_REFUSED
    assert count_rows(env.cursor, "mfa_authenticator_activations") == 0


def test_wrong_code_does_not_activate(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    started = mfa_enrollment.begin_first_enrollment(
        authorization_for(user_id), env.auth, env.mfa, env.provider, SCOPE_ID, WIDE_POLICY, clock
    )
    seed = seed_bytes(started.pending)
    wrong = str((int(code_at(seed, clock)) + 1) % 1000000).zfill(6)

    outcome = mfa_enrollment.confirm_enrollment(
        authorization_for(user_id),
        started.pending.authenticator_id,
        wrong,
        SOURCE,
        make_limiter(clock),
        env.auth,
        env.mfa,
        env.provider,
        SCOPE_ID,
        WIDE_POLICY,
        clock,
    )

    assert outcome.reason == mfa_enrollment.REASON_INVALID_CODE
    assert count_rows(env.cursor, "mfa_authenticator_activations") == 0
    assert count_rows(env.cursor, "mfa_totp_steps") == 0


def test_authorization_cannot_replace_an_active_authenticator(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)

    outcome = mfa_enrollment.begin_first_enrollment(
        authorization_for(user_id), env.auth, env.mfa, env.provider, SCOPE_ID, WIDE_POLICY, clock
    )

    assert outcome.reason == mfa_enrollment.REASON_ALREADY_ACTIVE


def test_pending_enrollments_per_user_are_bounded(env, clock):
    user_id = seed_user_with_credential(env.cursor, EMAIL)
    reasons = []
    for _ in range(mfa_enrollment.MAX_PENDING_ENROLLMENTS + 2):
        outcome = mfa_enrollment.begin_first_enrollment(
            authorization_for(user_id),
            env.auth,
            env.mfa,
            env.provider,
            SCOPE_ID,
            WIDE_POLICY,
            clock,
        )
        reasons.append(outcome.reason)

    assert reasons.count(mfa_enrollment.REASON_STARTED) == mfa_enrollment.MAX_PENDING_ENROLLMENTS
    assert count_rows(env.cursor, "mfa_authenticators") == mfa_enrollment.MAX_PENDING_ENROLLMENTS


def test_password_alone_cannot_start_a_replacement(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)

    for bad in (None, "", "not a session", generate_token()):
        outcome = mfa_enrollment.begin_enrollment_with_session(
            bad, env.auth, env.mfa, env.provider, SCOPE_ID, WIDE_POLICY, clock
        )
        assert outcome.reason == mfa_enrollment.REASON_STEP_UP_REQUIRED

    assert count_rows(env.cursor, "mfa_authenticators") == 1


def test_replacement_needs_a_fresh_session_and_raises_the_generation(env, clock):
    user_id, seed, old_id = prepared_user(env, clock)
    token = login_with_session(env, clock, user_id, seed)
    generation = result_for(env.cursor, user_id).auth_generation

    started = mfa_enrollment.begin_enrollment_with_session(
        token, env.auth, env.mfa, env.provider, SCOPE_ID, WIDE_POLICY, clock
    )
    assert started.reason == mfa_enrollment.REASON_STARTED
    new_seed = seed_bytes(started.pending)

    clock.advance(timedelta(seconds=30))
    outcome = mfa_enrollment.confirm_enrollment(
        token,
        started.pending.authenticator_id,
        code_at(new_seed, clock),
        SOURCE,
        make_limiter(clock),
        env.auth,
        env.mfa,
        env.provider,
        SCOPE_ID,
        WIDE_POLICY,
        clock,
    )

    assert outcome.reason == mfa_enrollment.REASON_ACTIVATED
    assert result_for(env.cursor, user_id).auth_generation == generation + 1
    env.cursor.execute(
        "SELECT COUNT(*) FROM mfa_authenticator_revocations WHERE authenticator_id = %s",
        (old_id,),
    )
    assert env.cursor.fetchone()[0] == 1
    # The session that started the replacement ended with the generation
    checked = session_service.validate_session(token, env.auth, WIDE_POLICY, clock)
    assert checked.valid is False


def test_stale_session_cannot_start_a_replacement(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    token = login_with_session(env, clock, user_id, seed)

    clock.advance(mfa_enrollment.STEP_UP_FRESHNESS + timedelta(seconds=1))
    outcome = mfa_enrollment.begin_enrollment_with_session(
        token, env.auth, env.mfa, env.provider, SCOPE_ID, WIDE_POLICY, clock
    )

    assert outcome.reason == mfa_enrollment.REASON_STEP_UP_REQUIRED


def test_revocation_raises_the_generation_and_blocks_login(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    token = login_with_session(env, clock, user_id, seed)
    generation = result_for(env.cursor, user_id).auth_generation

    outcome = mfa_enrollment.revoke_authenticator(
        token, authenticator_id, env.auth, WIDE_POLICY, clock
    )

    assert outcome.reason == mfa_enrollment.REASON_REVOKED
    result = result_for(env.cursor, user_id)
    assert result.auth_generation == generation + 1
    refused = mfa_service.start_mfa_challenge(result, env.auth, WIDE_POLICY, clock)
    assert refused.external_code == mfa_service.EXTERNAL_CHALLENGE_REFUSED
    again = mfa_enrollment.revoke_authenticator(
        token, authenticator_id, env.auth, WIDE_POLICY, clock
    )
    assert again.reason == mfa_enrollment.REASON_STEP_UP_REQUIRED


def test_revoking_another_users_authenticator_is_refused(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    other_id = seed_user_with_credential(env.cursor, "sec25.other@example.com")
    other_seed, other_authenticator = activate(env, clock, other_id)
    token = login_with_session(env, clock, user_id, seed)

    outcome = mfa_enrollment.revoke_authenticator(
        token, other_authenticator, env.auth, WIDE_POLICY, clock
    )

    assert outcome.reason == mfa_enrollment.REASON_REFUSED
    env.cursor.execute("SELECT COUNT(*) FROM mfa_authenticator_revocations")
    assert env.cursor.fetchone()[0] == 0


def bump_generation_once(monkeypatch, module, name, env, user_id):
    # Wraps a function of the enrollment module. Before its first call the
    # generation of the account is raised by another connection, as a
    # concurrent "revoke all sessions" would do between the session check and
    # the write of the service.
    real = getattr(module, name)
    state = {"done": False}

    def wrapper(cursor, *arguments):
        if not state["done"]:
            state["done"] = True
            env.cursor.execute(
                "INSERT INTO account_auth_state (user_id, auth_generation) "
                "SELECT %s, MAX(auth_generation) + 1 FROM account_auth_state WHERE user_id = %s",
                (user_id, user_id),
            )
        return real(cursor, *arguments)

    monkeypatch.setattr(module, name, wrapper)


def test_confirm_refuses_a_session_that_died_during_the_request(env, clock, monkeypatch):
    user_id, seed, old_id = prepared_user(env, clock)
    token = login_with_session(env, clock, user_id, seed)
    started = mfa_enrollment.begin_enrollment_with_session(
        token, env.auth, env.mfa, env.provider, SCOPE_ID, WIDE_POLICY, clock
    )
    new_seed = seed_bytes(started.pending)
    bump_generation_once(
        monkeypatch, mfa_enrollment, "select_active_mfa_authenticator_state", env, user_id
    )

    clock.advance(timedelta(seconds=30))
    outcome = mfa_enrollment.confirm_enrollment(
        token,
        started.pending.authenticator_id,
        code_at(new_seed, clock),
        SOURCE,
        make_limiter(clock),
        env.auth,
        env.mfa,
        env.provider,
        SCOPE_ID,
        WIDE_POLICY,
        clock,
    )

    assert outcome.reason == mfa_enrollment.REASON_STEP_UP_REQUIRED
    # The old authenticator stays active and the new one stays pending
    assert count_rows(env.cursor, "mfa_authenticator_revocations") == 0
    assert count_rows(env.cursor, "mfa_authenticator_activations") == 1


def test_revoke_refuses_a_session_that_died_during_the_request(env, clock, monkeypatch):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    token = login_with_session(env, clock, user_id, seed)
    bump_generation_once(
        monkeypatch, mfa_enrollment, "select_account_auth_state", env, user_id
    )

    outcome = mfa_enrollment.revoke_authenticator(
        token, authenticator_id, env.auth, WIDE_POLICY, clock
    )

    assert outcome.reason == mfa_enrollment.REASON_STEP_UP_REQUIRED
    assert count_rows(env.cursor, "mfa_authenticator_revocations") == 0


def test_session_cannot_activate_the_first_authenticator(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    token = login_with_session(env, clock, user_id, seed)
    started = mfa_enrollment.begin_enrollment_with_session(
        token, env.auth, env.mfa, env.provider, SCOPE_ID, WIDE_POLICY, clock
    )
    new_seed = seed_bytes(started.pending)
    # The active authenticator disappears (for example by a restore)
    env.cursor.execute(
        "INSERT INTO mfa_authenticator_revocations (authenticator_id) VALUES (%s)",
        (authenticator_id,),
    )

    clock.advance(timedelta(seconds=30))
    outcome = mfa_enrollment.confirm_enrollment(
        token,
        started.pending.authenticator_id,
        code_at(new_seed, clock),
        SOURCE,
        make_limiter(clock),
        env.auth,
        env.mfa,
        env.provider,
        SCOPE_ID,
        WIDE_POLICY,
        clock,
    )

    assert outcome.reason == mfa_enrollment.REASON_REFUSED
    assert count_rows(env.cursor, "mfa_authenticator_activations") == 1


# LOGIN


def test_login_with_a_correct_code_issues_one_aal2_session(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)

    token = login_with_session(env, clock, user_id, seed)

    checked = session_service.validate_session(token, env.auth, WIDE_POLICY, clock)
    assert checked.valid is True
    assert checked.descriptor.user_id == user_id
    assert session_count(env.cursor, user_id) == 1


def test_wrong_code_refuses_and_keeps_the_challenge_usable(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    clock.advance(timedelta(seconds=30))
    result = result_for(env.cursor, user_id)
    challenge = mfa_service.start_mfa_challenge(result, env.auth, WIDE_POLICY, clock).challenge
    wrong = str((int(code_at(seed, clock)) + 1) % 1000000).zfill(6)

    refused = login(env, clock, result, seed, code=wrong, challenge=challenge)
    assert refused.reason == session_service.REASON_INVALID_EVIDENCE
    assert session_count(env.cursor, user_id) == 0
    assert count_rows(env.cursor, "mfa_challenge_consumptions") == 0

    accepted = login(env, clock, result, seed, challenge=challenge)
    assert accepted.reason == session_service.REASON_ISSUED


def test_accepted_time_step_cannot_be_used_again(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    clock.advance(timedelta(seconds=30))
    result = result_for(env.cursor, user_id)
    code = code_at(seed, clock)

    first = login(env, clock, result, seed, code=code)
    second = login(env, clock, result, seed, code=code)

    assert first.reason == session_service.REASON_ISSUED
    assert second.reason == session_service.REASON_INVALID_EVIDENCE
    assert session_count(env.cursor, user_id) == 1


def test_older_step_is_refused_after_a_newer_one(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    clock.advance(timedelta(seconds=30))
    result = result_for(env.cursor, user_id)

    newer = login(env, clock, result, seed, code=code_at(seed, clock, 1))
    older = login(env, clock, result, seed, code=code_at(seed, clock, 0))

    assert newer.reason == session_service.REASON_ISSUED
    assert older.reason == session_service.REASON_INVALID_EVIDENCE


def test_consumed_challenge_cannot_be_used_with_a_new_step(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    clock.advance(timedelta(seconds=30))
    result = result_for(env.cursor, user_id)
    challenge = mfa_service.start_mfa_challenge(result, env.auth, WIDE_POLICY, clock).challenge

    first = login(env, clock, result, seed, code=code_at(seed, clock), challenge=challenge)
    second = login(env, clock, result, seed, code=code_at(seed, clock, 1), challenge=challenge)

    assert first.reason == session_service.REASON_ISSUED
    assert second.reason == session_service.REASON_INVALID_EVIDENCE
    assert session_count(env.cursor, user_id) == 1


def test_challenge_of_another_user_or_unknown_token_is_refused(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    other_id = seed_user_with_credential(env.cursor, "sec25.other@example.com")
    other_seed, other_authenticator = activate(env, clock, other_id)
    clock.advance(timedelta(seconds=30))
    result = result_for(env.cursor, user_id)
    other_result = result_for(env.cursor, other_id)
    other_challenge = mfa_service.start_mfa_challenge(
        other_result, env.auth, WIDE_POLICY, clock
    ).challenge

    foreign = login(env, clock, result, seed, challenge=other_challenge)
    unknown = mfa_service.complete_mfa_login(
        result,
        generate_token(),
        code_at(seed, clock),
        SOURCE,
        make_limiter(clock),
        env.mfa,
        env.auth,
        env.provider,
        SCOPE_ID,
        WIDE_POLICY,
        clock,
    )
    malformed = mfa_service.complete_mfa_login(
        result,
        "short",
        code_at(seed, clock),
        SOURCE,
        make_limiter(clock),
        env.mfa,
        env.auth,
        env.provider,
        SCOPE_ID,
        WIDE_POLICY,
        clock,
    )

    assert foreign.reason == session_service.REASON_INVALID_EVIDENCE
    assert unknown.reason == session_service.REASON_INVALID_EVIDENCE
    assert malformed.reason == session_service.REASON_INVALID_EVIDENCE
    assert session_count(env.cursor, user_id) == 0


def test_expired_challenge_is_refused(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    clock.advance(timedelta(seconds=30))
    result = result_for(env.cursor, user_id)
    challenge = mfa_service.start_mfa_challenge(result, env.auth, WIDE_POLICY, clock).challenge

    clock.advance(mfa_service.CHALLENGE_LIFETIME + timedelta(seconds=1))
    outcome = login(env, clock, result, seed, challenge=challenge)

    assert outcome.reason == session_service.REASON_INVALID_EVIDENCE
    assert session_count(env.cursor, user_id) == 0


def test_challenge_age_counts_from_issued_at_not_from_expiry(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    result = result_for(env.cursor, user_id)
    digest = hash_token(generate_token(), purpose="mfa-challenge")
    issued_at = clock.now - timedelta(minutes=6)
    # A stored expiry that lies in the future must not extend the age limit
    env.cursor.execute(
        "INSERT INTO mfa_challenges (user_id, purpose, challenge_digest, credential_id, "
        "credential_version, auth_generation, issued_at, expires_at) "
        "VALUES (%s, 'mfa-login', %s, %s, %s, %s, %s, %s)",
        (
            user_id,
            digest,
            result.credential_id,
            result.credential_version,
            result.auth_generation,
            issued_at.replace(tzinfo=None),
            (clock.now + timedelta(hours=1)).replace(tzinfo=None),
        ),
    )

    connection = env.auth()
    try:
        with connection.cursor() as cursor:
            consumed = consume_mfa_challenge(
                cursor,
                digest,
                "mfa-login",
                user_id,
                result.credential_id,
                result.credential_version,
                result.auth_generation,
                clock.now.replace(tzinfo=None),
                300,
            )
        connection.rollback()
    finally:
        connection.close()

    assert consumed is None


@pytest.mark.parametrize("change", ["credential_version", "credential_id", "generation"])
def test_challenge_is_bound_to_credential_and_generation(env, clock, change):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    clock.advance(timedelta(seconds=30))
    result = result_for(env.cursor, user_id)
    challenge = mfa_service.start_mfa_challenge(result, env.auth, WIDE_POLICY, clock).challenge

    if change == "credential_version":
        env.cursor.execute(
            "UPDATE password_credentials SET version = version + 1 WHERE user_id = %s",
            (user_id,),
        )
    if change == "credential_id":
        env.cursor.execute("DELETE FROM password_credentials WHERE user_id = %s", (user_id,))
        env.cursor.execute(
            "INSERT INTO password_credentials (user_id, verifier, verifier_format) "
            "SELECT %s, %s, 'argon2id'",
            (user_id, "$argon2id$v=19$m=19456,t=2,p=1$" + "C" * 22 + "$" + "C" * 43),
        )
    if change == "generation":
        env.cursor.execute(
            "INSERT INTO account_auth_state (user_id, auth_generation) VALUES (%s, %s)",
            (user_id, result.auth_generation + 1),
        )

    outcome = login(env, clock, result, seed, challenge=challenge)

    assert outcome.reason in (
        session_service.REASON_STALE_STATE,
        session_service.REASON_INVALID_EVIDENCE,
    )
    assert session_count(env.cursor, user_id) == 0


def test_deactivated_account_gets_no_challenge_and_no_session(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    clock.advance(timedelta(seconds=30))
    result = result_for(env.cursor, user_id)
    challenge = mfa_service.start_mfa_challenge(result, env.auth, WIDE_POLICY, clock).challenge
    env.cursor.execute("UPDATE users SET is_active = FALSE WHERE id = %s", (user_id,))

    outcome = login(env, clock, result, seed, challenge=challenge)
    again = mfa_service.start_mfa_challenge(result, env.auth, WIDE_POLICY, clock)

    assert outcome.issued is None
    assert again.external_code == mfa_service.EXTERNAL_CHALLENGE_REFUSED
    assert session_count(env.cursor, user_id) == 0


def test_open_challenges_per_user_are_bounded(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    result = result_for(env.cursor, user_id)
    codes = []
    for _ in range(mfa_service.MAX_OPEN_CHALLENGES + 2):
        codes.append(mfa_service.start_mfa_challenge(result, env.auth, WIDE_POLICY, clock).external_code)

    assert codes.count(mfa_service.EXTERNAL_CHALLENGE_ISSUED) == mfa_service.MAX_OPEN_CHALLENGES


def test_challenge_stores_only_a_digest(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    result = result_for(env.cursor, user_id)
    challenge = mfa_service.start_mfa_challenge(result, env.auth, WIDE_POLICY, clock).challenge

    env.cursor.execute("SELECT challenge_digest FROM mfa_challenges")
    digests = []
    for row in env.cursor.fetchall():
        digests.append(bytes(row[0]))

    assert challenge.token.encode("ascii") not in digests
    assert hash_token(challenge.token, purpose="mfa-challenge") in digests
    assert challenge.token not in repr(challenge)


# CONCURRENCY


def run_parallel(workers):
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
    return results


def parallel_logins(env, clock, user_id, seed, same_challenge):
    # THREADS parallel attempts with a correct code. Returns the number of
    # issued sessions. Each thread uses its own connections.
    clock.advance(timedelta(seconds=30))
    result = result_for(env.cursor, user_id)
    code = code_at(seed, clock)
    shared = mfa_service.start_mfa_challenge(result, env.auth, WIDE_POLICY, clock).challenge
    limiter = make_limiter(clock)

    def make_worker():
        challenge = shared
        if not same_challenge:
            challenge = mfa_service.start_mfa_challenge(
                result, env.auth, WIDE_POLICY, clock
            ).challenge

        def worker():
            return login(env, clock, result, seed, limiter, code, challenge)

        return worker

    workers = []
    for _ in range(THREADS):
        workers.append(make_worker())
    results = run_parallel(workers)

    issued = 0
    for kind, value in results:
        if kind == "ok" and value.reason == session_service.REASON_ISSUED:
            issued += 1
    return issued


def test_parallel_requests_with_one_challenge_give_one_session(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)

    issued = parallel_logins(env, clock, user_id, seed, same_challenge=True)

    assert issued == 1
    assert session_count(env.cursor, user_id) == 1


def test_parallel_requests_with_one_step_give_one_session(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)

    issued = parallel_logins(env, clock, user_id, seed, same_challenge=False)

    assert issued == 1
    assert session_count(env.cursor, user_id) == 1


def remove_single_use(monkeypatch):
    # A mutant of the service: the durable checks always say yes
    def consume(cursor, *arguments):
        return {"id": 1}

    def record_step(cursor, *arguments):
        return 1

    monkeypatch.setattr(session_service, "consume_mfa_challenge", consume)
    monkeypatch.setattr(session_service, "insert_active_totp_step", record_step)


def test_the_parallel_tests_detect_removed_single_use_protection(env, clock, monkeypatch):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    remove_single_use(monkeypatch)

    issued = parallel_logins(env, clock, user_id, seed, same_challenge=True)

    # Without the durable checks, parallel requests all get a session.
    assert issued > 1


# RATE LIMIT AND FAIL CLOSED


def test_rate_limited_attempt_reads_no_seed_and_issues_nothing(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    clock.advance(timedelta(seconds=30))
    result = result_for(env.cursor, user_id)
    challenge = mfa_service.start_mfa_challenge(result, env.auth, WIDE_POLICY, clock).challenge
    store = FakeStore([StoreDecision(STORE_LIMITED, retry_after_seconds=30, dimension="account")])
    limiter = make_limiter(clock, store=store)
    counting_mfa = Counting(env.mfa)
    counting_env = Environment(env.cursor, env.auth, counting_mfa, env.maintenance, env.provider)

    with pytest.raises(AuthenticationRateLimitedError):
        login(counting_env, clock, result, seed, limiter, challenge=challenge)

    assert counting_mfa.count == 0
    assert session_count(env.cursor, user_id) == 0
    assert count_rows(env.cursor, "mfa_challenge_consumptions") == 0


def test_limiter_of_another_purpose_is_refused(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    result = result_for(env.cursor, user_id)
    challenge = mfa_service.start_mfa_challenge(result, env.auth, WIDE_POLICY, clock).challenge
    wrong = make_limiter(clock, policy_value=DEVELOPMENT_ACCOUNT_RECOVERY_POLICY)

    with pytest.raises(TypeError):
        login(env, clock, result, seed, wrong, challenge=challenge)


def test_key_service_failure_fails_closed_and_consumes_nothing(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    clock.advance(timedelta(seconds=30))
    result = result_for(env.cursor, user_id)
    challenge = mfa_service.start_mfa_challenge(result, env.auth, WIDE_POLICY, clock).challenge
    broken = Environment(
        env.cursor, env.auth, env.mfa, env.maintenance, make_provider(OTHER_SEED_KEY_BYTES)
    )

    with pytest.raises(mfa_service.MfaUnavailableError):
        login(broken, clock, result, seed, challenge=challenge)

    assert session_count(env.cursor, user_id) == 0
    assert count_rows(env.cursor, "mfa_challenge_consumptions") == 0


def test_database_failure_fails_closed(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    clock.advance(timedelta(seconds=30))
    result = result_for(env.cursor, user_id)
    challenge = mfa_service.start_mfa_challenge(result, env.auth, WIDE_POLICY, clock).challenge

    def broken_connect():
        raise psycopg.OperationalError("synthetic connection failure")

    broken = Environment(env.cursor, env.auth, broken_connect, env.maintenance, env.provider)

    with pytest.raises(session_service.SessionUnavailableError):
        login(broken, clock, result, seed, challenge=challenge)

    assert session_count(env.cursor, user_id) == 0


# ROLE PRIVILEGES


def test_auth_role_cannot_read_seed_envelope_columns(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    connection = env.auth()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        for column in ("payload", "wrapped_key", "dek_id"):
            assert_postgres_error(
                cursor,
                psycopg.errors.InsufficientPrivilege,
                "SELECT " + column + " FROM mfa_authenticators",
            )


def test_mfa_role_cannot_consume_issue_or_record_steps(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    connection = env.mfa()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        for statement in (
            "INSERT INTO mfa_challenge_consumptions (challenge_id) VALUES (1)",
            "INSERT INTO mfa_totp_steps (authenticator_id, time_step) VALUES (1, 1)",
            "INSERT INTO mfa_authenticator_activations (authenticator_id, user_id, sequence) VALUES (1, 1, 5)",
            "INSERT INTO mfa_authenticator_revocations (authenticator_id) VALUES (1)",
            "INSERT INTO sessions (user_id) VALUES (1)",
            "SELECT * FROM mfa_challenges",
            "SELECT * FROM mfa_recovery_codes",
            "UPDATE mfa_authenticators SET payload = ''::bytea",
            "DELETE FROM mfa_authenticators",
        ):
            assert_postgres_error(cursor, psycopg.errors.InsufficientPrivilege, statement)


def test_maintenance_role_cannot_read_secrets_or_digests(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    connection = env.maintenance()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        for statement in (
            "SELECT payload FROM mfa_authenticators",
            "SELECT wrapped_key FROM mfa_authenticators",
            "SELECT challenge_digest FROM mfa_challenges",
            "SELECT code_digest FROM mfa_recovery_codes",
            "INSERT INTO mfa_challenges (user_id) VALUES (1)",
        ):
            assert_postgres_error(cursor, psycopg.errors.InsufficientPrivilege, statement)


# RETENTION


def test_purge_removes_only_ended_records_after_the_grace_time(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    result = result_for(env.cursor, user_id)
    mfa_service.start_mfa_challenge(result, env.auth, WIDE_POLICY, clock)
    assert count_rows(env.cursor, "mfa_challenges") == 1

    early = mfa_service.purge_expired_mfa_records(env.maintenance, clock)
    assert count_rows(env.cursor, "mfa_challenges") == 1
    assert early["challenges"] == 0

    clock.advance(mfa_service.CHALLENGE_LIFETIME + mfa_service.MFA_RETENTION_GRACE + timedelta(seconds=1))
    late = mfa_service.purge_expired_mfa_records(env.maintenance, clock)

    assert late["challenges"] == 1
    assert count_rows(env.cursor, "mfa_challenges") == 0
    # The active authenticator and its activation stay
    assert count_rows(env.cursor, "mfa_authenticators") == 1


# RECOVERY CODES


def digester():
    return mfa_recovery.RecoveryCodeDigester(key=DIGEST_KEY)


def make_codes(env, clock, user_id, seed):
    token = login_with_session(env, clock, user_id, seed)
    outcome = mfa_recovery.generate_recovery_codes(
        token, env.auth, env.mfa, digester(), WIDE_POLICY, clock
    )
    assert outcome.reason == mfa_recovery.REASON_CREATED
    return outcome.code_set.codes, token


def redeem(env, clock, user_id, code, limiter=None):
    if limiter is None:
        limiter = make_limiter(clock, DEVELOPMENT_ACCOUNT_RECOVERY_POLICY)
    result = result_for(env.cursor, user_id)
    challenge = mfa_service.start_mfa_challenge(result, env.auth, WIDE_POLICY, clock).challenge
    return mfa_recovery.redeem_recovery_code(
        result,
        challenge.token,
        code,
        SOURCE,
        limiter,
        env.auth,
        digester(),
        WIDE_POLICY,
        clock,
    )


def test_recovery_codes_are_strong_unique_and_stored_as_digests(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)

    codes, token = make_codes(env, clock, user_id, seed)

    assert len(codes) == mfa_recovery.RECOVERY_CODE_COUNT
    assert len(set(codes)) == len(codes)
    for code in codes:
        assert len(code) == 22
        assert len(mfa_recovery._decode_code(code)) == 16
    env.cursor.execute("SELECT code_digest FROM mfa_recovery_codes")
    stored = []
    for row in env.cursor.fetchall():
        stored.append(bytes(row[0]))
    assert len(stored) == len(codes)
    for code in codes:
        assert code.encode("ascii") not in stored
        assert mfa_recovery._decode_code(code) not in stored
        assert digester().digest(user_id, code) in stored


def test_recovery_needs_a_fresh_strong_session(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)

    outcome = mfa_recovery.generate_recovery_codes(
        None, env.auth, env.mfa, digester(), WIDE_POLICY, clock
    )

    assert outcome.reason == mfa_recovery.REASON_STEP_UP_REQUIRED
    assert count_rows(env.cursor, "mfa_recovery_sets") == 0


def test_recovery_code_works_once_and_gives_a_proof_not_a_session(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    codes, token = make_codes(env, clock, user_id, seed)
    sessions_before = session_count(env.cursor, user_id)

    first = redeem(env, clock, user_id, codes[0])
    second = redeem(env, clock, user_id, codes[0])

    assert first.reason == mfa_recovery.REASON_REDEEMED
    assert first.external_code == mfa_recovery.EXTERNAL_REDEEMED
    assert second.reason == mfa_recovery.REASON_REFUSED
    assert session_count(env.cursor, user_id) == sessions_before
    assert first.proof.token not in repr(first.proof)

    consumed = mfa_recovery.consume_recovery_proof_once(
        first.proof.token, user_id, env.auth, WIDE_POLICY, clock
    )
    again = mfa_recovery.consume_recovery_proof_once(
        first.proof.token, user_id, env.auth, WIDE_POLICY, clock
    )
    assert consumed is True
    assert again is False


def test_wrong_recovery_code_consumes_nothing(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    codes, token = make_codes(env, clock, user_id, seed)
    consumptions = count_rows(env.cursor, "mfa_recovery_code_consumptions")
    wrong = mfa_recovery._encode_code(bytes(range(1, 17)))

    outcome = redeem(env, clock, user_id, wrong)
    garbage = redeem(env, clock, user_id, "not-a-code")

    assert outcome.reason == mfa_recovery.REASON_REFUSED
    assert garbage.reason == mfa_recovery.REASON_REFUSED
    assert count_rows(env.cursor, "mfa_recovery_code_consumptions") == consumptions


def test_recovery_code_of_another_user_is_refused(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    codes, token = make_codes(env, clock, user_id, seed)
    other_id = seed_user_with_credential(env.cursor, "sec25.other@example.com")
    activate(env, clock, other_id)

    outcome = redeem(env, clock, other_id, codes[0])

    assert outcome.reason == mfa_recovery.REASON_REFUSED


def test_new_set_revokes_the_old_set(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    old_codes, token = make_codes(env, clock, user_id, seed)
    new_codes, newer_token = make_codes(env, clock, user_id, seed)

    old = redeem(env, clock, user_id, old_codes[0])
    new = redeem(env, clock, user_id, new_codes[0])

    assert old.reason == mfa_recovery.REASON_REFUSED
    assert new.reason == mfa_recovery.REASON_REDEEMED


def test_parallel_redemption_of_one_code_gives_one_proof(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    codes, token = make_codes(env, clock, user_id, seed)
    result = result_for(env.cursor, user_id)
    limiter = make_limiter(clock, DEVELOPMENT_ACCOUNT_RECOVERY_POLICY)

    def make_worker():
        challenge = mfa_service.start_mfa_challenge(result, env.auth, WIDE_POLICY, clock).challenge

        def worker():
            return mfa_recovery.redeem_recovery_code(
                result,
                challenge.token,
                codes[0],
                SOURCE,
                limiter,
                env.auth,
                digester(),
                WIDE_POLICY,
                clock,
            )

        return worker

    workers = []
    for _ in range(THREADS):
        workers.append(make_worker())
    results = run_parallel(workers)

    redeemed = 0
    for kind, value in results:
        if kind == "ok" and value.reason == mfa_recovery.REASON_REDEEMED:
            redeemed += 1
    assert redeemed == 1


def test_recovery_limiter_must_have_the_recovery_purpose(env, clock):
    user_id, seed, authenticator_id = prepared_user(env, clock)
    codes, token = make_codes(env, clock, user_id, seed)

    with pytest.raises(TypeError):
        redeem(env, clock, user_id, codes[0], make_limiter(clock))


def test_digester_binds_user_and_rejects_weak_keys():
    code = mfa_recovery._encode_code(bytes(range(1, 17)))

    assert digester().digest(1, code) != digester().digest(2, code)
    assert digester().digest(1, code) == digester().digest(1, code)
    assert digester().digest(1, code[:-1]) is None
    for bad_key in (None, "key", b"short", bytes(32)):
        with pytest.raises(ValueError):
            mfa_recovery.RecoveryCodeDigester(key=bad_key)
    assert "hidden" in repr(digester())
