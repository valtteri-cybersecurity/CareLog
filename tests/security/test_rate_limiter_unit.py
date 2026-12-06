import dataclasses
import pickle
from datetime import datetime
from datetime import timedelta
from datetime import timezone

import pytest

from carelog.security import rate_limit_policy as policy
from carelog.security import rate_limiter as limiter_module
from carelog.security.password_authentication import login_rate_limit_key
from carelog.security.rate_limit_policy import DEVELOPMENT_PASSWORD_LOGIN_POLICY
from carelog.security.rate_limit_source import trusted_source_from_ingress_address
from carelog.security.rate_limiter import AdmissionLease
from carelog.security.rate_limiter import DistributedRateLimiter
from carelog.security.rate_limiter import RateLimitPseudonymizer
from carelog.security.rate_limiter import ReservationRequest
from carelog.security.rate_limiter import StoreCommitUnknownError
from carelog.security.rate_limiter import StoreConflictError
from carelog.security.rate_limiter import StoreDecision
from carelog.security.rate_limiter import StoreUnavailableError
from carelog.security.rate_limiter import STORE_ALLOWED
from carelog.security.rate_limiter import STORE_CAPACITY_FULL
from carelog.security.rate_limiter import STORE_LIMITED

NOW = datetime(2030, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
ACCOUNT = "user@example.com"
POOL = policy.POOL_ARGON2ID_STANDARD
PSEUDONYM_KEY = b"k" * 32


class FixedClock:
    def __init__(self, value):
        self.value = value

    def __call__(self):
        return self.value


class SleepRecorder:
    def __init__(self):
        self.sleeps = []

    def __call__(self, seconds):
        self.sleeps.append(seconds)


class FixedFraction:
    def __init__(self, value):
        self.value = value

    def __call__(self):
        return self.value


class FakeStore:
    # An in-memory provider of the RateLimitStore contract. It does not count:
    # each reserve returns the next scripted answer (a StoreDecision or an
    # exception). Without a script every reserve is allowed.
    def __init__(self, script=()):
        self.script = list(script)
        self.reserve_calls = []
        self.release_calls = []
        self.release_error = None

    def reserve(self, request):
        self.reserve_calls.append(request)
        item = StoreDecision(STORE_ALLOWED)
        if len(self.script) > 0:
            item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def release(self, pool, lease_id):
        self.release_calls.append((pool, lease_id))
        if self.release_error is not None:
            raise self.release_error


def make_pseudonymizer():
    return RateLimitPseudonymizer(key=PSEUDONYM_KEY)


def make_limiter(store, clock=None, policy_value=None, sleeps=None, fraction=0.5):
    if clock is None:
        clock = FixedClock(NOW)
    if policy_value is None:
        policy_value = DEVELOPMENT_PASSWORD_LOGIN_POLICY
    if sleeps is None:
        sleeps = SleepRecorder()
    return DistributedRateLimiter(
        store=store,
        policy=policy_value,
        pseudonymizer=make_pseudonymizer(),
        clock=clock,
        sleep=sleeps,
        random_fraction=FixedFraction(fraction),
    )


def make_source(address="192.0.2.10"):
    return trusted_source_from_ingress_address(address)


def admit(limiter, account=ACCOUNT, address="192.0.2.10", pool=POOL):
    return limiter.admit(
        account_key=account,
        source=make_source(address),
        pool=pool,
    )


def find_counter(counters, dimension, max_attempts):
    found = None
    for counter in counters:
        if counter.dimension == dimension and counter.max_attempts == max_attempts:
            found = counter
    return found


# DECISIONS


def test_allowed_decision_carries_a_lease():
    store = FakeStore()
    decision = admit(make_limiter(store))

    assert decision.allowed
    assert decision.kind == limiter_module.KIND_ALLOWED
    assert decision.event_code == limiter_module.EVENT_ALLOWED
    assert decision.lease.pool == POOL
    assert decision.lease.lease_id == store.reserve_calls[0].lease_id
    assert decision.retry_after_seconds is None


@pytest.mark.parametrize(
    "dimension, event_code",
    [
        (policy.DIMENSION_ACCOUNT, limiter_module.EVENT_LIMITED_ACCOUNT),
        (policy.DIMENSION_SOURCE, limiter_module.EVENT_LIMITED_SOURCE),
        (policy.DIMENSION_ACCOUNT_SOURCE, limiter_module.EVENT_LIMITED_ACCOUNT_SOURCE),
        (policy.DIMENSION_GLOBAL, limiter_module.EVENT_LIMITED_GLOBAL),
    ],
)
def test_each_limited_dimension_has_its_own_event_code(dimension, event_code):
    store = FakeStore([StoreDecision(STORE_LIMITED, dimension=dimension, retry_after_seconds=7)])
    decision = admit(make_limiter(store))

    assert decision.kind == limiter_module.KIND_RATE_LIMITED
    assert decision.event_code == event_code
    assert decision.retry_after_seconds == 7
    assert decision.lease is None
    assert not decision.allowed


def test_capacity_full_is_capacity_exceeded_without_lease():
    store = FakeStore([StoreDecision(STORE_CAPACITY_FULL)])
    decision = admit(make_limiter(store))

    assert decision.kind == limiter_module.KIND_CAPACITY_EXCEEDED
    assert decision.event_code == limiter_module.EVENT_CAPACITY_EXCEEDED
    assert decision.lease is None
    assert decision.retry_after_seconds is None


@pytest.mark.parametrize(
    "error, event_code",
    [
        (StoreUnavailableError("synthetic"), limiter_module.EVENT_PROVIDER_ERROR),
        (RuntimeError("synthetic"), limiter_module.EVENT_PROVIDER_ERROR),
        (StoreCommitUnknownError("synthetic"), limiter_module.EVENT_COMMIT_UNKNOWN),
    ],
)
def test_provider_errors_are_failures_and_never_allowed(error, event_code):
    store = FakeStore([error])
    decision = admit(make_limiter(store))

    assert decision.kind == limiter_module.KIND_PROVIDER_FAILURE
    assert decision.event_code == event_code
    assert decision.lease is None
    assert not decision.allowed


@pytest.mark.parametrize("answer", ["allowed", None, 1, {"kind": "allowed"}])
def test_wrong_return_type_is_a_provider_failure(answer):
    store = FakeStore([answer])
    decision = admit(make_limiter(store))

    assert decision.kind == limiter_module.KIND_PROVIDER_FAILURE
    assert decision.event_code == limiter_module.EVENT_PROVIDER_ERROR
    assert decision.lease is None


def test_bad_clock_is_a_provider_failure_without_store_call():
    def broken_clock():
        raise RuntimeError("synthetic clock failure")

    store = FakeStore()
    limiter = make_limiter(store, clock=broken_clock)
    decision = admit(limiter)

    assert decision.kind == limiter_module.KIND_PROVIDER_FAILURE
    assert decision.event_code == limiter_module.EVENT_CLOCK_ERROR
    assert store.reserve_calls == []


@pytest.mark.parametrize(
    "value",
    [
        datetime(2030, 1, 1, 12, 0, 0),
        "2030-01-01T12:00:00Z",
        NOW.replace(tzinfo=timezone(timedelta(hours=1))),
        None,
    ],
)
def test_bad_clock_values_are_refused(value):
    store = FakeStore()
    decision = admit(make_limiter(store, clock=FixedClock(value)))

    assert decision.kind == limiter_module.KIND_PROVIDER_FAILURE
    assert decision.event_code == limiter_module.EVENT_CLOCK_ERROR
    assert store.reserve_calls == []


# RETRIES


def test_conflicts_are_retried_up_to_the_policy_limit_then_refused():
    store = FakeStore([StoreConflictError("synthetic")] * 3)
    sleeps = SleepRecorder()
    decision = admit(make_limiter(store, sleeps=sleeps))

    assert decision.kind == limiter_module.KIND_PROVIDER_FAILURE
    assert decision.event_code == limiter_module.EVENT_PROVIDER_CONFLICT
    assert len(store.reserve_calls) == DEVELOPMENT_PASSWORD_LOGIN_POLICY.max_store_attempts
    assert len(sleeps.sleeps) == 2


def test_conflict_then_success_is_allowed_after_a_retry():
    store = FakeStore([StoreConflictError("synthetic"), StoreConflictError("synthetic")])
    decision = admit(make_limiter(store))

    assert decision.allowed
    assert len(store.reserve_calls) == 3


def test_retry_backoff_uses_full_jitter_with_the_injected_fraction():
    store = FakeStore([StoreConflictError("synthetic")] * 3)
    sleeps = SleepRecorder()
    admit(make_limiter(store, sleeps=sleeps, fraction=0.5))

    # Ceilings: base 0.02 * 2^(n-1) = 0.02, 0.04. Fraction 0.5 halves them.
    assert len(sleeps.sleeps) == 2
    assert sleeps.sleeps[0] == pytest.approx(0.01)
    assert sleeps.sleeps[1] == pytest.approx(0.02)


def test_retry_backoff_is_capped_and_never_sleeps_after_the_last_attempt():
    capped = dataclasses.replace(
        DEVELOPMENT_PASSWORD_LOGIN_POLICY,
        max_store_attempts=5,
        backoff_cap_seconds=0.05,
    )
    store = FakeStore([StoreConflictError("synthetic")] * 5)
    sleeps = SleepRecorder()
    decision = admit(make_limiter(store, policy_value=capped, sleeps=sleeps, fraction=1.0))

    assert decision.event_code == limiter_module.EVENT_PROVIDER_CONFLICT
    assert len(store.reserve_calls) == 5
    # Ceilings 0.02, 0.04, then capped to 0.05 for the next two retries
    assert len(sleeps.sleeps) == 4
    assert sleeps.sleeps[0] == pytest.approx(0.02)
    assert sleeps.sleeps[1] == pytest.approx(0.04)
    assert sleeps.sleeps[2] == pytest.approx(0.05)
    assert sleeps.sleeps[3] == pytest.approx(0.05)


@pytest.mark.parametrize("fraction", [0.0, 0.25, 0.75, 1.0, 2.0, -1.0])
def test_every_sleep_is_within_zero_and_the_cap(fraction):
    capped = dataclasses.replace(
        DEVELOPMENT_PASSWORD_LOGIN_POLICY,
        max_store_attempts=5,
        backoff_cap_seconds=0.05,
    )
    store = FakeStore([StoreConflictError("synthetic")] * 5)
    sleeps = SleepRecorder()
    admit(make_limiter(store, policy_value=capped, sleeps=sleeps, fraction=fraction))

    for seconds in sleeps.sleeps:
        assert 0.0 <= seconds <= 0.05


def test_commit_unknown_is_never_retried():
    store = FakeStore([StoreCommitUnknownError("synthetic")])
    sleeps = SleepRecorder()
    decision = admit(make_limiter(store, sleeps=sleeps))

    assert decision.event_code == limiter_module.EVENT_COMMIT_UNKNOWN
    assert len(store.reserve_calls) == 1
    assert sleeps.sleeps == []


def test_unavailable_store_is_not_retried():
    store = FakeStore([StoreUnavailableError("synthetic")])
    decision = admit(make_limiter(store))

    assert decision.event_code == limiter_module.EVENT_PROVIDER_ERROR
    assert len(store.reserve_calls) == 1


# ARGUMENTS


@pytest.mark.parametrize(
    "account, source, pool",
    [
        (None, make_source(), POOL),
        (123, make_source(), POOL),
        ("", make_source(), POOL),
        ("x" * (limiter_module.MAX_ACCOUNT_KEY_LENGTH + 1), make_source(), POOL),
        (ACCOUNT, "192.0.2.10", POOL),
        (ACCOUNT, None, POOL),
        (ACCOUNT, make_source(), "argon2id_unknown"),
        (ACCOUNT, make_source(), None),
        (ACCOUNT, make_source(), 5),
    ],
)
def test_bad_arguments_raise_before_any_store_call(account, source, pool):
    store = FakeStore()
    limiter = make_limiter(store)

    with pytest.raises(TypeError):
        limiter.admit(account_key=account, source=source, pool=pool)
    assert store.reserve_calls == []


# REQUEST CONTENT


def test_one_counter_per_rule_in_total_order_global_last_then_bucket_id():
    # Contract (review finding N2): non-global counters first, global counters
    # last, each group sorted by bucket_id. This fixed order keeps the lock order.
    store = FakeStore()
    admit(make_limiter(store))
    counters = store.reserve_calls[0].counters

    assert len(counters) == len(DEVELOPMENT_PASSWORD_LOGIN_POLICY.rules)

    for index in range(1, len(counters)):
        before = counters[index - 1]
        after = counters[index]
        before_global = before.dimension == policy.DIMENSION_GLOBAL
        after_global = after.dimension == policy.DIMENSION_GLOBAL
        assert not (before_global and not after_global), "a global counter comes before a non-global one"
        if before_global == after_global:
            assert before.bucket_id <= after.bucket_id

    for counter in counters:
        assert len(counter.bucket_id) == 32

    actual = []
    expected = []
    for counter in counters:
        actual.append((counter.dimension, counter.max_attempts))
    for rule in DEVELOPMENT_PASSWORD_LOGIN_POLICY.rules:
        expected.append((rule.dimension, rule.max_attempts))
    assert sorted(actual) == sorted(expected)


def test_global_counters_are_last_so_account_and_source_checks_come_first():
    # A refused account or source counter must be found before any global
    # counter is touched, so the global counters must form the tail of the request.
    store = FakeStore()
    admit(make_limiter(store))
    counters = store.reserve_calls[0].counters

    global_seen = False
    global_count = 0
    for counter in counters:
        if counter.dimension == policy.DIMENSION_GLOBAL:
            global_seen = True
            global_count += 1
        else:
            assert not global_seen, "an account or source counter comes after a global counter"

    expected_global_count = 0
    for rule in DEVELOPMENT_PASSWORD_LOGIN_POLICY.rules:
        if rule.dimension == policy.DIMENSION_GLOBAL:
            expected_global_count += 1

    assert global_seen
    assert global_count == expected_global_count


def test_window_end_is_the_end_of_each_fixed_window():
    store = FakeStore()
    admit(make_limiter(store))
    counters = store.reserve_calls[0].counters

    short = find_counter(counters, policy.DIMENSION_ACCOUNT, 5)
    long = find_counter(counters, policy.DIMENSION_ACCOUNT, 20)

    # NOW is 12:00:00, so the minute window ends at 12:01 and the hour at 13:00
    assert short.window_end == NOW + timedelta(seconds=60)
    assert long.window_end == NOW + timedelta(seconds=3600)


def test_window_boundary_changes_the_minute_bucket_only_at_the_edge():
    store = FakeStore()
    clock = FixedClock(NOW + timedelta(seconds=59))
    limiter = make_limiter(store, clock=clock)
    admit(limiter)
    before = store.reserve_calls[0].counters

    clock.value = NOW + timedelta(seconds=60)
    admit(limiter)
    after = store.reserve_calls[1].counters

    minute_before = find_counter(before, policy.DIMENSION_ACCOUNT, 5)
    minute_after = find_counter(after, policy.DIMENSION_ACCOUNT, 5)
    hour_before = find_counter(before, policy.DIMENSION_ACCOUNT, 20)
    hour_after = find_counter(after, policy.DIMENSION_ACCOUNT, 20)

    # 12:00:59 ends the minute window at 12:01:00, which is one second away
    assert minute_before.window_end == NOW + timedelta(seconds=60)
    assert minute_after.window_end == NOW + timedelta(seconds=120)
    assert minute_before.bucket_id != minute_after.bucket_id
    # The hour window of 12:00 and 12:01 is the same window
    assert hour_before.bucket_id == hour_after.bucket_id


def test_lease_id_is_16_random_bytes_and_differs_per_call():
    store = FakeStore()
    limiter = make_limiter(store)
    first = admit(limiter)
    second = admit(limiter)

    assert len(first.lease.lease_id) == 16
    assert len(second.lease.lease_id) == 16
    assert first.lease.lease_id != second.lease.lease_id


def test_lease_expires_after_the_policy_lease_length():
    store = FakeStore()
    decision = admit(make_limiter(store))

    assert decision.lease.expires_at == NOW + timedelta(
        seconds=DEVELOPMENT_PASSWORD_LOGIN_POLICY.lease_seconds
    )


def test_same_account_in_any_letter_case_gives_identical_bucket_ids():
    first_key = login_rate_limit_key("User@Example.com")
    second_key = login_rate_limit_key("USER@example.COM")
    assert first_key == second_key == "user@example.com"

    store = FakeStore()
    limiter = make_limiter(store)
    admit(limiter, account=first_key)
    admit(limiter, account=second_key)

    first_ids = []
    second_ids = []
    for counter in store.reserve_calls[0].counters:
        first_ids.append(counter.bucket_id)
    for counter in store.reserve_calls[1].counters:
        second_ids.append(counter.bucket_id)
    assert first_ids == second_ids


def test_different_source_changes_only_source_dependent_buckets():
    store = FakeStore()
    limiter = make_limiter(store)
    admit(limiter, address="192.0.2.10")
    admit(limiter, address="192.0.2.11")

    first = store.reserve_calls[0].counters
    second = store.reserve_calls[1].counters

    account_first = find_counter(first, policy.DIMENSION_ACCOUNT, 5)
    account_second = find_counter(second, policy.DIMENSION_ACCOUNT, 5)
    source_first = find_counter(first, policy.DIMENSION_SOURCE, 20)
    source_second = find_counter(second, policy.DIMENSION_SOURCE, 20)
    global_first = find_counter(first, policy.DIMENSION_GLOBAL, 200)
    global_second = find_counter(second, policy.DIMENSION_GLOBAL, 200)

    assert account_first.bucket_id == account_second.bucket_id
    assert global_first.bucket_id == global_second.bucket_id
    assert source_first.bucket_id != source_second.bucket_id


def test_bucket_ids_do_not_contain_raw_identifiers():
    store = FakeStore()
    admit(make_limiter(store))

    for counter in store.reserve_calls[0].counters:
        assert b"user@example.com" not in counter.bucket_id
        assert b"192.0.2.10" not in counter.bucket_id
        assert b"example.com" not in counter.bucket_id


def test_pseudonym_inputs_are_all_separated():
    pseudonymizer = make_pseudonymizer()
    base = pseudonymizer.bucket_id("password_login", "account", 60, 5, (ACCOUNT,))

    assert pseudonymizer.bucket_id("mfa_verify", "account", 60, 5, (ACCOUNT,)) != base
    assert pseudonymizer.bucket_id("password_login", "source", 60, 5, (ACCOUNT,)) != base
    assert pseudonymizer.bucket_id("password_login", "account", 3600, 5, (ACCOUNT,)) != base
    assert pseudonymizer.bucket_id("password_login", "account", 60, 6, (ACCOUNT,)) != base
    assert pseudonymizer.bucket_id("password_login", "account", 60, 5, ("other@example.com",)) != base
    assert pseudonymizer.bucket_id("password_login", "account", 60, 5, (ACCOUNT,)) == base


def test_field_encoding_is_injective():
    pseudonymizer = make_pseudonymizer()
    first = pseudonymizer.bucket_id("password_login", "account_source", 60, 1, ("ab", "c"))
    second = pseudonymizer.bucket_id("password_login", "account_source", 60, 1, ("a", "bc"))
    assert first != second


def test_pseudonym_key_must_be_bytes_of_at_least_32_bytes():
    with pytest.raises(ValueError):
        RateLimitPseudonymizer(key=b"k" * 31)

    with pytest.raises(TypeError):
        RateLimitPseudonymizer(key="k" * 32)

    with pytest.raises(TypeError):
        RateLimitPseudonymizer(key=bytearray(b"k" * 32))

    RateLimitPseudonymizer(key=b"k" * 32)


def test_pseudonymizer_repr_hides_the_key():
    secret = b"SECRETMARKER" + b"x" * 20
    text = repr(RateLimitPseudonymizer(key=secret))

    assert "SECRETMARKER" not in text
    assert "<hidden>" in text


def test_pseudonymizer_is_immutable_and_not_picklable():
    pseudonymizer = make_pseudonymizer()

    with pytest.raises(AttributeError):
        pseudonymizer._key = b"z" * 32

    with pytest.raises(AttributeError):
        pseudonymizer.other = 1

    with pytest.raises(TypeError):
        pickle.dumps(pseudonymizer)


# RELEASE AND LEASE CHECKS


def test_release_gives_back_only_the_lease_slot():
    store = FakeStore()
    limiter = make_limiter(store)
    decision = admit(limiter)

    limiter.release(decision.lease)

    assert store.release_calls == [(POOL, decision.lease.lease_id)]


def test_release_never_raises_when_the_store_fails():
    store = FakeStore()
    store.release_error = RuntimeError("synthetic release failure")
    limiter = make_limiter(store)
    decision = admit(limiter)

    assert limiter.release(decision.lease) is None


def test_release_ignores_anything_that_is_not_a_lease():
    store = FakeStore()
    limiter = make_limiter(store)

    limiter.release(None)
    limiter.release("argon2id_standard")
    limiter.release(object())

    assert store.release_calls == []


def test_lease_is_live_until_its_expiry_and_false_on_a_bad_clock():
    store = FakeStore()
    clock = FixedClock(NOW)
    limiter = make_limiter(store, clock=clock)
    decision = admit(limiter)
    lease = decision.lease

    clock.value = NOW + timedelta(seconds=29)
    assert limiter.lease_is_live(lease) is True

    clock.value = NOW + timedelta(seconds=30)
    assert limiter.lease_is_live(lease) is False

    clock.value = NOW + timedelta(seconds=31)
    assert limiter.lease_is_live(lease) is False

    clock.value = "not a datetime"
    assert limiter.lease_is_live(lease) is False

    assert limiter.lease_is_live(None) is False


# LIMITER OBJECT


def test_limiter_is_immutable_and_not_picklable():
    limiter = make_limiter(FakeStore())

    with pytest.raises(AttributeError):
        limiter._store = FakeStore()

    with pytest.raises(AttributeError):
        limiter.extra = 1

    with pytest.raises(TypeError):
        pickle.dumps(limiter)


def test_limiter_keeps_no_state_between_calls():
    store = FakeStore([StoreDecision(STORE_CAPACITY_FULL)])
    limiter = make_limiter(store)

    snapshot = []
    for name in DistributedRateLimiter.__slots__:
        snapshot.append(getattr(limiter, name))

    first = admit(limiter)
    second = admit(limiter)

    after = []
    for name in DistributedRateLimiter.__slots__:
        after.append(getattr(limiter, name))

    assert first.kind == limiter_module.KIND_CAPACITY_EXCEEDED
    assert second.allowed
    for before_value, after_value in zip(snapshot, after):
        assert before_value is after_value


def test_constructor_rejects_wrong_collaborators():
    store = FakeStore()
    base = {
        "store": store,
        "policy": DEVELOPMENT_PASSWORD_LOGIN_POLICY,
        "pseudonymizer": make_pseudonymizer(),
    }

    with pytest.raises(TypeError):
        DistributedRateLimiter(**dict(base, policy="not a policy"))

    with pytest.raises(TypeError):
        DistributedRateLimiter(**dict(base, pseudonymizer=b"k" * 32))

    with pytest.raises(TypeError):
        DistributedRateLimiter(**dict(base, store=object()))


def test_lease_dataclass_rejects_bad_values():
    with pytest.raises(ValueError):
        AdmissionLease(pool="unknown", lease_id=b"x" * 16, expires_at=NOW)

    with pytest.raises(ValueError):
        AdmissionLease(pool=POOL, lease_id=b"x" * 15, expires_at=NOW)


def test_reservation_request_rejects_an_expiry_before_now():
    counter = limiter_module.CounterReservation(
        dimension=policy.DIMENSION_ACCOUNT,
        bucket_id=b"b" * 32,
        max_attempts=5,
        window_end=NOW,
    )

    with pytest.raises(ValueError):
        ReservationRequest(
            counters=(counter,),
            pool=POOL,
            slots=1,
            lease_id=b"x" * 16,
            now=NOW,
            lease_expires_at=NOW,
        )
