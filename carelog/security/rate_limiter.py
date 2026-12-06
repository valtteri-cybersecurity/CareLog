"""Distributed rate limiter and capacity admission (SEC-19).

This service decides whether one authentication attempt may start. It runs
BEFORE any user lookup, credential lookup, Argon2id or dummy verification, MFA
step or session step. It does not know HTTP, creates no session and
authenticates nothing. It is stateless: an instance holds only immutable
settings and injected functions, and nothing is kept between calls. All state
is in a provider (RateLimitStore), so every instance of the application sees
the same counters and capacity, and no decision rests on process memory, a
local lock or sticky routing. The PostgreSQL provider for local development is
carelog.security.postgres_rate_limit_store. DynamoDB is only a PROPOSED
provider for AWS and is not an approved production decision.

One call of admit makes ONE atomic reservation in the provider:

1. a counter of every rule of the policy is counted up (account, source,
   account and source together, and global, each with a burst window and a
   sustained window), and
2. one slot of the capacity pool of the heavy operation is leased.

The reservation is all or nothing. If any counter is full, or no slot is free,
nothing is counted, so a refused request does not use the budget of other
dimensions. Without this, an attacker who saturates the capacity could use up
the budget of a victim. The provider counts conditionally ("count only if
below the limit") so concurrent requests cannot take a counter above its limit.

Results are typed (AdmissionDecision): allowed, rate limited, capacity
exceeded, provider failure. A provider failure is never an allowance:

- A definite rollback (a retryable conflict such as SQLSTATE 40001) is
  retried a bounded number of times with exponential backoff and full jitter.
  Nothing was written, so the retry reserves again from the start.
- An ambiguous commit result (StoreCommitUnknownError) is NOT retried and is
  NOT an allowance. The attempt is refused. A reservation that may exist is
  harmless: nobody holds its lease and it ends with its window or its lease.
- Every other provider error is a provider failure, also an unexpected one.

Capacity and its limits. A lease is a time limited reservation. Its length
(policy.lease_seconds) is a promise that the heavy operation can NOT run
longer. This code cannot stop a running Argon2id computation. So a lease may
expire early, and free its slot while the operation still runs, only if the
operation outlives the lease. That is prevented in two ways: the lease length
must be at least the hard deadline of the runtime (for a Lambda function, its
configured timeout, which kills the process), and after the operation
lease_is_live is checked: if the lease ended meanwhile, the caller must not
use the result (see authentication_gate). If the hard deadline of the runtime
cannot be shown to be below the lease length, production use must stay blocked.
A crashed process frees its slot only when its lease expires. A slot is given
back at once when the operation ends (release), also after an error.

Privacy. The counters are stored under a keyed digest (HMAC-SHA256) of the
purpose, dimension, window and subject. The key is used for this purpose only
and is supplied by the caller from a key service. A pseudonymised value is
still personal data: it can be linked to a person by whoever has the key and the
identifiers, so it is kept only as long as its window plus a short grace time
(a bounded cleanup in the provider), and no raw email address, network address,
password, verifier or token is stored, logged or put into a result or error.
Rotating the key starts new counters: do it only with a short overlap plan.

Event codes. The outcome codes below are bounded, secret-free and carry no
identifier. They are for the later logging (for example CloudWatch metrics).
They never go to a client.

Time. The window of a counter is computed from the injected clock of the
caller. Instances whose clocks differ use windows that differ by that
difference: a clock that is ahead can start a window early. The clock skew of
the runtime stays an open production measurement.
"""

import hashlib
import hmac
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from datetime import timedelta
from typing import NoReturn
from typing import Protocol

from carelog.security.rate_limit_policy import CAPACITY_POOLS
from carelog.security.rate_limit_policy import DIMENSION_ACCOUNT
from carelog.security.rate_limit_policy import DIMENSION_ACCOUNT_SOURCE
from carelog.security.rate_limit_policy import DIMENSION_GLOBAL
from carelog.security.rate_limit_policy import DIMENSION_SOURCE
from carelog.security.rate_limit_policy import DIMENSIONS
from carelog.security.rate_limit_policy import RateLimitPolicy
from carelog.security.rate_limit_source import TrustedSourceContext
from carelog.security.session_policy import read_clock
from carelog.security.session_policy import system_clock

# Kinds of an admission decision.
KIND_ALLOWED = "allowed"
KIND_RATE_LIMITED = "rate_limited"
KIND_CAPACITY_EXCEEDED = "capacity_exceeded"
KIND_PROVIDER_FAILURE = "provider_failure"
DECISION_KINDS = (
    KIND_ALLOWED,
    KIND_RATE_LIMITED,
    KIND_CAPACITY_EXCEEDED,
    KIND_PROVIDER_FAILURE,
)

# Kinds of a provider decision.
STORE_ALLOWED = "allowed"
STORE_LIMITED = "limited"
STORE_CAPACITY_FULL = "capacity_full"
STORE_KINDS = (STORE_ALLOWED, STORE_LIMITED, STORE_CAPACITY_FULL)

# Bounded event codes for later logging. Secret-free, no identifiers.
EVENT_ALLOWED = "rate_limit_allowed"
EVENT_LIMITED_ACCOUNT = "rate_limit_account"
EVENT_LIMITED_SOURCE = "rate_limit_source"
EVENT_LIMITED_ACCOUNT_SOURCE = "rate_limit_account_source"
EVENT_LIMITED_GLOBAL = "rate_limit_global"
EVENT_CAPACITY_EXCEEDED = "capacity_exceeded"
EVENT_PROVIDER_ERROR = "provider_error"
EVENT_PROVIDER_CONFLICT = "provider_conflict"
EVENT_COMMIT_UNKNOWN = "provider_commit_unknown"
EVENT_CLOCK_ERROR = "clock_error"
EVENT_LEASE_EXPIRED = "capacity_lease_expired"
SECURITY_EVENT_CODES = (
    EVENT_ALLOWED,
    EVENT_LIMITED_ACCOUNT,
    EVENT_LIMITED_SOURCE,
    EVENT_LIMITED_ACCOUNT_SOURCE,
    EVENT_LIMITED_GLOBAL,
    EVENT_CAPACITY_EXCEEDED,
    EVENT_PROVIDER_ERROR,
    EVENT_PROVIDER_CONFLICT,
    EVENT_COMMIT_UNKNOWN,
    EVENT_CLOCK_ERROR,
    EVENT_LEASE_EXPIRED,
)

# What an API layer may tell a client. They do not depend on the account:
# rate limited is HTTP 429 (with Retry-After), everything else that stops an
# attempt is HTTP 503. The service itself knows no HTTP.
EXTERNAL_RATE_LIMITED = "too_many_attempts"
EXTERNAL_UNAVAILABLE = "temporarily_unavailable"

# Bounds of the work and of the sizes.
MAX_ACCOUNT_KEY_LENGTH = 1024
MIN_PSEUDONYM_KEY_BYTES = 32
LEASE_ID_BYTES = 16
MAX_RETRY_AFTER_SECONDS = 86400

PSEUDONYM_LABEL = b"carelog-rate-limit-v1"
LENGTH_BYTES = 4

KEY_ERROR = "invalid rate limit pseudonym key"
KEY_CHANGE_ERROR = "a rate limit pseudonymizer cannot be changed or copied"
DECISION_ERROR = "invalid admission decision"
REQUEST_ERROR = "invalid rate limit request"
LIMITER_ERROR = "invalid rate limiter settings"


# ERRORS OF A PROVIDER


class StoreConflictError(Exception):
    """A definite rollback. Nothing was written. A retry is safe."""


class StoreCommitUnknownError(Exception):
    """The commit failed in a way that leaves its result unknown."""


class StoreUnavailableError(Exception):
    """The provider failed before anything was committed."""


# Other errors that a faulty provider or function can raise. They are listed
# one by one, because a broad handler is not allowed in security modules.
PROVIDER_ERRORS = (
    StoreUnavailableError,
    StoreConflictError,
    StoreCommitUnknownError,
    RuntimeError,
    ValueError,
    TypeError,
    OSError,
)


# THE PROVIDER CONTRACT


@dataclass(frozen=True, slots=True)
class CounterReservation:
    """One counter to count up, if its count is below max_attempts."""

    dimension: str
    bucket_id: bytes
    max_attempts: int
    window_end: datetime


@dataclass(frozen=True, slots=True)
class ReservationRequest:
    """Everything that one atomic reservation needs.

    counters are in a fixed order (global last, then by bucket_id), so providers that lock rows
    take the locks in the same order everywhere and cannot deadlock.
    """

    counters: tuple
    pool: str
    slots: int
    lease_id: bytes
    now: datetime
    lease_expires_at: datetime

    def __post_init__(self) -> None:
        valid = True
        if type(self.counters) is not tuple:
            valid = False
        elif len(self.counters) == 0:
            valid = False
        elif self.pool not in CAPACITY_POOLS:
            valid = False
        elif type(self.slots) is not int:
            valid = False
        elif self.slots < 1:
            valid = False
        elif type(self.lease_id) is not bytes:
            valid = False
        elif len(self.lease_id) != LEASE_ID_BYTES:
            valid = False
        elif self.lease_expires_at <= self.now:
            valid = False

        if valid:
            for counter in self.counters:
                if type(counter) is not CounterReservation:
                    valid = False

        if not valid:
            raise ValueError(REQUEST_ERROR)


@dataclass(frozen=True, slots=True)
class StoreDecision:
    """The answer of a provider to one reservation.

    For STORE_LIMITED, dimension says which counter was full and
    retry_after_seconds when its window ends.
    """

    kind: str
    dimension: str | None = None
    retry_after_seconds: int | None = None

    def __post_init__(self) -> None:
        valid = True
        if self.kind not in STORE_KINDS:
            valid = False
        elif self.kind == STORE_LIMITED:
            if self.dimension not in DIMENSIONS:
                valid = False
            elif type(self.retry_after_seconds) is not int:
                valid = False
            elif self.retry_after_seconds < 1:
                valid = False
            elif self.retry_after_seconds > MAX_RETRY_AFTER_SECONDS:
                valid = False
        elif self.dimension is not None:
            valid = False
        elif self.retry_after_seconds is not None:
            valid = False

        if not valid:
            raise ValueError(DECISION_ERROR)


class RateLimitStore(Protocol):
    """What a provider must do. A provider keeps no state in the process.

    reserve: ONE atomic operation (all or nothing). For each counter in the
    given order, count one attempt only if its count is below max_attempts.
    If a counter is full, or no slot of the pool with a number up to slots is
    free (a slot is free when it has no lease or its lease has ended before
    now), change nothing and return the decision. Otherwise take a slot with
    the lease and return STORE_ALLOWED. The counting must be conditional, so
    concurrent calls can never take a counter above its limit and never take
    the same slot. Raise StoreConflictError ONLY when it is certain that
    nothing was written, StoreCommitUnknownError when the commit result is
    unknown and StoreUnavailableError for any other failure.

    release: give back the slot that holds this lease, and only that one. It
    changes nothing for a lease that was taken over. It may raise
    StoreUnavailableError.

    Correctness must never depend on the exact time when the provider removes
    old state (for example a TTL of DynamoDB): counters of a window are found by
    a key that contains the window, and leases are judged by their own time.
    """

    def reserve(self, request: ReservationRequest) -> StoreDecision: ...

    def release(self, pool: str, lease_id: bytes) -> None: ...


# RESULTS OF THE LIMITER


@dataclass(frozen=True, slots=True)
class AdmissionLease:
    """The right of one attempt to use one slot of a capacity pool."""

    pool: str
    lease_id: bytes
    expires_at: datetime

    def __post_init__(self) -> None:
        valid = True
        if self.pool not in CAPACITY_POOLS:
            valid = False
        elif type(self.lease_id) is not bytes:
            valid = False
        elif len(self.lease_id) != LEASE_ID_BYTES:
            valid = False
        elif type(self.expires_at) is not datetime:
            valid = False

        if not valid:
            raise ValueError(DECISION_ERROR)


@dataclass(frozen=True, slots=True)
class AdmissionDecision:
    """The typed internal result of admit.

    event_code is for later logging only and never goes to a client.
    retry_after_seconds is set only for a rate limited attempt. lease is set
    only for an allowed attempt.
    """

    kind: str
    event_code: str
    lease: AdmissionLease | None = None
    retry_after_seconds: int | None = None

    def __post_init__(self) -> None:
        valid = True
        if self.kind not in DECISION_KINDS:
            valid = False
        elif self.event_code not in SECURITY_EVENT_CODES:
            valid = False
        elif self.kind == KIND_ALLOWED:
            if type(self.lease) is not AdmissionLease:
                valid = False
            elif self.retry_after_seconds is not None:
                valid = False
        elif self.lease is not None:
            valid = False
        elif self.kind == KIND_RATE_LIMITED:
            if type(self.retry_after_seconds) is not int:
                valid = False
        elif self.retry_after_seconds is not None:
            valid = False

        if not valid:
            raise ValueError(DECISION_ERROR)

    @property
    def allowed(self) -> bool:
        return self.kind == KIND_ALLOWED


# KEYED PSEUDONYMS


class RateLimitPseudonymizer:
    """Keyed digests (HMAC-SHA256) that name the counters.

    The key must be a key of its own for this purpose only (not a session,
    token or encryption key), made by a key service. It is never shown,
    copied or pickled. The digest input has a fixed label and length-prefixed
    fields, so two different inputs can never give the same message.
    """

    __slots__ = ("_key",)

    def __init__(self, *, key: bytes) -> None:
        if type(key) is not bytes:
            raise TypeError(KEY_ERROR)
        if len(key) < MIN_PSEUDONYM_KEY_BYTES:
            raise ValueError(KEY_ERROR)
        object.__setattr__(self, "_key", key)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError(KEY_CHANGE_ERROR)

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError(KEY_CHANGE_ERROR)

    def __reduce__(self) -> NoReturn:
        raise TypeError(KEY_CHANGE_ERROR)

    def __repr__(self) -> str:
        return "RateLimitPseudonymizer(<hidden>)"

    def bucket_id(
        self,
        purpose: str,
        dimension: str,
        window_seconds: int,
        window_index: int,
        subjects: tuple,
    ) -> bytes:
        """Return the 32-byte bucket id of one counter."""
        message = PSEUDONYM_LABEL
        message += _field(purpose.encode("ascii"))
        message += _field(dimension.encode("ascii"))
        message += _field(str(window_seconds).encode("ascii"))
        message += _field(str(window_index).encode("ascii"))
        for subject in subjects:
            message += _field(subject.encode("utf-8"))
        return hmac.new(self._key, message, hashlib.sha256).digest()


def _field(value: bytes) -> bytes:
    return len(value).to_bytes(LENGTH_BYTES, "big") + value


# THE LIMITER


def _default_random() -> float:
    return secrets.SystemRandom().random()


class DistributedRateLimiter:
    """Admits or refuses authentication attempts. See the module text."""

    __slots__ = (
        "_store",
        "_policy",
        "_pseudonymizer",
        "_clock",
        "_sleep",
        "_random",
    )

    def __init__(
        self,
        *,
        store: RateLimitStore,
        policy: RateLimitPolicy,
        pseudonymizer: RateLimitPseudonymizer,
        clock: Callable = system_clock,
        sleep: Callable = time.sleep,
        random_fraction: Callable = _default_random,
    ) -> None:
        valid = True
        if type(policy) is not RateLimitPolicy:
            valid = False
        elif type(pseudonymizer) is not RateLimitPseudonymizer:
            valid = False
        elif not callable(clock):
            valid = False
        elif not callable(sleep):
            valid = False
        elif not callable(random_fraction):
            valid = False
        elif not callable(getattr(store, "reserve", None)):
            valid = False
        elif not callable(getattr(store, "release", None)):
            valid = False

        # Raise here, outside of any except block.
        if not valid:
            raise TypeError(LIMITER_ERROR)

        object.__setattr__(self, "_store", store)
        object.__setattr__(self, "_policy", policy)
        object.__setattr__(self, "_pseudonymizer", pseudonymizer)
        object.__setattr__(self, "_clock", clock)
        object.__setattr__(self, "_sleep", sleep)
        object.__setattr__(self, "_random", random_fraction)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError(KEY_CHANGE_ERROR)

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError(KEY_CHANGE_ERROR)

    def __reduce__(self) -> NoReturn:
        raise TypeError(KEY_CHANGE_ERROR)

    @property
    def purpose(self) -> str:
        return self._policy.purpose

    def admit(
        self,
        *,
        account_key: str,
        source: TrustedSourceContext,
        pool: str,
    ) -> AdmissionDecision:
        """Decide whether one attempt may start, and reserve it if it may.

        account_key is login_rate_limit_key(identifier) (the same for every
        letter case). source is a TrustedSourceContext. pool is the capacity
        pool of the heavy operation. Bad arguments raise TypeError or
        ValueError for every input alike, before any provider call.
        """
        _check_admit_arguments(account_key, source, pool)

        slots = self._policy.get_capacity_slots(pool)
        if slots is None:
            raise ValueError(REQUEST_ERROR)

        now = self._read_now()
        if now is None:
            return AdmissionDecision(KIND_PROVIDER_FAILURE, EVENT_CLOCK_ERROR)

        request = self._build_request(account_key, source, pool, slots, now)
        return self._reserve_with_retries(request)

    def release(self, lease: AdmissionLease) -> None:
        """Give the slot back. It never raises.

        If giving back fails, the slot stays leased until the lease ends. That
        lowers the capacity for a while, which is the safe direction.
        """
        if type(lease) is not AdmissionLease:
            return
        try:
            self._store.release(lease.pool, lease.lease_id)
        except PROVIDER_ERRORS:
            return

    def lease_is_live(self, lease: AdmissionLease) -> bool:
        """Tell whether the lease has not ended yet.

        False also for a bad clock, so an unclear answer is never a yes.
        """
        if type(lease) is not AdmissionLease:
            return False
        now = self._read_now()
        if now is None:
            return False
        return now < lease.expires_at

    def _read_now(self) -> datetime | None:
        now = None
        try:
            now = read_clock(self._clock)
        except PROVIDER_ERRORS:
            now = None
        return now

    def _build_request(
        self,
        account_key: str,
        source: TrustedSourceContext,
        pool: str,
        slots: int,
        now: datetime,
    ) -> ReservationRequest:
        epoch_seconds = int(now.timestamp())
        counters = []

        for rule in self._policy.rules:
            window_index = epoch_seconds // rule.window_seconds
            window_end_seconds = (window_index + 1) * rule.window_seconds
            window_end = now + timedelta(seconds=window_end_seconds - epoch_seconds)
            subjects = _get_subjects(rule.dimension, account_key, source)
            bucket_id = self._pseudonymizer.bucket_id(
                self._policy.purpose,
                rule.dimension,
                rule.window_seconds,
                window_index,
                subjects,
            )
            counters.append(
                CounterReservation(
                    dimension=rule.dimension,
                    bucket_id=bucket_id,
                    max_attempts=rule.max_attempts,
                    window_end=window_end,
                )
            )

        # One fixed lock order for every request. Sorting the bytes is
        # explicit, so it needs no helper function.
        ordered = _sort_by_bucket_id(counters)

        lease_expires_at = now + timedelta(seconds=self._policy.lease_seconds)
        return ReservationRequest(
            counters=tuple(ordered),
            pool=pool,
            slots=slots,
            lease_id=secrets.token_bytes(LEASE_ID_BYTES),
            now=now,
            lease_expires_at=lease_expires_at,
        )

    def _reserve_with_retries(self, request: ReservationRequest) -> AdmissionDecision:
        attempt = 0
        while attempt < self._policy.max_store_attempts:
            attempt += 1

            store_decision = None
            event_code = None
            retry = False

            try:
                store_decision = self._store.reserve(request)
            except StoreConflictError:
                retry = True
            except StoreCommitUnknownError:
                event_code = EVENT_COMMIT_UNKNOWN
            except PROVIDER_ERRORS:
                # Also an unexpected error of a provider is a failure.
                event_code = EVENT_PROVIDER_ERROR

            if event_code is not None:
                return AdmissionDecision(KIND_PROVIDER_FAILURE, event_code)

            if not retry:
                return self._to_decision(store_decision, request)

            if attempt < self._policy.max_store_attempts:
                self._wait_before_retry(attempt)

        return AdmissionDecision(KIND_PROVIDER_FAILURE, EVENT_PROVIDER_CONFLICT)

    def _wait_before_retry(self, attempt: int) -> None:
        # Exponential backoff with full jitter: a random time between zero
        # and the capped exponential value.
        ceiling = self._policy.backoff_base_seconds * (2 ** (attempt - 1))
        if ceiling > self._policy.backoff_cap_seconds:
            ceiling = self._policy.backoff_cap_seconds

        fraction = self._random()
        if type(fraction) is not float:
            fraction = 1.0
        if fraction < 0.0:
            fraction = 0.0
        if fraction > 1.0:
            fraction = 1.0

        try:
            self._sleep(ceiling * fraction)
        except PROVIDER_ERRORS:
            # A failing sleep only shortens the wait.
            return

    def _to_decision(
        self, store_decision: object, request: ReservationRequest
    ) -> AdmissionDecision:
        if type(store_decision) is not StoreDecision:
            return AdmissionDecision(KIND_PROVIDER_FAILURE, EVENT_PROVIDER_ERROR)

        if store_decision.kind == STORE_ALLOWED:
            lease = AdmissionLease(
                pool=request.pool,
                lease_id=request.lease_id,
                expires_at=request.lease_expires_at,
            )
            return AdmissionDecision(KIND_ALLOWED, EVENT_ALLOWED, lease=lease)

        if store_decision.kind == STORE_CAPACITY_FULL:
            return AdmissionDecision(KIND_CAPACITY_EXCEEDED, EVENT_CAPACITY_EXCEEDED)

        return AdmissionDecision(
            KIND_RATE_LIMITED,
            _get_limited_event(store_decision.dimension),
            retry_after_seconds=store_decision.retry_after_seconds,
        )


def _check_admit_arguments(account_key: object, source: object, pool: object) -> None:
    valid = True
    if type(account_key) is not str:
        valid = False
    elif len(account_key) == 0:
        valid = False
    elif len(account_key) > MAX_ACCOUNT_KEY_LENGTH:
        valid = False
    elif type(source) is not TrustedSourceContext:
        valid = False
    elif pool not in CAPACITY_POOLS:
        valid = False

    # Raise here, outside of any except block.
    if not valid:
        raise TypeError(REQUEST_ERROR)


def _get_subjects(
    dimension: str, account_key: str, source: TrustedSourceContext
) -> tuple:
    if dimension == DIMENSION_ACCOUNT:
        return (account_key,)
    if dimension == DIMENSION_SOURCE:
        return (source.network,)
    if dimension == DIMENSION_ACCOUNT_SOURCE:
        return (account_key, source.network)
    if dimension == DIMENSION_GLOBAL:
        return ()
    raise ValueError(REQUEST_ERROR)


def _get_limited_event(dimension: str | None) -> str:
    if dimension == DIMENSION_ACCOUNT:
        return EVENT_LIMITED_ACCOUNT
    if dimension == DIMENSION_SOURCE:
        return EVENT_LIMITED_SOURCE
    if dimension == DIMENSION_ACCOUNT_SOURCE:
        return EVENT_LIMITED_ACCOUNT_SOURCE
    return EVENT_LIMITED_GLOBAL


def _sort_by_bucket_id(counters: list) -> list:
    # One fixed total order for every request, so locks are taken in the same
    # order everywhere (no deadlock). The global counters come last: a refusal
    # by an account or source counter then never touches the hot global rows.
    # A simple insertion sort over a short list (at most 16 counters).
    ordered = []
    for counter in counters:
        position = len(ordered)
        while position > 0 and _is_after(ordered[position - 1], counter):
            position -= 1
        ordered.insert(position, counter)
    return ordered


def _is_after(first: CounterReservation, second: CounterReservation) -> bool:
    first_rank = 0
    if first.dimension == DIMENSION_GLOBAL:
        first_rank = 1
    second_rank = 0
    if second.dimension == DIMENSION_GLOBAL:
        second_rank = 1
    if first_rank != second_rank:
        return first_rank > second_rank
    return first.bucket_id > second.bucket_id
