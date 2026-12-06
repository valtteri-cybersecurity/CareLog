"""The deletion and revocation ledger of disaster recovery (SEC-12).

A restored database is only as new as its backup. Personal data that was
deleted, accounts that lost access and sessions that were revoked after the
restore point must be applied again before any traffic is allowed. The ledger
that remembers these decisions must therefore be independent of the restored
database.

This module is only the minimal validated interface. The full rules of deleting
personal data belong to a later task. An event holds opaque numbers and a
scope id, never a name, a contact detail or any other personal data.

The events form a hash chain. Each event commits to the digest of the event
before it, over a fixed binary encoding. A hash chain alone does not prove
anything, because an attacker can build a new chain without the events that
they want to hide. The head of the chain is therefore also attested by an
independent custodian. The attestation carries a tag (a MAC or a signature)
over a domain separated fixed width encoding of the environment, the version,
the head, the time of the attestation and the time that the ledger covers. An
AttestationVerifier checks the tag. It is a separate input with its own key
material, and the ledger source cannot change its answer.

A ledger that starts at sequence 1 and is contiguous covers the whole time
since the beginning. Only the attested covers_until establishes that the ledger
reaches the restore point and is recent. The as_of time of the unattested
snapshot never does.

Nothing is cached here. The ledger source is read again every time.

Error contract:

    TypeError, ValueError   a trusted caller passed a wrong value
    RecoveryRejectedError   the ledger or its attestation cannot be trusted;
                            the blockers name what failed
"""

import hashlib
import hmac
import struct
from dataclasses import dataclass
from dataclasses import field
from datetime import datetime
from datetime import timedelta
from datetime import timezone
from typing import NoReturn
from typing import Protocol

from carelog.security.aad import MAX_NUMBER
from carelog.security.aad import SCOPE_ID_BYTE_LENGTH
from carelog.security.errors import KeyUnavailableError
from carelog.security.errors import RecoveryRejectedError
from carelog.security.key_registry import APPROVED_ENVIRONMENTS
from carelog.security.key_registry import ENVIRONMENT_DEVELOPMENT
from carelog.security.key_registry import ENVIRONMENT_PRODUCTION
from carelog.security.key_registry import ENVIRONMENT_STAGING
from carelog.security.key_registry import ENVIRONMENT_TEST

EVENT_PERSONAL_DATA_DELETED = "personal-data-deleted"
EVENT_ACCOUNT_ACCESS_REVOKED = "account-access-revoked"
EVENT_SESSION_REVOKED = "session-revoked"
APPROVED_EVENT_TYPES = frozenset(
    {
        EVENT_PERSONAL_DATA_DELETED,
        EVENT_ACCOUNT_ACCESS_REVOKED,
        EVENT_SESSION_REVOKED,
    }
)

# The numbers are part of the digests. Never change or reuse one.
EVENT_CODE_PERSONAL_DATA_DELETED = 1
EVENT_CODE_ACCOUNT_ACCESS_REVOKED = 2
EVENT_CODE_SESSION_REVOKED = 3

# A resource id is a two byte number in the AAD of an envelope.
MAX_RESOURCE_ID = 65535

# The first digest of every chain. The tag keeps it different from any digest
# that an event can produce.
LEDGER_GENESIS_TAG = b"carelog-recovery-ledger-genesis-v1"
LEDGER_CHAIN_TAG = b"carelog-recovery-ledger-event-v1"
GENESIS_DIGEST = hashlib.sha256(LEDGER_GENESIS_TAG).digest()
DIGEST_BYTE_LENGTH = 32

# sequence, event code, resource id, record id, user id, session id, scope id
# and the time in microseconds. Every part has a fixed width.
EVENT_LAYOUT = ">QBQQQQ16sq"
NO_SCOPE = bytes(SCOPE_ID_BYTE_LENGTH)

# The tag of an attestation covers this domain separated encoding: the
# environment code, version, head digest, attested_at and covers_until.
LEDGER_ATTESTATION_TAG = b"carelog-recovery-ledger-attestation-v1"
ATTESTATION_LAYOUT = ">BQ32sqq"
MIN_TAG_KEY_BYTE_LENGTH = 32

# A ledger older than this is never accepted, whatever the caller asks for.
MAX_LEDGER_AGE_LIMIT = timedelta(hours=24)

# The errors that a ledger source or a verifier may report. Any other error
# passes through, ends the step and leaves the traffic isolated.
ADAPTER_ERRORS = (OSError, KeyUnavailableError)

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
ONE_MICROSECOND = timedelta(microseconds=1)

BLOCKER_LEDGER_MALFORMED = "ledger-malformed"
BLOCKER_LEDGER_ENVIRONMENT = "ledger-environment-mismatch"
BLOCKER_LEDGER_SEQUENCE = "ledger-sequence-broken"
BLOCKER_LEDGER_ORDER = "ledger-time-order-broken"
BLOCKER_LEDGER_CHAIN = "ledger-chain-mismatch"
BLOCKER_LEDGER_ATTESTATION = "ledger-attestation-mismatch"
BLOCKER_LEDGER_UNAUTHENTICATED = "ledger-attestation-unauthenticated"
BLOCKER_LEDGER_COVERAGE = "ledger-coverage-missing"
BLOCKER_LEDGER_STALE = "ledger-stale"
BLOCKER_LEDGER_FUTURE = "ledger-time-in-future"

EVENT_TYPE_ERROR = "ledger event has a value of the wrong type"
EVENT_VALUE_ERROR = "ledger event has an unacceptable value"
EVENT_TYPE_NAME_ERROR = "event must be LedgerEvent"
ENVIRONMENT_ARGUMENT_ERROR = "unsupported environment"
TIME_ARGUMENT_ERROR = "time must be a UTC datetime"
MAX_AGE_ARGUMENT_ERROR = "max_age must be a positive timedelta"
MAX_AGE_LIMIT_ERROR = "max_age is above the allowed limit"
VERIFIER_ARGUMENT_ERROR = "verifier must have a verify method"
ATTESTATION_ARGUMENT_ERROR = "attestation has an unacceptable value"
TAG_KEY_ERROR = "tag key must be bytes of at least 32 bytes"
TAG_KEY_CHANGE_ERROR = "tag key objects cannot be changed or copied"


@dataclass(frozen=True, kw_only=True)
class LedgerEvent:
    """One decision that must survive a restore.

    Only the numbers that belong to the event type are used. The others stay 0
    and scope_id stays NO_SCOPE.

        personal-data-deleted    resource_id, record_id and scope_id
        account-access-revoked   user_id
        session-revoked          session_id
    """

    sequence: int
    event_type: str
    recorded_at: datetime
    resource_id: int = 0
    record_id: int = 0
    user_id: int = 0
    session_id: int = 0
    scope_id: bytes = NO_SCOPE

    def __post_init__(self) -> None:
        self.check_values()

    def check_values(self) -> None:
        """Raise TypeError or ValueError unless every value is acceptable."""
        _check_number(self.sequence, 1)
        if type(self.event_type) is not str:
            raise TypeError(EVENT_TYPE_ERROR)
        if self.event_type not in APPROVED_EVENT_TYPES:
            raise ValueError(EVENT_VALUE_ERROR)
        if not is_utc_datetime(self.recorded_at):
            raise TypeError(EVENT_TYPE_ERROR)
        _check_number(self.resource_id, 0)
        _check_number(self.record_id, 0)
        _check_number(self.user_id, 0)
        _check_number(self.session_id, 0)
        if type(self.scope_id) is not bytes:
            raise TypeError(EVENT_TYPE_ERROR)
        if len(self.scope_id) != SCOPE_ID_BYTE_LENGTH:
            raise ValueError(EVENT_VALUE_ERROR)

        if self.event_type == EVENT_PERSONAL_DATA_DELETED:
            self._check_deletion_values()
        elif self.event_type == EVENT_ACCOUNT_ACCESS_REVOKED:
            self._check_account_values()
        else:
            self._check_session_values()

    def _check_deletion_values(self) -> None:
        if self.resource_id < 1 or self.resource_id > MAX_RESOURCE_ID:
            raise ValueError(EVENT_VALUE_ERROR)
        if self.record_id < 1:
            raise ValueError(EVENT_VALUE_ERROR)
        if self.scope_id == NO_SCOPE:
            raise ValueError(EVENT_VALUE_ERROR)
        if self.user_id != 0 or self.session_id != 0:
            raise ValueError(EVENT_VALUE_ERROR)

    def _check_account_values(self) -> None:
        if self.user_id < 1:
            raise ValueError(EVENT_VALUE_ERROR)
        if self.resource_id != 0 or self.record_id != 0:
            raise ValueError(EVENT_VALUE_ERROR)
        if self.session_id != 0 or self.scope_id != NO_SCOPE:
            raise ValueError(EVENT_VALUE_ERROR)

    def _check_session_values(self) -> None:
        if self.session_id < 1:
            raise ValueError(EVENT_VALUE_ERROR)
        if self.resource_id != 0 or self.record_id != 0:
            raise ValueError(EVENT_VALUE_ERROR)
        if self.user_id != 0 or self.scope_id != NO_SCOPE:
            raise ValueError(EVENT_VALUE_ERROR)


@dataclass(frozen=True, kw_only=True)
class LedgerSnapshot:
    """The ledger as one source reports it.

    version is the sequence of the last event, or 0 for an empty ledger.
    head_digest is the digest of the chain after the last event.
    """

    environment: str
    events: tuple[LedgerEvent, ...]
    version: int
    head_digest: bytes
    as_of: datetime


@dataclass(frozen=True, kw_only=True)
class LedgerAttestation:
    """What an independent custodian says the ledger must look like.

    covers_until is the time up to which the custodian saw every decision. The
    tag authenticates all the other values. It is checked by an
    AttestationVerifier that does not belong to the ledger source.
    """

    environment: str
    version: int
    head_digest: bytes
    attested_at: datetime
    covers_until: datetime
    tag: bytes = field(repr=False)


@dataclass(frozen=True, kw_only=True)
class ValidatedLedger:
    """The version and the head of a ledger that passed validate_ledger."""

    version: int
    head_digest: bytes


class AttestationVerifier(Protocol):
    """Checks the tag of a ledger attestation, with its own key material."""

    def verify(self, message: bytes, tag: bytes) -> bool:
        """Return True only if the tag is valid for exactly this message."""


class DevHmacVerifier:
    """An HMAC-SHA256 tag signer and verifier for development and tests only.

    A real custodian uses keys that the restoring system cannot read, for
    example an asymmetric signature or a KMS key with its own policy. Use one
    key per purpose. This class can sign, so it must never run in production.
    """

    __slots__ = ("_key",)

    def __init__(self, *, key: bytes) -> None:
        if type(key) is not bytes:
            raise TypeError(TAG_KEY_ERROR)
        if len(key) < MIN_TAG_KEY_BYTE_LENGTH:
            raise ValueError(TAG_KEY_ERROR)
        object.__setattr__(self, "_key", key)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError(TAG_KEY_CHANGE_ERROR)

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError(TAG_KEY_CHANGE_ERROR)

    def __reduce__(self) -> NoReturn:
        raise TypeError(TAG_KEY_CHANGE_ERROR)

    def __repr__(self) -> str:
        return "DevHmacVerifier(<development and test only>)"

    def sign(self, message: bytes) -> bytes:
        """Return the tag of a message."""
        return hmac.new(self._key, message, hashlib.sha256).digest()

    def verify(self, message: bytes, tag: bytes) -> bool:
        """Tell whether a tag is valid, in constant time."""
        if type(message) is not bytes or type(tag) is not bytes:
            return False
        return hmac.compare_digest(self.sign(message), tag)


class LedgerSource(Protocol):
    """What a later ledger store and its custodian must offer.

    Both methods must read the current state every time. A caller never keeps
    the answers between calls.
    """

    def read_ledger(self) -> LedgerSnapshot:
        """Return the current ledger."""

    def read_attestation(self) -> LedgerAttestation:
        """Return the current attestation of the independent custodian."""


def is_utc_datetime(value: object) -> bool:
    """Tell whether a value is a timezone aware datetime in UTC."""
    if type(value) is not datetime:
        return False
    if value.tzinfo is None:
        return False
    return value.utcoffset() == timedelta(0)


def microseconds_since_epoch(value: datetime) -> int:
    """Return a UTC datetime as whole microseconds since 1970."""
    if not is_utc_datetime(value):
        raise TypeError(TIME_ARGUMENT_ERROR)
    return (value - EPOCH) // ONE_MICROSECOND


def environment_code(environment: str) -> int:
    """Return the fixed number of an environment for the encodings."""
    if environment == ENVIRONMENT_DEVELOPMENT:
        return 1
    if environment == ENVIRONMENT_TEST:
        return 2
    if environment == ENVIRONMENT_STAGING:
        return 3
    if environment == ENVIRONMENT_PRODUCTION:
        return 4
    raise ValueError(ENVIRONMENT_ARGUMENT_ERROR)


def encode_attestation(attestation: LedgerAttestation) -> bytes:
    """Return the message that the tag of an attestation must cover."""
    if type(attestation) is not LedgerAttestation:
        raise TypeError(ATTESTATION_ARGUMENT_ERROR)
    if type(attestation.environment) is not str:
        raise TypeError(ATTESTATION_ARGUMENT_ERROR)
    if type(attestation.version) is not int:
        raise TypeError(ATTESTATION_ARGUMENT_ERROR)
    if attestation.version < 0 or attestation.version > MAX_NUMBER:
        raise ValueError(ATTESTATION_ARGUMENT_ERROR)
    if type(attestation.head_digest) is not bytes:
        raise TypeError(ATTESTATION_ARGUMENT_ERROR)
    # The struct format would silently cut or pad another length.
    if len(attestation.head_digest) != DIGEST_BYTE_LENGTH:
        raise ValueError(ATTESTATION_ARGUMENT_ERROR)

    return LEDGER_ATTESTATION_TAG + struct.pack(
        ATTESTATION_LAYOUT,
        environment_code(attestation.environment),
        attestation.version,
        attestation.head_digest,
        microseconds_since_epoch(attestation.attested_at),
        microseconds_since_epoch(attestation.covers_until),
    )


def encode_event(event: LedgerEvent) -> bytes:
    """Return the fixed binary encoding of one event."""
    if type(event) is not LedgerEvent:
        raise TypeError(EVENT_TYPE_NAME_ERROR)
    event.check_values()

    if event.event_type == EVENT_PERSONAL_DATA_DELETED:
        code = EVENT_CODE_PERSONAL_DATA_DELETED
    elif event.event_type == EVENT_ACCOUNT_ACCESS_REVOKED:
        code = EVENT_CODE_ACCOUNT_ACCESS_REVOKED
    else:
        code = EVENT_CODE_SESSION_REVOKED

    return struct.pack(
        EVENT_LAYOUT,
        event.sequence,
        code,
        event.resource_id,
        event.record_id,
        event.user_id,
        event.session_id,
        event.scope_id,
        microseconds_since_epoch(event.recorded_at),
    )


def chain_digest(previous_digest: bytes, event: LedgerEvent) -> bytes:
    """Return the digest of the chain after one more event."""
    if type(previous_digest) is not bytes:
        raise TypeError(EVENT_TYPE_ERROR)
    if len(previous_digest) != DIGEST_BYTE_LENGTH:
        raise ValueError(EVENT_VALUE_ERROR)

    hasher = hashlib.sha256()
    hasher.update(LEDGER_CHAIN_TAG)
    hasher.update(previous_digest)
    hasher.update(encode_event(event))
    return hasher.digest()


def compute_head_digest(events: tuple[LedgerEvent, ...]) -> bytes:
    """Return the digest of a whole chain. An empty chain gives the genesis."""
    if type(events) is not tuple:
        raise TypeError(EVENT_TYPE_ERROR)

    digest = GENESIS_DIGEST
    for event in events:
        digest = chain_digest(digest, event)
    return digest


def validate_ledger(
    snapshot: LedgerSnapshot,
    attestation: LedgerAttestation,
    *,
    environment: str,
    restore_point: datetime,
    now: datetime,
    max_age: timedelta,
    verifier: AttestationVerifier,
    isolated_at: datetime | None = None,
) -> ValidatedLedger:
    """Return the validated version and head, or raise RecoveryRejectedError.

    The attested covers_until must reach the restore point and, if given, the
    time at which the traffic was isolated. This stops the replay of an older
    genuine attestation that cannot know the decisions made since.

    Every problem that can be found is reported in the blockers. A snapshot
    that is not usable at all stops the check early.
    """
    if type(environment) is not str:
        raise TypeError(ENVIRONMENT_ARGUMENT_ERROR)
    if environment not in APPROVED_ENVIRONMENTS:
        raise ValueError(ENVIRONMENT_ARGUMENT_ERROR)
    if not is_utc_datetime(restore_point):
        raise TypeError(TIME_ARGUMENT_ERROR)
    if not is_utc_datetime(now):
        raise TypeError(TIME_ARGUMENT_ERROR)
    if type(max_age) is not timedelta:
        raise TypeError(MAX_AGE_ARGUMENT_ERROR)
    if max_age <= timedelta(0):
        raise ValueError(MAX_AGE_ARGUMENT_ERROR)
    if max_age > MAX_LEDGER_AGE_LIMIT:
        raise ValueError(MAX_AGE_LIMIT_ERROR)
    if not callable(getattr(verifier, "verify", None)):
        raise TypeError(VERIFIER_ARGUMENT_ERROR)
    if isolated_at is not None and not is_utc_datetime(isolated_at):
        raise TypeError(TIME_ARGUMENT_ERROR)

    # The ledger must reach the restore point and the moment of isolation.
    coverage_floor = restore_point
    if isolated_at is not None and isolated_at > coverage_floor:
        coverage_floor = isolated_at

    blockers = []
    head_digest = _find_ledger_blockers(
        snapshot,
        attestation,
        environment=environment,
        coverage_floor=coverage_floor,
        now=now,
        max_age=max_age,
        verifier=verifier,
        blockers=blockers,
    )
    if len(blockers) != 0:
        raise RecoveryRejectedError(tuple(blockers))

    return ValidatedLedger(
        version=len(snapshot.events), head_digest=head_digest
    )


def _check_number(value: int, minimum: int) -> None:
    """Raise an error unless the value is an int in the allowed range."""
    if type(value) is not int:
        raise TypeError(EVENT_TYPE_ERROR)
    if value < minimum or value > MAX_NUMBER:
        raise ValueError(EVENT_VALUE_ERROR)


def _add_blocker(blockers: list[str], code: str) -> None:
    """Add a blocker code once."""
    if code not in blockers:
        blockers.append(code)


def _is_well_formed(snapshot: object, attestation: object) -> bool:
    """Tell whether both objects have the expected types and values.

    An object that was built without its constructor can lack an attribute.
    That also means that it is not well formed.
    """
    is_well_formed = False
    try:
        is_well_formed = _has_expected_shape(snapshot, attestation)
    except AttributeError:
        pass
    return is_well_formed


def _has_expected_shape(snapshot: object, attestation: object) -> bool:
    if type(snapshot) is not LedgerSnapshot:
        return False
    if type(attestation) is not LedgerAttestation:
        return False
    if type(snapshot.environment) is not str:
        return False
    if type(snapshot.events) is not tuple:
        return False
    if type(snapshot.version) is not int:
        return False
    if type(snapshot.head_digest) is not bytes:
        return False
    if not is_utc_datetime(snapshot.as_of):
        return False
    if type(attestation.environment) is not str:
        return False
    if attestation.environment not in APPROVED_ENVIRONMENTS:
        return False
    if type(attestation.version) is not int:
        return False
    if attestation.version < 0 or attestation.version > MAX_NUMBER:
        return False
    if type(attestation.head_digest) is not bytes:
        return False
    if len(attestation.head_digest) != DIGEST_BYTE_LENGTH:
        return False
    if not is_utc_datetime(attestation.attested_at):
        return False
    if not is_utc_datetime(attestation.covers_until):
        return False
    if type(attestation.tag) is not bytes:
        return False

    for event in snapshot.events:
        if type(event) is not LedgerEvent:
            return False
        try:
            event.check_values()
        except (TypeError, ValueError, AttributeError):
            return False
    return True


def _find_ledger_blockers(
    snapshot: LedgerSnapshot,
    attestation: LedgerAttestation,
    *,
    environment: str,
    coverage_floor: datetime,
    now: datetime,
    max_age: timedelta,
    verifier: AttestationVerifier,
    blockers: list[str],
) -> bytes:
    """Collect the blockers of a ledger and return the recomputed head."""
    if not _is_well_formed(snapshot, attestation):
        _add_blocker(blockers, BLOCKER_LEDGER_MALFORMED)
        return GENESIS_DIGEST

    if snapshot.environment != environment:
        _add_blocker(blockers, BLOCKER_LEDGER_ENVIRONMENT)
    if attestation.environment != environment:
        _add_blocker(blockers, BLOCKER_LEDGER_ENVIRONMENT)

    # Nothing in the attestation counts before its tag is authentic.
    is_authentic = False
    try:
        is_authentic = verifier.verify(
            encode_attestation(attestation), attestation.tag
        )
    except ADAPTER_ERRORS:
        pass
    if is_authentic is not True:
        _add_blocker(blockers, BLOCKER_LEDGER_UNAUTHENTICATED)

    _check_events(snapshot.events, now, blockers)

    # The chain is recomputed from the events. The reported head and version
    # are never trusted. Digests are compared in constant time.
    head_digest = compute_head_digest(snapshot.events)
    version = len(snapshot.events)
    if snapshot.version != version:
        _add_blocker(blockers, BLOCKER_LEDGER_CHAIN)
    if not hmac.compare_digest(snapshot.head_digest, head_digest):
        _add_blocker(blockers, BLOCKER_LEDGER_CHAIN)

    # The custodian must agree with the recomputed chain. For an empty ledger
    # this means that it is attested as version 0 with the genesis digest.
    if attestation.version != version:
        _add_blocker(blockers, BLOCKER_LEDGER_ATTESTATION)
    if not hmac.compare_digest(attestation.head_digest, head_digest):
        _add_blocker(blockers, BLOCKER_LEDGER_ATTESTATION)

    _check_coverage(snapshot, attestation, coverage_floor, blockers)
    _check_freshness(snapshot, attestation, now, max_age, blockers)
    return head_digest


def _check_events(
    events: tuple[LedgerEvent, ...], now: datetime, blockers: list[str]
) -> None:
    """Check the sequence, the time order and the times of the events."""
    expected_sequence = 1
    previous_time = None
    for event in events:
        if event.sequence != expected_sequence:
            _add_blocker(blockers, BLOCKER_LEDGER_SEQUENCE)
        expected_sequence = expected_sequence + 1

        if previous_time is not None and event.recorded_at < previous_time:
            _add_blocker(blockers, BLOCKER_LEDGER_ORDER)
        previous_time = event.recorded_at

        if event.recorded_at > now:
            _add_blocker(blockers, BLOCKER_LEDGER_FUTURE)


def _check_coverage(
    snapshot: LedgerSnapshot,
    attestation: LedgerAttestation,
    coverage_floor: datetime,
    blockers: list[str],
) -> None:
    """Check the coverage that the attestation claims.

    The as_of time of the snapshot is not attested, so it is not used here.
    """
    if attestation.covers_until < coverage_floor:
        _add_blocker(blockers, BLOCKER_LEDGER_COVERAGE)
    if attestation.covers_until > attestation.attested_at:
        _add_blocker(blockers, BLOCKER_LEDGER_COVERAGE)
    for event in snapshot.events:
        if event.recorded_at > attestation.covers_until:
            _add_blocker(blockers, BLOCKER_LEDGER_COVERAGE)


def _check_freshness(
    snapshot: LedgerSnapshot,
    attestation: LedgerAttestation,
    now: datetime,
    max_age: timedelta,
    blockers: list[str],
) -> None:
    """Check that the attestation and its coverage are recent."""
    if snapshot.as_of > now or attestation.attested_at > now:
        _add_blocker(blockers, BLOCKER_LEDGER_FUTURE)
        return
    if attestation.covers_until > now:
        _add_blocker(blockers, BLOCKER_LEDGER_FUTURE)
        return
    if now - attestation.covers_until > max_age:
        _add_blocker(blockers, BLOCKER_LEDGER_STALE)
    if now - attestation.attested_at > max_age:
        _add_blocker(blockers, BLOCKER_LEDGER_STALE)
