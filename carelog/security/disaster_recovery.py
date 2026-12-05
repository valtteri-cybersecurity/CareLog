"""Combined disaster recovery of data, keys and decisions (SEC-12).

Restoring a database is not a recovery. The restored data is useless without
the keys that read it, and it is dangerous without the decisions that were made
after the backup: deleted personal data, revoked accounts and revoked sessions.
Traffic may only return when all of them are back and have been checked.

The protocol runs in eight steps, always in this order. Every step reads all of
its inputs again and keeps nothing in memory. The only state is the checkpoint
in a CheckpointStore, see recovery_checkpoint.py. A call runs the next pending
step and records it with a conditional write, so an interrupted run can be
resumed and a finished step is never run twice.

    isolate-traffic          cut the traffic and verify that it is cut
    validate-inputs          bundle, backup attestation, registry, authority,
                             evidence, scope bindings and the ledger
    check-key-availability   the key provider is bound to the environment and
                             every envelope resolves to a usable key
    reapply-ledger           the ledger decisions are applied to the restored
                             data target and read back
    verify-envelopes         every envelope in the target is actually opened
    reconcile                counts, history, revisions and sessions agree
    approve-traffic          everything is checked again from scratch and the
                             approval is recorded; traffic stays isolated
    open-traffic             bindings, ledger head, gate and target state are
                             checked once more, then traffic is allowed

Any failed check raises RecoveryRejectedError with fixed blocker codes and
records no progress. After isolate-traffic, every rejection or error also
isolates the gate again, unless the checkpoint store shows that another run
finished open-traffic for the same inputs, ledger head and endpoint. A call
after the last step checks the bindings and the head of the ledger again and
never touches the gate.

The decisions are applied to the restored data through a RestoredDataTarget
and the state that it reports back must equal exactly what the bundle and the
ledger produce: the same keys, revisions, envelopes and flags. The bundle alone
is never what is approved. Envelopes are opened from the state of the target.

Nothing in the backup or the ledger vouches for itself. The backup custodian
attests the digest of the bundle and the ledger custodian attests the head of
the ledger. Each attestation has a tag that its own verifier checks, and the
two verifiers must be different objects with different key material. A database
restore also never implies that the control plane was restored. IAM mapping,
the key registry, key policies and audit settings must be restored and
verified separately for the new endpoint.

Aurora DSQL restores to a new endpoint. The endpoint is an explicit input and
never assumed. The traffic gate and the data target must report that endpoint.
The original crypto scope of every organization is preserved. The bundle must
use exactly the scope bindings that the target authorizes. There is no
remapping and there are no extra scopes.

The environments of the bundle, the registry, the ledger and the target must
be the same. Production material is never restored to a lower environment and
the other way round. A lower environment must not use production keys. The key
provider must be approved for a production target, and in a lower environment
it must be a development or test provider of that environment.

A restored session is never active. Every session comes back inactive and the
approval is blocked if one is active. Users must sign in again.

The roles of RecoveryAuthority are checked for separation only. Who holds a
role is decided outside this module, by the trusted operator code that builds
the inputs. Nothing here authenticates a person.

The targets below are provisional design targets from the privacy and
migration design. They are not verified in production.

Residual risks that this module does not remove:

    credential and MFA resets after a restore and the full deletion rules of
    personal data belong to SEC-32
    the key custody of the two tag verifiers, their rotation and their
    revocation are outside this module
    the in-memory gate, data target, checkpoint store and HMAC verifier are
    for development and tests only and give no real protection
    a real gate, data target and store must still prove that they report the
    true state of the new endpoint
    a decision that was never written to the ledger cannot be reapplied
    ControlPlaneEvidence has no digest of the registry that was verified and
    no time of the verification, so it only says that someone checked
    liveness limits: there is no event that grants access again, the ledger
    can grow during the recovery time, which then needs a new restore_id, and
    a deletion for a scope that the target no longer authorizes blocks the
    restore for good
    the registry of a KMS provider is not compared with the registry of
    CareLog, only the provider is bound to the environment
    the catalog and the bundles in a count of retained backups are trusted
    input and are not authenticated
    a clock that runs ahead can make the time of a step later than the real
    time and so lock a restore, which then needs a new restore_id
    if the gate cannot be closed after a failure, the failure is still
    reported, because nothing new may be raised while an error is handled
    a crash between allow_traffic and the commit of open-traffic leaves the
    traffic open without a record. The next call is rejected once with
    traffic-not-isolated and closes the gate, and the call after that
    converges and opens it again

Error contract:

    TypeError, ValueError   trusted code passed a wrong value
    RecoveryRejectedError   a check failed; the blockers name what failed
    other errors            an adapter failed in an undeclared way; the step
                            ended, nothing was committed and the gate was
                            closed
"""

import hmac
from collections.abc import Callable
from collections.abc import Mapping
from dataclasses import dataclass
from dataclasses import field
from datetime import datetime
from datetime import timedelta
from typing import Protocol

from carelog.security.envelope import open_field
from carelog.security.errors import EncryptedDataError
from carelog.security.errors import KeyUnavailableError
from carelog.security.errors import RecoveryRejectedError
from carelog.security.key_management import NON_PRODUCTION_ID_PREFIXES
from carelog.security.key_management import key_purpose_for_id
from carelog.security.key_management import read_provider_id
from carelog.security.key_management import require_production_provider
from carelog.security.key_registry import APPROVED_ENVIRONMENTS
from carelog.security.key_registry import CONTEXT_PROFILE_KMS_V1
from carelog.security.key_registry import ENVIRONMENT_PRODUCTION
from carelog.security.key_registry import KeyRegistry
from carelog.security.key_registry import check_key_registry
from carelog.security.recovery_bundle import BackupAttestation
from carelog.security.recovery_bundle import BackupAttestationVerifier
from carelog.security.recovery_bundle import RecoveryBundle
from carelog.security.recovery_bundle import ResourceCount
from carelog.security.recovery_bundle import RestoredAccount
from carelog.security.recovery_bundle import RestoredSession
from carelog.security.recovery_bundle import ScopeBinding
from carelog.security.recovery_bundle import StoredVersion
from carelog.security.recovery_bundle import compute_bundle_digest
from carelog.security.recovery_bundle import compute_registry_digest
from carelog.security.recovery_bundle import encode_backup_attestation
from carelog.security.recovery_bundle import record_key
from carelog.security.recovery_checkpoint import BLOCKER_CHECKPOINT_BINDING
from carelog.security.recovery_checkpoint import STEP_APPROVE
from carelog.security.recovery_checkpoint import STEP_INTEGRITY
from carelog.security.recovery_checkpoint import STEP_ISOLATE
from carelog.security.recovery_checkpoint import STEP_KEYS
from carelog.security.recovery_checkpoint import STEP_LEDGER
from carelog.security.recovery_checkpoint import STEP_OPEN_TRAFFIC
from carelog.security.recovery_checkpoint import STEP_ORDER
from carelog.security.recovery_checkpoint import STEP_RECONCILE
from carelog.security.recovery_checkpoint import STEP_VALIDATE
from carelog.security.recovery_checkpoint import CheckpointStore
from carelog.security.recovery_checkpoint import RecoveryCheckpoint
from carelog.security.recovery_checkpoint import check_identifier
from carelog.security.recovery_checkpoint import is_bound_to
from carelog.security.recovery_checkpoint import next_pending_step
from carelog.security.recovery_ledger import ADAPTER_ERRORS
from carelog.security.recovery_ledger import EVENT_ACCOUNT_ACCESS_REVOKED
from carelog.security.recovery_ledger import EVENT_PERSONAL_DATA_DELETED
from carelog.security.recovery_ledger import EVENT_SESSION_REVOKED
from carelog.security.recovery_ledger import MAX_LEDGER_AGE_LIMIT
from carelog.security.recovery_ledger import AttestationVerifier
from carelog.security.recovery_ledger import LedgerEvent
from carelog.security.recovery_ledger import LedgerSource
from carelog.security.recovery_ledger import ValidatedLedger
from carelog.security.recovery_ledger import is_utc_datetime
from carelog.security.recovery_ledger import encode_attestation
from carelog.security.recovery_ledger import validate_ledger

# Provisional design targets, not verified in production. RPO is the age of the
# newest verified recoverable data at the time of the incident. RTO is the time
# until traffic is allowed again.
RPO_TARGET = timedelta(hours=24)
RTO_TARGET = timedelta(hours=8)

BLOCKER_REGISTRY_INVALID = "registry-invalid"
BLOCKER_ENVIRONMENT_MISMATCH = "environment-mismatch"
BLOCKER_PRODUCTION_KEY_IN_TEST = "production-key-in-non-production"
BLOCKER_PROVIDER_NOT_APPROVED = "key-provider-not-approved"
BLOCKER_BACKUP_UNAUTHENTICATED = "backup-attestation-unauthenticated"
BLOCKER_BACKUP_ATTESTATION = "backup-attestation-mismatch"
BLOCKER_VERIFIERS_NOT_SEPARATE = "verifiers-not-separate"
BLOCKER_MANIFEST_COUNT = "manifest-count-mismatch"
BLOCKER_BUNDLE_DUPLICATE = "bundle-duplicate-entry"
BLOCKER_RESTORE_POINT_FUTURE = "restore-point-in-future"
BLOCKER_AUTHORITY_ROLES = "authority-roles-not-separate"
BLOCKER_AUTHORITY_KEY_ADMIN = "restore-operator-is-key-owner"
BLOCKER_AUTHORITY_BACKUP_OWNER = "backup-custodian-is-key-owner"
BLOCKER_AUTHORITY_KEY_CUSTODIAN = "key-custodian-is-not-key-owner"
BLOCKER_EVIDENCE_MISSING = "control-plane-evidence-missing"
BLOCKER_EVIDENCE_ENDPOINT = "control-plane-evidence-other-endpoint"
BLOCKER_SCOPE_BINDINGS = "scope-bindings-mismatch"
BLOCKER_UNBOUND_SCOPE = "scope-not-bound"
BLOCKER_KEY_PURPOSE = "key-purpose-unknown"
BLOCKER_KEY_UNAVAILABLE = "key-unavailable"
BLOCKER_LEDGER_UNREADABLE = "ledger-unreadable"
BLOCKER_LEDGER_BINDING = "ledger-changed-since-validation"
BLOCKER_LEDGER_UNKNOWN_SCOPE = "ledger-event-unknown-scope"
BLOCKER_LEDGER_APPLY = "ledger-not-applied"
BLOCKER_TARGET_ENDPOINT = "data-target-other-endpoint"
BLOCKER_TARGET_UNAVAILABLE = "data-target-unavailable"
BLOCKER_TARGET_STATE = "data-target-state-mismatch"
BLOCKER_ENVELOPE_UNREADABLE = "envelope-unreadable"
BLOCKER_COUNT_MISMATCH = "reconciled-count-mismatch"
BLOCKER_HISTORY_ORPHAN = "history-without-record"
BLOCKER_REVISION_GAP = "revisions-not-contiguous"
BLOCKER_SESSION_ACTIVE = "session-still-active"
BLOCKER_GATE_FAILED = "traffic-gate-failed"
BLOCKER_GATE_ENDPOINT = "traffic-gate-other-endpoint"
BLOCKER_GATE_NOT_ISOLATED = "traffic-not-isolated"
BLOCKER_CHECKPOINT_INVALID = "checkpoint-store-answer-invalid"
BLOCKER_CHECKPOINT_CONFLICT = "checkpoint-write-conflict"
BLOCKER_TIME_REGRESSION = "time-before-last-step"

INPUT_TYPE_ERROR = "recovery input has a value of the wrong type"
INPUT_VALUE_ERROR = "recovery input has an unacceptable value"
TIME_ERROR = "time must be a UTC datetime"
DURATION_ERROR = "duration must be a timedelta"
RPO_ORDER_ERROR = "restore point is after the incident"
STATE_TYPE_ERROR = "state must be RecoveredState"
EVENTS_TYPE_ERROR = "events must be a tuple of LedgerEvent"
DECISIONS_TYPE_ERROR = "decisions must be tuples"


@dataclass(frozen=True, kw_only=True)
class RecoveryTarget:
    """Where the restore goes and which scopes it may hold.

    scope_bindings is the authorized set from trusted configuration. It is
    never taken from the backup.
    """

    environment: str
    endpoint_id: str
    scope_bindings: tuple[ScopeBinding, ...]

    def __post_init__(self) -> None:
        if type(self.environment) is not str:
            raise TypeError(INPUT_TYPE_ERROR)
        if self.environment not in APPROVED_ENVIRONMENTS:
            raise ValueError(INPUT_VALUE_ERROR)
        check_identifier(self.endpoint_id)
        if type(self.scope_bindings) is not tuple:
            raise TypeError(INPUT_TYPE_ERROR)

        organizations = set()
        scopes = set()
        for binding in self.scope_bindings:
            if type(binding) is not ScopeBinding:
                raise TypeError(INPUT_TYPE_ERROR)
            if binding.organization_id in organizations:
                raise ValueError(INPUT_VALUE_ERROR)
            if binding.scope_id in scopes:
                raise ValueError(INPUT_VALUE_ERROR)
            organizations.add(binding.organization_id)
            scopes.add(binding.scope_id)


@dataclass(frozen=True, kw_only=True)
class RecoveryAuthority:
    """The role names that must stay separate during a recovery."""

    restore_operator: str
    backup_custodian: str
    key_custodian: str

    def __post_init__(self) -> None:
        if type(self.restore_operator) is not str:
            raise TypeError(INPUT_TYPE_ERROR)
        if type(self.backup_custodian) is not str:
            raise TypeError(INPUT_TYPE_ERROR)
        if type(self.key_custodian) is not str:
            raise TypeError(INPUT_TYPE_ERROR)


@dataclass(frozen=True, kw_only=True)
class ControlPlaneEvidence:
    """The statement that the control plane of one endpoint was verified.

    Each flag must be exactly True. A database restore never implies any of
    them.
    """

    endpoint_id: str
    iam_mapping_verified: bool
    key_registry_verified: bool
    key_policies_verified: bool
    audit_settings_verified: bool


class TrafficGate(Protocol):
    """What the real traffic switch of the new endpoint must offer."""

    @property
    def endpoint_id(self) -> str:
        """Return the endpoint that this gate switches."""

    def isolate(self) -> None:
        """Cut all traffic to the restored system."""

    def is_isolated(self) -> bool:
        """Return True only if no traffic can reach the restored system."""

    def allow_traffic(self) -> None:
        """Let traffic reach the restored system."""


class InMemoryTrafficGate:
    """A traffic gate that is only a flag, for development and tests only."""

    def __init__(self, *, endpoint_id: str, is_isolated: bool = False) -> None:
        check_identifier(endpoint_id)
        self._endpoint_id = endpoint_id
        self._is_isolated = is_isolated

    @property
    def endpoint_id(self) -> str:
        return self._endpoint_id

    def isolate(self) -> None:
        self._is_isolated = True

    def is_isolated(self) -> bool:
        return self._is_isolated

    def allow_traffic(self) -> None:
        self._is_isolated = False


@dataclass(frozen=True, kw_only=True)
class RecoveredState:
    """The restored data after some ledger events were applied.

    removed_records and removed_history count what the ledger removed, so that
    the reconciliation can compare with the manifest. Applying the same events
    again changes nothing, also not these counts.
    """

    records: tuple[StoredVersion, ...]
    history: tuple[StoredVersion, ...]
    accounts: tuple[RestoredAccount, ...]
    sessions: tuple[RestoredSession, ...]
    removed_records: tuple[ResourceCount, ...]
    removed_history: tuple[ResourceCount, ...]


class RestoredDataTarget(Protocol):
    """The restored data of the new endpoint, where decisions are applied."""

    @property
    def endpoint_id(self) -> str:
        """Return the endpoint that holds the restored data."""

    def apply_decisions(
        self,
        *,
        deleted_records: tuple[tuple[bytes, int, int], ...],
        revoked_users: tuple[int, ...],
        revoked_sessions: tuple[int, ...],
    ) -> None:
        """Apply the ledger decisions. Applying them again changes nothing.

        A deleted record is a (scope id, resource id, record id) tuple. It
        removes the current version and every history version of the record.
        Revoked users become inactive. Every session becomes inactive.
        """

    def read_state(self) -> RecoveredState:
        """Return the state that the data of the endpoint really has now."""


class InMemoryRestoredDataTarget:
    """A data target in process memory, for development and tests only.

    It starts with the content of a bundle. It gives no durability and no
    protection.
    """

    def __init__(self, *, endpoint_id: str, bundle: RecoveryBundle) -> None:
        check_identifier(endpoint_id)
        self._endpoint_id = endpoint_id
        self._state = state_from_bundle(bundle)

    @property
    def endpoint_id(self) -> str:
        return self._endpoint_id

    def apply_decisions(
        self,
        *,
        deleted_records: tuple[tuple[bytes, int, int], ...],
        revoked_users: tuple[int, ...],
        revoked_sessions: tuple[int, ...],
    ) -> None:
        if type(deleted_records) is not tuple:
            raise TypeError(DECISIONS_TYPE_ERROR)
        if type(revoked_users) is not tuple:
            raise TypeError(DECISIONS_TYPE_ERROR)
        if type(revoked_sessions) is not tuple:
            raise TypeError(DECISIONS_TYPE_ERROR)
        self._state = apply_decisions_to_state(
            self._state,
            deleted_records=set(deleted_records),
            revoked_users=set(revoked_users),
            revoked_sessions=set(revoked_sessions),
        )

    def read_state(self) -> RecoveredState:
        return self._state


@dataclass(frozen=True, kw_only=True)
class RecoveryInputs:
    """Everything one recovery step reads. Trusted code builds it.

    ledger_verifier and backup_verifier must be different objects with
    different key material. approved_providers is the mapping of
    require_production_provider. The empty default approves no provider, so a
    production target needs it. max_ledger_age may not be above
    MAX_LEDGER_AGE_LIMIT.
    """

    bundle: RecoveryBundle
    backup_attestation: BackupAttestation
    backup_verifier: BackupAttestationVerifier
    registry: KeyRegistry
    target: RecoveryTarget
    authority: RecoveryAuthority
    evidence: ControlPlaneEvidence
    ledger_source: LedgerSource
    ledger_verifier: AttestationVerifier
    key_provider: object = field(repr=False)
    data_target: RestoredDataTarget
    gate: TrafficGate
    max_ledger_age: timedelta
    approved_providers: Mapping[str, type] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if type(self.bundle) is not RecoveryBundle:
            raise TypeError(INPUT_TYPE_ERROR)
        if type(self.backup_attestation) is not BackupAttestation:
            raise TypeError(INPUT_TYPE_ERROR)
        if type(self.registry) is not KeyRegistry:
            raise TypeError(INPUT_TYPE_ERROR)
        if type(self.target) is not RecoveryTarget:
            raise TypeError(INPUT_TYPE_ERROR)
        if type(self.authority) is not RecoveryAuthority:
            raise TypeError(INPUT_TYPE_ERROR)
        if type(self.evidence) is not ControlPlaneEvidence:
            raise TypeError(INPUT_TYPE_ERROR)
        _check_methods(self.backup_verifier, ("verify",))
        _check_methods(self.ledger_verifier, ("verify",))
        _check_methods(self.ledger_source, ("read_ledger", "read_attestation"))
        _check_methods(self.key_provider, ("unwrap_data_key",))
        _check_methods(self.data_target, ("apply_decisions", "read_state"))
        _check_methods(
            self.gate, ("isolate", "is_isolated", "allow_traffic")
        )
        if not isinstance(self.approved_providers, Mapping):
            raise TypeError(INPUT_TYPE_ERROR)
        if type(self.max_ledger_age) is not timedelta:
            raise TypeError(INPUT_TYPE_ERROR)
        if self.max_ledger_age <= timedelta(0):
            raise ValueError(INPUT_VALUE_ERROR)
        if self.max_ledger_age > MAX_LEDGER_AGE_LIMIT:
            raise ValueError(INPUT_VALUE_ERROR)


def state_from_bundle(bundle: RecoveryBundle) -> RecoveredState:
    """Return the state of a bundle before any ledger event is applied."""
    if type(bundle) is not RecoveryBundle:
        raise TypeError(INPUT_TYPE_ERROR)
    return RecoveredState(
        records=bundle.records,
        history=bundle.history,
        accounts=bundle.accounts,
        sessions=bundle.sessions,
        removed_records=(),
        removed_history=(),
    )


def apply_ledger_events(
    state: RecoveredState, events: tuple[LedgerEvent, ...]
) -> RecoveredState:
    """Return the state after the ledger decisions were applied.

    A deleted record loses its current version and every history version.
    A revoked account becomes inactive. Every session becomes inactive,
    because a session never survives a restore. An event for something that
    the state does not hold changes nothing. The call is idempotent.
    """
    deleted, revoked_users, revoked_sessions = _collect_targets(events)
    return apply_decisions_to_state(
        state,
        deleted_records=deleted,
        revoked_users=revoked_users,
        revoked_sessions=revoked_sessions,
    )


def apply_decisions_to_state(
    state: RecoveredState,
    *,
    deleted_records: set,
    revoked_users: set,
    revoked_sessions: set,
) -> RecoveredState:
    """Return the state after the decisions. Used by every data target."""
    if type(state) is not RecoveredState:
        raise TypeError(STATE_TYPE_ERROR)

    removed_records = _counts_to_dict(state.removed_records)
    removed_history = _counts_to_dict(state.removed_history)
    if removed_records is None or removed_history is None:
        raise ValueError(INPUT_VALUE_ERROR)

    kept_records = []
    for version in state.records:
        if _is_deleted(version, deleted_records):
            _add_count(removed_records, version.location.field[1])
        else:
            kept_records.append(version)

    kept_history = []
    for version in state.history:
        if _is_deleted(version, deleted_records):
            _add_count(removed_history, version.location.field[1])
        else:
            kept_history.append(version)

    accounts = []
    for account in state.accounts:
        is_active = account.is_active
        if account.user_id in revoked_users:
            is_active = False
        accounts.append(
            RestoredAccount(
                user_id=account.user_id,
                is_active=is_active,
                role=account.role,
            )
        )

    # No session comes back active. revoked_sessions is kept in the interface
    # for the decisions of the ledger, but the result is the same for all.
    sessions = []
    for session in state.sessions:
        sessions.append(
            RestoredSession(
                session_id=session.session_id,
                user_id=session.user_id,
                is_active=False,
            )
        )

    return RecoveredState(
        records=tuple(kept_records),
        history=tuple(kept_history),
        accounts=tuple(accounts),
        sessions=tuple(sessions),
        removed_records=_dict_to_counts(removed_records),
        removed_history=_dict_to_counts(removed_history),
    )


def run_recovery_step(
    restore_id: str,
    *,
    inputs: RecoveryInputs,
    store: CheckpointStore,
    now: datetime,
) -> RecoveryCheckpoint:
    """Run the next pending step and return the new checkpoint.

    A rerun after an interruption resumes with the same step. When every step
    is done, the call only checks the bindings and the head of the ledger and
    returns the last checkpoint. It never touches the gate. A checkpoint of
    other inputs, a time before the last step, a failed check or a write
    conflict raises RecoveryRejectedError. A failure after the first step also
    isolates the gate again, except for a lost conditional write.
    """
    check_identifier(restore_id)
    if type(inputs) is not RecoveryInputs:
        raise TypeError(INPUT_TYPE_ERROR)
    if not is_utc_datetime(now):
        raise TypeError(TIME_ERROR)

    backup_set_digest = compute_bundle_digest(inputs.bundle)
    registry_digest = _read_registry_digest(inputs.registry)

    checkpoint = _read_checkpoint(store, restore_id)
    if checkpoint is not None:
        if now < checkpoint.last_step_at:
            raise RecoveryRejectedError((BLOCKER_TIME_REGRESSION,))
        bound = is_bound_to(
            checkpoint,
            backup_set_digest=backup_set_digest,
            registry_digest=registry_digest,
            endpoint_id=inputs.target.endpoint_id,
        )
        if not bound:
            raise RecoveryRejectedError((BLOCKER_CHECKPOINT_BINDING,))

    step = next_pending_step(checkpoint)
    if step is None:
        _recheck_finished_run(inputs, now, checkpoint)
        return checkpoint

    expected_generation = 0
    completed_steps = ()
    ledger_version = None
    ledger_head_digest = None
    isolated_at = now
    if checkpoint is not None:
        expected_generation = checkpoint.generation
        completed_steps = checkpoint.completed_steps
        ledger_version = checkpoint.ledger_version
        ledger_head_digest = checkpoint.ledger_head_digest
        isolated_at = checkpoint.isolated_at

    new_checkpoint = None
    outcome = None
    try:
        validated = _run_step(step, inputs, now, checkpoint)
        if validated is not None:
            ledger_version = validated.version
            ledger_head_digest = validated.head_digest

        new_checkpoint = RecoveryCheckpoint(
            restore_id=restore_id,
            backup_set_digest=backup_set_digest,
            registry_digest=registry_digest,
            ledger_version=ledger_version,
            ledger_head_digest=ledger_head_digest,
            endpoint_id=inputs.target.endpoint_id,
            completed_steps=completed_steps + (step,),
            generation=expected_generation + 1,
            last_step_at=now,
            isolated_at=isolated_at,
        )
        outcome = store.compare_and_set(
            restore_id,
            expected_generation=expected_generation,
            checkpoint=new_checkpoint,
        )
    finally:
        # Anything but a committed step closes the gate again. A lost write
        # leaves it open only if another run already opened it for the same
        # inputs. Nothing is raised here, so the original error is kept.
        if outcome is not True and step != STEP_ISOLATE:
            _close_gate_unless_open_is_recorded(
                inputs,
                store,
                restore_id,
                backup_set_digest=backup_set_digest,
                registry_digest=registry_digest,
                ledger_version=ledger_version,
                ledger_head_digest=ledger_head_digest,
            )

    if outcome is False:
        raise RecoveryRejectedError((BLOCKER_CHECKPOINT_CONFLICT,))
    if outcome is not True:
        raise RecoveryRejectedError((BLOCKER_CHECKPOINT_INVALID,))
    return new_checkpoint


def run_recovery(
    restore_id: str,
    *,
    inputs: RecoveryInputs,
    store: CheckpointStore,
    read_clock: Callable[[], datetime],
) -> RecoveryCheckpoint:
    """Run every pending step in order and return the final checkpoint.

    read_clock must return the current UTC time. It is called before every
    step, so that the freshness of the ledger is judged at the time of each
    step and not at the time of the first one.
    """
    checkpoint = None
    for _step in STEP_ORDER:
        checkpoint = run_recovery_step(
            restore_id, inputs=inputs, store=store, now=read_clock()
        )
    return checkpoint


def estimate_rpo(
    restore_point: datetime, incident_time: datetime
) -> timedelta:
    """Return the data loss window: the time from the restore point on.

    It is only as good as the restore point. A restore point must be the time
    of the newest backup that was verified as recoverable.
    """
    if not is_utc_datetime(restore_point):
        raise TypeError(TIME_ERROR)
    if not is_utc_datetime(incident_time):
        raise TypeError(TIME_ERROR)
    if restore_point > incident_time:
        raise ValueError(RPO_ORDER_ERROR)
    return incident_time - restore_point


def is_within_target(measured: timedelta, target: timedelta) -> bool:
    """Tell whether a measured duration stays within RPO_TARGET or RTO_TARGET.

    Both are provisional design targets that are not verified in production.
    """
    if type(measured) is not timedelta:
        raise TypeError(DURATION_ERROR)
    if type(target) is not timedelta:
        raise TypeError(DURATION_ERROR)
    if measured < timedelta(0) or target <= timedelta(0):
        raise ValueError(INPUT_VALUE_ERROR)
    return measured <= target


def _check_methods(value: object, names: tuple[str, ...]) -> None:
    """Raise TypeError unless the object has all the named methods."""
    for name in names:
        if not callable(getattr(value, name, None)):
            raise TypeError(INPUT_TYPE_ERROR)


def _add_blocker(blockers: list[str], code: str) -> None:
    """Add a blocker code once."""
    if code not in blockers:
        blockers.append(code)


def _add_blockers(
    blockers: list[str], codes: list[str] | tuple[str, ...]
) -> None:
    """Add several blocker codes once each."""
    for code in codes:
        _add_blocker(blockers, code)


def _reject_if_blocked(blockers: list[str]) -> None:
    """Raise RecoveryRejectedError if there is any blocker."""
    if len(blockers) != 0:
        raise RecoveryRejectedError(tuple(blockers))


def _read_registry_digest(registry: KeyRegistry) -> bytes:
    """Return the digest of the registry, or reject an invalid registry."""
    digest = None
    try:
        digest = compute_registry_digest(registry)
    except (TypeError, ValueError):
        pass
    if digest is None:
        raise RecoveryRejectedError((BLOCKER_REGISTRY_INVALID,))
    return digest


def _read_checkpoint(
    store: CheckpointStore, restore_id: str
) -> RecoveryCheckpoint | None:
    """Read the checkpoint and reject an answer that cannot be right."""
    checkpoint = store.read_checkpoint(restore_id)
    if checkpoint is None:
        return None

    is_valid = type(checkpoint) is RecoveryCheckpoint
    if is_valid:
        try:
            checkpoint.check_values()
        except (TypeError, ValueError):
            is_valid = False
    if is_valid and checkpoint.restore_id != restore_id:
        is_valid = False
    if not is_valid:
        raise RecoveryRejectedError((BLOCKER_CHECKPOINT_INVALID,))
    return checkpoint


def _isolated_at(checkpoint: RecoveryCheckpoint | None) -> datetime | None:
    """Return the time of isolation, or None without a checkpoint."""
    if checkpoint is None:
        return None
    return checkpoint.isolated_at


def _recheck_finished_run(
    inputs: RecoveryInputs,
    now: datetime,
    checkpoint: RecoveryCheckpoint,
) -> None:
    """Check the ledger head of a finished run again. The gate is not used."""
    blockers = []
    loaded = _load_ledger(inputs, now, blockers, checkpoint.isolated_at)
    if loaded is not None:
        _check_ledger_binding(loaded[0], checkpoint, blockers)
    _reject_if_blocked(blockers)


def _close_gate_unless_open_is_recorded(
    inputs: RecoveryInputs,
    store: CheckpointStore,
    restore_id: str,
    *,
    backup_set_digest: bytes,
    registry_digest: bytes,
    ledger_version: int | None,
    ledger_head_digest: bytes | None,
) -> None:
    """Isolate the gate unless another run opened it for the same inputs.

    Only the declared adapter errors are caught. A gate of another endpoint is
    never touched. Nothing is raised, because the caller is handling an error.
    """
    try:
        recorded = store.read_checkpoint(restore_id)
        if _is_open_recorded(
            recorded,
            restore_id,
            inputs,
            backup_set_digest=backup_set_digest,
            registry_digest=registry_digest,
            ledger_version=ledger_version,
            ledger_head_digest=ledger_head_digest,
        ):
            return
    except ADAPTER_ERRORS:
        pass

    try:
        if inputs.gate.endpoint_id == inputs.target.endpoint_id:
            inputs.gate.isolate()
    except ADAPTER_ERRORS:
        pass


def _is_open_recorded(
    recorded: object,
    restore_id: str,
    inputs: RecoveryInputs,
    *,
    backup_set_digest: bytes,
    registry_digest: bytes,
    ledger_version: int | None,
    ledger_head_digest: bytes | None,
) -> bool:
    """Tell whether a checkpoint shows open-traffic for these inputs."""
    if type(recorded) is not RecoveryCheckpoint:
        return False
    is_valid = True
    try:
        recorded.check_values()
    except (TypeError, ValueError):
        is_valid = False
    if not is_valid:
        return False
    if recorded.restore_id != restore_id:
        return False
    if STEP_OPEN_TRAFFIC not in recorded.completed_steps:
        return False
    if not is_bound_to(
        recorded,
        backup_set_digest=backup_set_digest,
        registry_digest=registry_digest,
        endpoint_id=inputs.target.endpoint_id,
    ):
        return False
    if ledger_version is None or ledger_head_digest is None:
        return False
    if recorded.ledger_version != ledger_version:
        return False
    return hmac.compare_digest(recorded.ledger_head_digest, ledger_head_digest)


def _run_step(
    step: str,
    inputs: RecoveryInputs,
    now: datetime,
    checkpoint: RecoveryCheckpoint | None,
) -> ValidatedLedger | None:
    """Run one step. Return the validated ledger after the validation step."""
    blockers = []
    validated = None

    if step == STEP_ISOLATE:
        _isolate(inputs, blockers)
    else:
        # Every later step first checks that the traffic is still cut.
        _find_gate_blockers(inputs, blockers)
        if step == STEP_VALIDATE:
            _find_input_blockers(inputs, now, blockers)
            loaded = _load_ledger(
                inputs, now, blockers, _isolated_at(checkpoint)
            )
            if loaded is not None:
                validated = loaded[0]
        elif step == STEP_KEYS:
            _find_key_blockers(inputs, blockers)
        elif step == STEP_LEDGER:
            _read_state(inputs, now, checkpoint, blockers, apply=True)
        elif step == STEP_INTEGRITY:
            state = _read_state(inputs, now, checkpoint, blockers)
            if state is not None:
                _find_integrity_blockers(inputs, state, blockers)
        elif step == STEP_RECONCILE:
            state = _read_state(inputs, now, checkpoint, blockers)
            if state is not None:
                _find_reconcile_blockers(inputs, state, blockers)
        elif step == STEP_APPROVE:
            _approve(inputs, now, checkpoint, blockers)
        else:
            _check_before_opening(inputs, now, checkpoint, blockers)

    _reject_if_blocked(blockers)
    if step == STEP_OPEN_TRAFFIC:
        _allow_traffic(inputs.gate)
    return validated


def _approve(
    inputs: RecoveryInputs,
    now: datetime,
    checkpoint: RecoveryCheckpoint | None,
    blockers: list[str],
) -> None:
    """Check everything again from scratch. Nothing is taken from earlier."""
    _find_input_blockers(inputs, now, blockers)
    _find_key_blockers(inputs, blockers)
    state = _read_state(inputs, now, checkpoint, blockers)
    if state is not None:
        _find_integrity_blockers(inputs, state, blockers)
        _find_reconcile_blockers(inputs, state, blockers)


def _check_before_opening(
    inputs: RecoveryInputs,
    now: datetime,
    checkpoint: RecoveryCheckpoint | None,
    blockers: list[str],
) -> None:
    """Check the inputs, ledger head and target state once more."""
    _find_input_blockers(inputs, now, blockers)
    state = _read_state(inputs, now, checkpoint, blockers)
    if state is not None:
        _find_session_blockers(state, blockers)


def _allow_traffic(gate: TrafficGate) -> None:
    """Allow traffic. A failure is a rejection. The caller closes the gate."""
    is_allowed = False
    try:
        gate.allow_traffic()
        is_allowed = True
    except ADAPTER_ERRORS:
        pass
    if not is_allowed:
        raise RecoveryRejectedError((BLOCKER_GATE_FAILED,))


def _isolate(inputs: RecoveryInputs, blockers: list[str]) -> None:
    """Isolate the traffic and check that it is isolated.

    A gate of another endpoint is never touched.
    """
    gate = inputs.gate
    endpoint_id = None
    try:
        endpoint_id = gate.endpoint_id
    except ADAPTER_ERRORS:
        pass
    if endpoint_id is None:
        _add_blocker(blockers, BLOCKER_GATE_FAILED)
        return
    if endpoint_id != inputs.target.endpoint_id:
        _add_blocker(blockers, BLOCKER_GATE_ENDPOINT)
        return

    is_done = False
    try:
        gate.isolate()
        is_done = True
    except ADAPTER_ERRORS:
        pass
    if not is_done:
        _add_blocker(blockers, BLOCKER_GATE_FAILED)
        return
    _find_gate_blockers(inputs, blockers)


def _find_gate_blockers(inputs: RecoveryInputs, blockers: list[str]) -> None:
    """Check that the gate is the one of the target and still isolated."""
    gate = inputs.gate
    endpoint_id = None
    is_isolated = None
    try:
        endpoint_id = gate.endpoint_id
        is_isolated = gate.is_isolated()
    except ADAPTER_ERRORS:
        pass
    if endpoint_id is None or is_isolated is None:
        _add_blocker(blockers, BLOCKER_GATE_FAILED)
        return
    if endpoint_id != inputs.target.endpoint_id:
        _add_blocker(blockers, BLOCKER_GATE_ENDPOINT)
    if is_isolated is not True:
        _add_blocker(blockers, BLOCKER_GATE_NOT_ISOLATED)


def _is_non_production_provider(provider_id: str) -> bool:
    return provider_id.startswith(NON_PRODUCTION_ID_PREFIXES)


def _find_input_blockers(
    inputs: RecoveryInputs,
    now: datetime,
    blockers: list[str],
) -> None:
    """Check the bundle, the registry, the policies and the scope bindings.

    The ledger is read by the callers, together with the checks that need it.
    """
    _find_environment_blockers(inputs, blockers)
    _find_registry_blockers(inputs, blockers)
    _find_authority_blockers(inputs, blockers)
    _find_evidence_blockers(inputs, blockers)
    _find_scope_blockers(inputs, blockers)
    _find_bundle_blockers(inputs, now, blockers)
    _find_attestation_blockers(inputs, blockers)
    if inputs.data_target.endpoint_id != inputs.target.endpoint_id:
        _add_blocker(blockers, BLOCKER_TARGET_ENDPOINT)


def _find_environment_blockers(
    inputs: RecoveryInputs, blockers: list[str]
) -> None:
    environment = inputs.target.environment
    if inputs.bundle.source_environment != environment:
        _add_blocker(blockers, BLOCKER_ENVIRONMENT_MISMATCH)
    if inputs.registry.environment != environment:
        _add_blocker(blockers, BLOCKER_ENVIRONMENT_MISMATCH)
    if environment == ENVIRONMENT_PRODUCTION:
        return

    # No production key may be copied to a lower environment.
    for entry in inputs.registry.entries:
        if not _is_non_production_provider(entry.provider_id):
            _add_blocker(blockers, BLOCKER_PRODUCTION_KEY_IN_TEST)


def _find_registry_blockers(
    inputs: RecoveryInputs, blockers: list[str]
) -> None:
    try:
        check_key_registry(inputs.registry)
    except (TypeError, ValueError):
        _add_blocker(blockers, BLOCKER_REGISTRY_INVALID)


def _find_authority_blockers(
    inputs: RecoveryInputs, blockers: list[str]
) -> None:
    authority = inputs.authority
    roles = (
        authority.restore_operator,
        authority.backup_custodian,
        authority.key_custodian,
    )
    for role in roles:
        try:
            check_identifier(role)
        except (TypeError, ValueError):
            _add_blocker(blockers, BLOCKER_AUTHORITY_ROLES)
    if len(set(roles)) != len(roles):
        _add_blocker(blockers, BLOCKER_AUTHORITY_ROLES)

    owner_roles = set()
    for entry in inputs.registry.entries:
        owner_roles.add(entry.owner_role)

    # The restore operator and the backup custodian must not administer keys.
    # The key custodian must be the one who does.
    if authority.restore_operator in owner_roles:
        _add_blocker(blockers, BLOCKER_AUTHORITY_KEY_ADMIN)
    if authority.backup_custodian in owner_roles:
        _add_blocker(blockers, BLOCKER_AUTHORITY_BACKUP_OWNER)
    if authority.key_custodian not in owner_roles:
        _add_blocker(blockers, BLOCKER_AUTHORITY_KEY_CUSTODIAN)


def _find_evidence_blockers(
    inputs: RecoveryInputs, blockers: list[str]
) -> None:
    evidence = inputs.evidence
    if evidence.iam_mapping_verified is not True:
        _add_blocker(blockers, BLOCKER_EVIDENCE_MISSING)
    if evidence.key_registry_verified is not True:
        _add_blocker(blockers, BLOCKER_EVIDENCE_MISSING)
    if evidence.key_policies_verified is not True:
        _add_blocker(blockers, BLOCKER_EVIDENCE_MISSING)
    if evidence.audit_settings_verified is not True:
        _add_blocker(blockers, BLOCKER_EVIDENCE_MISSING)
    if evidence.endpoint_id != inputs.target.endpoint_id:
        _add_blocker(blockers, BLOCKER_EVIDENCE_ENDPOINT)


def _find_scope_blockers(inputs: RecoveryInputs, blockers: list[str]) -> None:
    # The bundle must use exactly the authorized bindings. Sorting makes the
    # comparison independent of the order.
    bundle_bindings = sorted(inputs.bundle.scope_bindings)
    target_bindings = sorted(inputs.target.scope_bindings)
    if bundle_bindings != target_bindings:
        _add_blocker(blockers, BLOCKER_SCOPE_BINDINGS)

    if _has_unbound_scope(inputs):
        _add_blocker(blockers, BLOCKER_UNBOUND_SCOPE)


def _authorized_scopes(inputs: RecoveryInputs) -> set[bytes]:
    scopes = set()
    for binding in inputs.target.scope_bindings:
        scopes.add(binding.scope_id)
    return scopes


def _has_unbound_scope(inputs: RecoveryInputs) -> bool:
    scopes = _authorized_scopes(inputs)
    for version in inputs.bundle.records:
        if version.location.scope_id not in scopes:
            return True
    for version in inputs.bundle.history:
        if version.location.scope_id not in scopes:
            return True
    return False


def _find_attestation_blockers(
    inputs: RecoveryInputs, blockers: list[str]
) -> None:
    """Check the attestation of the backup custodian against the bundle."""
    attestation = inputs.backup_attestation
    bundle = inputs.bundle

    if inputs.ledger_verifier is inputs.backup_verifier:
        _add_blocker(blockers, BLOCKER_VERIFIERS_NOT_SEPARATE)

    if attestation.environment != inputs.target.environment:
        _add_blocker(blockers, BLOCKER_BACKUP_ATTESTATION)
    if attestation.backup_id != bundle.backup_id:
        _add_blocker(blockers, BLOCKER_BACKUP_ATTESTATION)
    if attestation.restore_point != bundle.restore_point:
        _add_blocker(blockers, BLOCKER_BACKUP_ATTESTATION)
    if not hmac.compare_digest(
        attestation.bundle_digest, compute_bundle_digest(bundle)
    ):
        _add_blocker(blockers, BLOCKER_BACKUP_ATTESTATION)

    is_authentic = False
    try:
        is_authentic = inputs.backup_verifier.verify(
            encode_backup_attestation(attestation), attestation.tag
        )
    except ADAPTER_ERRORS:
        pass
    if is_authentic is not True:
        _add_blocker(blockers, BLOCKER_BACKUP_UNAUTHENTICATED)

    # The verifier of the ledger must not accept the backup attestation. If it
    # does, both verifiers use the same key.
    if _is_accepted_by(
        inputs.ledger_verifier, encode_backup_attestation, attestation
    ):
        _add_blocker(blockers, BLOCKER_VERIFIERS_NOT_SEPARATE)


def _is_accepted_by(
    verifier: object, encode: Callable[[object], bytes], attestation: object
) -> bool:
    """Tell whether a verifier accepts the tag of an attestation.

    An attestation that cannot be encoded is not accepted.
    """
    message = None
    try:
        message = encode(attestation)
    except (TypeError, ValueError):
        pass
    if message is None:
        return False

    is_accepted = False
    try:
        is_accepted = verifier.verify(message, attestation.tag)
    except ADAPTER_ERRORS:
        pass
    return is_accepted is True


def _find_bundle_blockers(
    inputs: RecoveryInputs, now: datetime, blockers: list[str]
) -> None:
    bundle = inputs.bundle
    manifest = bundle.manifest

    if bundle.restore_point > now:
        _add_blocker(blockers, BLOCKER_RESTORE_POINT_FUTURE)

    if _has_duplicates(bundle):
        _add_blocker(blockers, BLOCKER_BUNDLE_DUPLICATE)

    expected_records = _counts_to_dict(manifest.record_counts)
    expected_history = _counts_to_dict(manifest.history_counts)
    if expected_records is None or expected_history is None:
        _add_blocker(blockers, BLOCKER_MANIFEST_COUNT)
    else:
        if _count_resources(bundle.records) != expected_records:
            _add_blocker(blockers, BLOCKER_MANIFEST_COUNT)
        if _count_resources(bundle.history) != expected_history:
            _add_blocker(blockers, BLOCKER_MANIFEST_COUNT)
    if len(bundle.accounts) != manifest.account_count:
        _add_blocker(blockers, BLOCKER_MANIFEST_COUNT)
    if len(bundle.sessions) != manifest.session_count:
        _add_blocker(blockers, BLOCKER_MANIFEST_COUNT)


def _has_duplicates(bundle: RecoveryBundle) -> bool:
    """Tell whether the bundle holds the same item twice."""
    seen_records = set()
    for version in bundle.records:
        key = record_key(version)
        if key in seen_records:
            return True
        seen_records.add(key)

    seen_history = set()
    for version in bundle.history:
        key = (record_key(version), version.revision)
        if key in seen_history:
            return True
        seen_history.add(key)

    seen_users = set()
    for account in bundle.accounts:
        if account.user_id in seen_users:
            return True
        seen_users.add(account.user_id)

    seen_sessions = set()
    for session in bundle.sessions:
        if session.session_id in seen_sessions:
            return True
        seen_sessions.add(session.session_id)
    return False


def _find_provider_blockers(
    inputs: RecoveryInputs, blockers: list[str]
) -> None:
    """Bind the key provider to the environment of the target."""
    provider = inputs.key_provider
    if inputs.target.environment == ENVIRONMENT_PRODUCTION:
        is_approved = False
        try:
            require_production_provider(
                provider, approved_providers=inputs.approved_providers
            )
            is_approved = True
        except (KeyUnavailableError, TypeError, ValueError):
            pass
        if not is_approved:
            _add_blocker(blockers, BLOCKER_PROVIDER_NOT_APPROVED)
        return

    provider_id = None
    try:
        provider_id = read_provider_id(provider)
    except (KeyUnavailableError, TypeError, ValueError):
        pass
    if provider_id is None:
        _add_blocker(blockers, BLOCKER_PROVIDER_NOT_APPROVED)
        return
    if not _is_non_production_provider(provider_id):
        _add_blocker(blockers, BLOCKER_PROVIDER_NOT_APPROVED)
    # A provider that knows its environment must be the one of the target.
    environment = getattr(provider, "environment", None)
    if environment is not None and environment != inputs.target.environment:
        _add_blocker(blockers, BLOCKER_PROVIDER_NOT_APPROVED)


def _find_key_blockers(inputs: RecoveryInputs, blockers: list[str]) -> None:
    """Check that every stored value can be resolved to a usable key."""
    _find_provider_blockers(inputs, blockers)
    if _has_unbound_scope(inputs):
        _add_blocker(blockers, BLOCKER_UNBOUND_SCOPE)

    is_production = inputs.target.environment == ENVIRONMENT_PRODUCTION
    checked_references = set()
    versions = inputs.bundle.records + inputs.bundle.history
    for version in versions:
        wrapped = version.envelope.wrapped
        if not is_production:
            if not _is_non_production_provider(wrapped.provider_id):
                _add_blocker(blockers, BLOCKER_PRODUCTION_KEY_IN_TEST)

        key_purpose = None
        try:
            key_purpose = key_purpose_for_id(version.location.field[0])
        except (TypeError, ValueError):
            pass
        if key_purpose is None:
            _add_blocker(blockers, BLOCKER_KEY_PURPOSE)
            continue

        reference = (
            wrapped.provider_id,
            wrapped.kek_id,
            wrapped.kek_version,
            key_purpose,
        )
        if reference in checked_references:
            continue
        checked_references.add(reference)

        try:
            inputs.registry.resolve_stored_reference(
                provider_id=wrapped.provider_id,
                kek_id=wrapped.kek_id,
                kek_version=wrapped.kek_version,
                key_purpose=key_purpose,
                context_profile=CONTEXT_PROFILE_KMS_V1,
            )
        except (
            KeyUnavailableError,
            EncryptedDataError,
            TypeError,
            ValueError,
        ):
            _add_blocker(blockers, BLOCKER_KEY_UNAVAILABLE)


def _load_ledger(
    inputs: RecoveryInputs,
    now: datetime,
    blockers: list[str],
    isolated_at: datetime | None,
) -> tuple[ValidatedLedger, tuple[LedgerEvent, ...]] | None:
    """Read the ledger and its attestation again and validate them."""
    snapshot = None
    attestation = None
    try:
        snapshot = inputs.ledger_source.read_ledger()
        attestation = inputs.ledger_source.read_attestation()
    except ADAPTER_ERRORS:
        pass
    if snapshot is None or attestation is None:
        _add_blocker(blockers, BLOCKER_LEDGER_UNREADABLE)
        return None

    validated = None
    try:
        validated = validate_ledger(
            snapshot,
            attestation,
            environment=inputs.target.environment,
            restore_point=inputs.bundle.restore_point,
            now=now,
            max_age=inputs.max_ledger_age,
            verifier=inputs.ledger_verifier,
            isolated_at=isolated_at,
        )
    except RecoveryRejectedError as error:
        _add_blockers(blockers, error.blockers)
    if validated is None:
        return None

    # The verifier of the backup must not accept the ledger attestation. If it
    # does, both verifiers use the same key.
    if _is_accepted_by(
        inputs.backup_verifier, encode_attestation, attestation
    ):
        _add_blocker(blockers, BLOCKER_VERIFIERS_NOT_SEPARATE)
    return (validated, snapshot.events)


def _check_ledger_binding(
    validated: ValidatedLedger,
    checkpoint: RecoveryCheckpoint | None,
    blockers: list[str],
) -> None:
    """Check that the ledger is the one that the checkpoint was bound to.

    A checkpoint without the binding cannot be used from the ledger step on.
    """
    if checkpoint is None:
        _add_blocker(blockers, BLOCKER_LEDGER_BINDING)
        return
    if checkpoint.ledger_version is None:
        _add_blocker(blockers, BLOCKER_LEDGER_BINDING)
        return
    if checkpoint.ledger_head_digest is None:
        _add_blocker(blockers, BLOCKER_LEDGER_BINDING)
        return
    if validated.version != checkpoint.ledger_version:
        _add_blocker(blockers, BLOCKER_LEDGER_BINDING)
    if not hmac.compare_digest(
        validated.head_digest, checkpoint.ledger_head_digest
    ):
        _add_blocker(blockers, BLOCKER_LEDGER_BINDING)


def _read_state(
    inputs: RecoveryInputs,
    now: datetime,
    checkpoint: RecoveryCheckpoint | None,
    blockers: list[str],
    *,
    apply: bool = False,
) -> RecoveredState | None:
    """Return the state of the data target, once it was checked.

    The ledger is read again and validated. If apply is True, its decisions
    are applied to the target first. The state that the target reports must
    equal exactly what the bundle and the ledger produce. Returns None if a
    blocker was found.
    """
    loaded = _load_ledger(inputs, now, blockers, _isolated_at(checkpoint))
    if loaded is None:
        return None
    validated, events = loaded

    # A ledger that changed after the validation step is another ledger.
    problems = []
    _check_ledger_binding(validated, checkpoint, problems)
    if inputs.data_target.endpoint_id != inputs.target.endpoint_id:
        _add_blocker(problems, BLOCKER_TARGET_ENDPOINT)

    # An event for a scope that the target does not authorize is rejected.
    scopes = _authorized_scopes(inputs)
    for event in events:
        if event.event_type != EVENT_PERSONAL_DATA_DELETED:
            continue
        if event.scope_id not in scopes:
            _add_blocker(problems, BLOCKER_LEDGER_UNKNOWN_SCOPE)
    if len(problems) != 0:
        _add_blockers(blockers, problems)
        return None

    expected = apply_ledger_events(state_from_bundle(inputs.bundle), events)
    if not _is_ledger_applied(expected, events):
        _add_blocker(blockers, BLOCKER_LEDGER_APPLY)
        return None

    if apply:
        deleted, revoked_users, revoked_sessions = _collect_targets(events)
        is_applied = False
        try:
            inputs.data_target.apply_decisions(
                deleted_records=tuple(sorted(deleted)),
                revoked_users=tuple(sorted(revoked_users)),
                revoked_sessions=tuple(sorted(revoked_sessions)),
            )
            is_applied = True
        except ADAPTER_ERRORS:
            pass
        if not is_applied:
            _add_blocker(blockers, BLOCKER_TARGET_UNAVAILABLE)
            return None

    state = None
    try:
        state = inputs.data_target.read_state()
    except ADAPTER_ERRORS:
        pass
    if state is None:
        _add_blocker(blockers, BLOCKER_TARGET_UNAVAILABLE)
        return None
    # The order of the items is not part of the state.
    if not _is_same_state(state, expected):
        _add_blocker(blockers, BLOCKER_TARGET_STATE)
        return None
    return state


def _is_same_state(state: object, expected: RecoveredState) -> bool:
    """Tell whether a reported state equals the expected state.

    The items are sorted first, because a real data target does not promise
    the order of its rows.
    """
    if type(state) is not RecoveredState:
        return False
    if not _has_expected_shape(state):
        return False
    return _sorted_state(state) == _sorted_state(expected)


def _has_expected_shape(state: RecoveredState) -> bool:
    """Tell whether every part of a state has the expected types."""
    parts = (
        (state.records, StoredVersion),
        (state.history, StoredVersion),
        (state.accounts, RestoredAccount),
        (state.sessions, RestoredSession),
        (state.removed_records, ResourceCount),
        (state.removed_history, ResourceCount),
    )
    for items, item_type in parts:
        if type(items) is not tuple:
            return False
        for item in items:
            if type(item) is not item_type:
                return False
    return True


def _sorted_state(state: RecoveredState) -> RecoveredState:
    """Return the state with every part in a fixed order."""
    return RecoveredState(
        records=_sorted_versions(state.records),
        history=_sorted_versions(state.history),
        accounts=_sorted_by_number(state.accounts, "user_id"),
        sessions=_sorted_by_number(state.sessions, "session_id"),
        removed_records=_sorted_by_number(
            state.removed_records, "resource_id"
        ),
        removed_history=_sorted_by_number(
            state.removed_history, "resource_id"
        ),
    )


def _sorted_versions(
    versions: tuple[StoredVersion, ...],
) -> tuple[StoredVersion, ...]:
    """Sort stored versions by record and revision."""
    keyed = []
    position = 0
    for version in versions:
        keyed.append((record_key(version), version.revision, position))
        position = position + 1
    keyed.sort()

    result = []
    for item in keyed:
        result.append(versions[item[2]])
    return tuple(result)


def _sorted_by_number(items: tuple, attribute: str) -> tuple:
    """Sort items by one number attribute. Equal numbers keep their order."""
    keyed = []
    position = 0
    for item in items:
        keyed.append((getattr(item, attribute), position))
        position = position + 1
    keyed.sort()

    result = []
    for entry in keyed:
        result.append(items[entry[1]])
    return tuple(result)


def _is_ledger_applied(
    state: RecoveredState, events: tuple[LedgerEvent, ...]
) -> bool:
    """Tell whether every decision of the ledger holds in the state."""
    deleted, revoked_users, _revoked_sessions = _collect_targets(events)

    for version in state.records + state.history:
        if _is_deleted(version, deleted):
            return False
    for account in state.accounts:
        if account.is_active and account.user_id in revoked_users:
            return False
    for session in state.sessions:
        if session.is_active:
            return False

    # Applying the same events again must not change anything.
    return apply_ledger_events(state, events) == state


def _find_session_blockers(
    state: RecoveredState, blockers: list[str]
) -> None:
    """Block if any session of the target is active."""
    for session in state.sessions:
        if session.is_active:
            _add_blocker(blockers, BLOCKER_SESSION_ACTIVE)


def _find_integrity_blockers(
    inputs: RecoveryInputs, state: RecoveredState, blockers: list[str]
) -> None:
    """Open every value of the target state to prove that it can be read.

    The plaintext is never kept. The result of open_field is not stored, so it
    is discarded at once.
    """
    problems = []
    _find_provider_blockers(inputs, problems)
    if len(problems) != 0:
        _add_blockers(blockers, problems)
        return

    for version in state.records + state.history:
        try:
            open_field(
                inputs.key_provider,
                version.envelope,
                scope_id=version.location.scope_id,
                field=version.location.field,
                record_id=version.location.record_id,
                revision=version.revision,
            )
        except (
            EncryptedDataError,
            KeyUnavailableError,
            TypeError,
            ValueError,
        ):
            # One code names the problem, so there is no need to go on.
            _add_blocker(blockers, BLOCKER_ENVELOPE_UNREADABLE)
            return


def _find_reconcile_blockers(
    inputs: RecoveryInputs, state: RecoveredState, blockers: list[str]
) -> None:
    """Check that counts, history, revisions and sessions agree."""
    manifest = inputs.bundle.manifest

    expected_records = _expected_counts(
        manifest.record_counts, state.removed_records
    )
    expected_history = _expected_counts(
        manifest.history_counts, state.removed_history
    )
    if expected_records is None or expected_history is None:
        _add_blocker(blockers, BLOCKER_COUNT_MISMATCH)
    else:
        if _count_resources(state.records) != expected_records:
            _add_blocker(blockers, BLOCKER_COUNT_MISMATCH)
        if _count_resources(state.history) != expected_history:
            _add_blocker(blockers, BLOCKER_COUNT_MISMATCH)
    if len(state.accounts) != manifest.account_count:
        _add_blocker(blockers, BLOCKER_COUNT_MISMATCH)
    if len(state.sessions) != manifest.session_count:
        _add_blocker(blockers, BLOCKER_COUNT_MISMATCH)
    _find_session_blockers(state, blockers)

    current_revisions = {}
    for version in state.records:
        current_revisions[record_key(version)] = version.revision

    history_revisions = {}
    for version in state.history:
        key = record_key(version)
        if key not in current_revisions:
            _add_blocker(blockers, BLOCKER_HISTORY_ORPHAN)
            continue
        if key not in history_revisions:
            history_revisions[key] = []
        history_revisions[key].append(version.revision)

    # The older revisions of a record must be exactly 1 up to current - 1.
    for key in current_revisions:
        found = sorted(history_revisions.get(key, []))
        expected = list(range(1, current_revisions[key]))
        if found != expected:
            _add_blocker(blockers, BLOCKER_REVISION_GAP)


def _expected_counts(
    manifest_counts: tuple[ResourceCount, ...],
    removed_counts: tuple[ResourceCount, ...],
) -> dict[int, int] | None:
    """Return the manifest counts minus the removed ones.

    None means that the numbers cannot be right.
    """
    expected = _counts_to_dict(manifest_counts)
    removed = _counts_to_dict(removed_counts)
    if expected is None or removed is None:
        return None
    for resource_id in removed:
        remaining = expected.get(resource_id, 0) - removed[resource_id]
        if remaining < 0:
            return None
        expected[resource_id] = remaining
    result = {}
    for resource_id in expected:
        if expected[resource_id] != 0:
            result[resource_id] = expected[resource_id]
    return result


def _counts_to_dict(
    items: tuple[ResourceCount, ...],
) -> dict[int, int] | None:
    """Return the counts by resource id without zeros. None if one repeats."""
    result = {}
    seen = set()
    is_repeated = False
    for item in items:
        if item.resource_id in seen:
            is_repeated = True
        seen.add(item.resource_id)
        if item.count != 0:
            result[item.resource_id] = item.count
    if is_repeated:
        return None
    return result


def _dict_to_counts(counts: dict[int, int]) -> tuple[ResourceCount, ...]:
    """Return the counts as a tuple that is sorted by resource id."""
    items = []
    for resource_id in sorted(counts.keys()):
        items.append(
            ResourceCount(resource_id=resource_id, count=counts[resource_id])
        )
    return tuple(items)


def _add_count(counts: dict[int, int], resource_id: int) -> None:
    """Count one more item of a resource."""
    counts[resource_id] = counts.get(resource_id, 0) + 1


def _count_resources(versions: tuple[StoredVersion, ...]) -> dict[int, int]:
    """Count stored versions by the resource id of their field."""
    counts = {}
    for version in versions:
        _add_count(counts, version.location.field[1])
    return counts


def _collect_targets(
    events: tuple[LedgerEvent, ...],
) -> tuple[set, set, set]:
    """Return the deleted records, revoked users and revoked sessions."""
    if type(events) is not tuple:
        raise TypeError(EVENTS_TYPE_ERROR)

    deleted = set()
    revoked_users = set()
    revoked_sessions = set()
    for event in events:
        if type(event) is not LedgerEvent:
            raise TypeError(EVENTS_TYPE_ERROR)
        if event.event_type == EVENT_PERSONAL_DATA_DELETED:
            deleted.add((event.scope_id, event.resource_id, event.record_id))
        elif event.event_type == EVENT_ACCOUNT_ACCESS_REVOKED:
            revoked_users.add(event.user_id)
        elif event.event_type == EVENT_SESSION_REVOKED:
            revoked_sessions.add(event.session_id)
    return (deleted, revoked_users, revoked_sessions)


def _is_deleted(version: StoredVersion, deleted: set) -> bool:
    """Tell whether the ledger deleted the record of a stored version."""
    location = version.location
    key = (location.scope_id, location.field[1], location.record_id)
    return key in deleted
