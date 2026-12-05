"""The KEK rewrap protocol of stored envelopes (SEC-11).

Three different operations must not be mixed up:

    KEK rewrap     this module. New wrapper, same data key, dek_id, payload and
                   logical revision.
    DEK reseal     envelope_reseal.py. New data key, nonce, payload and dek_id,
                   same logical revision.
    AWS automatic  nothing to do here, see key_lifecycle.py.
    rotation

A move to another provider is not a rewrap and is not supported.

One call handles one stored value in these steps:

    1. read the stored envelope and compare it with the task
    2. ask maintenance for a new wrapper, without any plaintext key
    3. let the independent verifier prove that the new envelope can be read
    4. replace the old wrapper with compare-and-swap on the envelope generation
       and the old wrapper

The old wrapper stays stored and in use until step 4, so a failure or an
interruption at any earlier point changes nothing. The call may be delivered
again at any time. No lock, no memory between calls and no long running worker
is needed. This is optimistic concurrency, which also fits the later Aurora
DSQL store, where a conflicting transaction fails at commit.

There is no production schema yet. EnvelopeStore is the contract that a later
repository must keep.
"""

import dataclasses
from dataclasses import dataclass
from typing import Protocol

from carelog.security.envelope import EncryptedEnvelope
from carelog.security.errors import KeyUnavailableError
from carelog.security.key_maintenance import MaintenanceKeyProvider
from carelog.security.key_maintenance import rewrap_checked_data_key
from carelog.security.key_maintenance import replace_checked_data_key
from carelog.security.key_management import KeyContext
from carelog.security.key_management import WrappedDataKey
from carelog.security.key_management import check_kek_id
from carelog.security.key_management import check_kek_version
from carelog.security.key_management import check_wrapped_data_key
from carelog.security.key_management import key_purpose_for_id

OUTCOME_COMMITTED = "committed"
OUTCOME_ALREADY_APPLIED = "already-applied"
OUTCOME_CONFLICT = "conflict"

MIN_GENERATION = 1

LOCATION_TYPE_ERROR = "location must be FieldLocation"
TASK_TYPE_ERROR = "invalid task value type"
TASK_VALUE_ERROR = "invalid task value"
STORED_VALUE_ERROR = "stored envelope record was rejected"
STORE_ANSWER_ERROR = "store did not tell the outcome of the write"
DESTINATION_ERROR = "rewrap did not reach the requested key"
VERIFICATION_ERROR = "new envelope was not verified"


@dataclass(frozen=True, kw_only=True)
class FieldLocation:
    """Where one stored value belongs. All values are trusted server state."""

    scope_id: bytes
    field: tuple[int, int, int]
    record_id: int


@dataclass(frozen=True, kw_only=True)
class StoredEnvelope:
    """One stored envelope with its generation and logical revision.

    The generation counts every change of the stored envelope columns, whether
    technical or made by a user. The revision counts only changes of the
    content.
    """

    generation: int
    revision: int
    envelope: EncryptedEnvelope


class EnvelopeStore(Protocol):
    """What a later repository must offer for technical key operations."""

    def read_envelope(self, location: FieldLocation) -> StoredEnvelope | None:
        """Return the current committed value, or None if there is none."""

    def replace_envelope(
        self,
        location: FieldLocation,
        *,
        expected_generation: int,
        expected_wrapped: WrappedDataKey,
        new_envelope: EncryptedEnvelope,
    ) -> bool:
        """Replace the envelope if generation and old wrapper still match.

        The comparison and the write must be one atomic operation. On success
        the generation grows by one and True is returned. A changed row or a
        write conflict returns False and writes nothing. If the outcome is
        unknown, the error is raised.

        Only the envelope columns and the generation may change. The revision,
        the author, the timestamps of user edits and the edit history must stay
        as they are, because a technical key operation is not a user edit.
        """


class Verifier(Protocol):
    """The independent check of a new envelope, see envelope_verifier.py."""

    def verify_envelope(
        self,
        envelope: EncryptedEnvelope,
        *,
        scope_id: bytes,
        field: tuple[int, int, int],
        record_id: int,
        revision: int,
    ) -> bool:
        """Return True only if the envelope can be read."""


@dataclass(frozen=True, kw_only=True)
class RewrapTask:
    """The request to rewrap one stored value, made from trusted state.

    The task may be delivered again. It holds no plaintext, but it does hold the
    old wrapped key. A queue that keeps tasks therefore keeps old wrappers,
    which a reference inventory must count before a key is destroyed.
    """

    location: FieldLocation
    revision: int
    expected_generation: int
    expected_wrapped: WrappedDataKey
    destination_kek_id: str
    destination_kek_version: int

    def __post_init__(self) -> None:
        check_location(self.location)
        check_positive_number(self.revision)
        check_positive_number(self.expected_generation)
        check_wrapped_data_key(self.expected_wrapped)
        check_kek_id(self.destination_kek_id)
        check_kek_version(self.destination_kek_version)


def rewrap_stored_envelope(
    store: EnvelopeStore,
    maintenance: MaintenanceKeyProvider,
    verifier: Verifier,
    task: RewrapTask,
) -> str:
    """Rewrap one stored value and return the outcome.

    "committed"        the new wrapper replaced the old one
    "already-applied"  the value is already on the destination key
    "conflict"         the value changed; nothing was written, and the caller
                       must make a new task from the current state

    A provider, verifier or store error is passed on. Nothing was committed,
    unless the store itself could not tell the outcome of its write.
    """
    if type(task) is not RewrapTask:
        raise TypeError(TASK_TYPE_ERROR)
    location = task.location

    stored = read_checked_envelope(store, location)
    if stored is None:
        return OUTCOME_CONFLICT
    if stored.revision != task.revision:
        return OUTCOME_CONFLICT
    if not _matches_task(stored, task):
        # A repeated delivery finds the result of its earlier commit.
        is_next = stored.generation == task.expected_generation + 1
        if is_next and _is_on_destination(stored.envelope.wrapped, task):
            return OUTCOME_ALREADY_APPLIED
        return OUTCOME_CONFLICT
    if _is_on_destination(task.expected_wrapped, task):
        return OUTCOME_ALREADY_APPLIED

    candidate = _build_candidate(maintenance, stored.envelope, task)
    require_verified(verifier, candidate, location, task.revision)

    return commit_envelope(
        store,
        location,
        expected_generation=task.expected_generation,
        expected_wrapped=task.expected_wrapped,
        new_envelope=candidate,
    )


def read_checked_envelope(
    store: EnvelopeStore, location: FieldLocation
) -> StoredEnvelope | None:
    """Read a stored value and check the form of the answer."""
    stored = store.read_envelope(location)
    if stored is None:
        return None
    if type(stored) is not StoredEnvelope:
        raise KeyUnavailableError(STORED_VALUE_ERROR)
    if type(stored.envelope) is not EncryptedEnvelope:
        raise KeyUnavailableError(STORED_VALUE_ERROR)
    return stored


def require_verified(
    verifier: Verifier,
    candidate: EncryptedEnvelope,
    location: FieldLocation,
    revision: int,
) -> None:
    """Raise unless the independent verifier accepts the new envelope."""
    result = verifier.verify_envelope(
        candidate,
        scope_id=location.scope_id,
        field=location.field,
        record_id=location.record_id,
        revision=revision,
    )
    # Only an explicit True counts. Anything else keeps the old envelope.
    if result is not True:
        raise KeyUnavailableError(VERIFICATION_ERROR)


def commit_envelope(
    store: EnvelopeStore,
    location: FieldLocation,
    *,
    expected_generation: int,
    expected_wrapped: WrappedDataKey,
    new_envelope: EncryptedEnvelope,
) -> str:
    """Replace a verified envelope with compare-and-swap."""
    swapped = store.replace_envelope(
        location,
        expected_generation=expected_generation,
        expected_wrapped=expected_wrapped,
        new_envelope=new_envelope,
    )
    # Another type, such as a row count, could hide a successful write.
    if type(swapped) is not bool:
        raise KeyUnavailableError(STORE_ANSWER_ERROR)
    if not swapped:
        return OUTCOME_CONFLICT
    return OUTCOME_COMMITTED


def check_location(location: FieldLocation) -> None:
    """Raise TypeError unless the value is exactly a FieldLocation."""
    if type(location) is not FieldLocation:
        raise TypeError(LOCATION_TYPE_ERROR)


def check_positive_number(value: int) -> None:
    """Raise an error unless the value is a positive generation or revision."""
    if type(value) is not int:
        raise TypeError(TASK_TYPE_ERROR)
    if value < MIN_GENERATION:
        raise ValueError(TASK_VALUE_ERROR)


def _matches_task(stored: StoredEnvelope, task: RewrapTask) -> bool:
    """Tell whether the stored value is still the one the task was made for."""
    if stored.generation != task.expected_generation:
        return False
    return stored.envelope.wrapped == task.expected_wrapped


def _is_on_destination(wrapped: WrappedDataKey, task: RewrapTask) -> bool:
    """Tell whether a wrapper already uses the destination key of a task."""
    if wrapped.provider_id != task.expected_wrapped.provider_id:
        return False
    if wrapped.kek_id != task.destination_kek_id:
        return False
    return wrapped.kek_version == task.destination_kek_version


def _build_candidate(
    maintenance: MaintenanceKeyProvider,
    envelope: EncryptedEnvelope,
    task: RewrapTask,
) -> EncryptedEnvelope:
    """Return the envelope with a new wrapper and everything else unchanged."""
    purpose_id = task.location.field[0]
    context = KeyContext(
        scope_id=task.location.scope_id,
        key_purpose=key_purpose_for_id(purpose_id),
    )

    if task.destination_kek_id == task.expected_wrapped.kek_id:
        wrapped = rewrap_checked_data_key(
            maintenance, envelope.wrapped, context=context
        )
    else:
        wrapped = replace_checked_data_key(
            maintenance,
            envelope.wrapped,
            context=context,
            destination_kek_id=task.destination_kek_id,
            destination_kek_version=task.destination_kek_version,
        )
    if not _is_on_destination(wrapped, task):
        raise KeyUnavailableError(DESTINATION_ERROR)

    return dataclasses.replace(envelope, wrapped=wrapped)
