"""The durable progress record of a disaster recovery (SEC-12).

A recovery runs as separate short steps, for example in serverless functions
that keep nothing in memory. The checkpoint is the only state that connects the
steps. It records which steps are done and what they were done for.

A checkpoint binds one restore to the backup set, the key registry, the
verified ledger and the target endpoint. If anything that is bound changes
before the restore is finished, the restore is rejected and the operator must
start a new one with a new restore_id.

A checkpoint only records progress. It never replaces a security check. The
final approval checks everything again from scratch.

CheckpointStore is the contract of a later durable store, for example a
conditional write in DynamoDB or in Aurora DSQL. Neither is used here. No
schema and no AWS code is part of this module. InMemoryCheckpointStore is only
for development and tests. It loses everything when the process ends, so it
must never be used to recover real data.
"""

import hmac
import threading
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from carelog.security.aad import MAX_NUMBER
from carelog.security.recovery_ledger import DIGEST_BYTE_LENGTH
from carelog.security.recovery_ledger import is_utc_datetime

STEP_ISOLATE = "isolate-traffic"
STEP_VALIDATE = "validate-inputs"
STEP_KEYS = "check-key-availability"
STEP_LEDGER = "reapply-ledger"
STEP_INTEGRITY = "verify-envelopes"
STEP_RECONCILE = "reconcile"
STEP_APPROVE = "approve-traffic"
STEP_OPEN_TRAFFIC = "open-traffic"
# The steps always run in this order. Approval only records that every check
# passed. Only the last step lets traffic in.
STEP_ORDER = (
    STEP_ISOLATE,
    STEP_VALIDATE,
    STEP_KEYS,
    STEP_LEDGER,
    STEP_INTEGRITY,
    STEP_RECONCILE,
    STEP_APPROVE,
    STEP_OPEN_TRAFFIC,
)

BLOCKER_CHECKPOINT_BINDING = "checkpoint-binding-mismatch"

MAX_IDENTIFIER_LENGTH = 128
IDENTIFIER_CHARACTERS = "abcdefghijklmnopqrstuvwxyz0123456789-_"

IDENTIFIER_TYPE_ERROR = "identifier must be str"
IDENTIFIER_VALUE_ERROR = "invalid identifier"
CHECKPOINT_TYPE_ERROR = "checkpoint has a value of the wrong type"
CHECKPOINT_VALUE_ERROR = "checkpoint has an unacceptable value"
STORE_ARGUMENT_ERROR = "invalid checkpoint store argument"
STORE_GENERATION_ERROR = "checkpoint generation must follow the expected one"


@dataclass(frozen=True, kw_only=True)
class RecoveryCheckpoint:
    """The progress of one restore and what it is bound to.

    ledger_version and ledger_head_digest are None until the step that
    validates the inputs is done. After that both are set.
    completed_steps is always the start of STEP_ORDER. generation is 1 for the
    first checkpoint and grows by one with every change. last_step_at is the
    time of the last step. The next step must not run at an earlier time.
    isolated_at is the time of the first step, which isolated the traffic. It
    is carried forward unchanged. The ledger must be attested up to this time
    or later, so that an older genuine attestation cannot be replayed.
    """

    restore_id: str
    backup_set_digest: bytes
    registry_digest: bytes
    ledger_version: int | None
    ledger_head_digest: bytes | None
    endpoint_id: str
    completed_steps: tuple[str, ...]
    generation: int
    last_step_at: datetime
    isolated_at: datetime

    def __post_init__(self) -> None:
        self.check_values()

    def check_values(self) -> None:
        """Raise TypeError or ValueError unless every value is acceptable."""
        check_identifier(self.restore_id)
        check_identifier(self.endpoint_id)
        _check_digest(self.backup_set_digest)
        _check_digest(self.registry_digest)

        if type(self.generation) is not int:
            raise TypeError(CHECKPOINT_TYPE_ERROR)
        if self.generation < 1 or self.generation > MAX_NUMBER:
            raise ValueError(CHECKPOINT_VALUE_ERROR)

        if not is_utc_datetime(self.last_step_at):
            raise TypeError(CHECKPOINT_TYPE_ERROR)
        if not is_utc_datetime(self.isolated_at):
            raise TypeError(CHECKPOINT_TYPE_ERROR)
        if self.isolated_at > self.last_step_at:
            raise ValueError(CHECKPOINT_VALUE_ERROR)

        self._check_steps()
        self._check_ledger_binding()

    def _check_steps(self) -> None:
        if type(self.completed_steps) is not tuple:
            raise TypeError(CHECKPOINT_TYPE_ERROR)
        if len(self.completed_steps) > len(STEP_ORDER):
            raise ValueError(CHECKPOINT_VALUE_ERROR)
        position = 0
        for step in self.completed_steps:
            if type(step) is not str:
                raise TypeError(CHECKPOINT_TYPE_ERROR)
            if step != STEP_ORDER[position]:
                raise ValueError(CHECKPOINT_VALUE_ERROR)
            position = position + 1

    def _check_ledger_binding(self) -> None:
        is_validated = STEP_VALIDATE in self.completed_steps
        if not is_validated:
            if self.ledger_version is not None:
                raise ValueError(CHECKPOINT_VALUE_ERROR)
            if self.ledger_head_digest is not None:
                raise ValueError(CHECKPOINT_VALUE_ERROR)
            return

        if type(self.ledger_version) is not int:
            raise TypeError(CHECKPOINT_TYPE_ERROR)
        if self.ledger_version < 0 or self.ledger_version > MAX_NUMBER:
            raise ValueError(CHECKPOINT_VALUE_ERROR)
        _check_digest(self.ledger_head_digest)


class CheckpointStore(Protocol):
    """What a later durable checkpoint store must offer."""

    def read_checkpoint(self, restore_id: str) -> RecoveryCheckpoint | None:
        """Return the committed checkpoint, or None if there is none."""

    def compare_and_set(
        self,
        restore_id: str,
        *,
        expected_generation: int,
        checkpoint: RecoveryCheckpoint,
    ) -> bool:
        """Write the checkpoint only if the stored generation matches.

        expected_generation is 0 when no checkpoint may exist yet. The
        comparison and the write must be one atomic conditional write. A
        conflict returns False and writes nothing. If the outcome is unknown,
        the error is raised.
        """


class InMemoryCheckpointStore:
    """A checkpoint store in process memory, for development and tests only.

    It forgets everything when the process ends, so it gives no durability.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._checkpoints = {}

    def read_checkpoint(self, restore_id: str) -> RecoveryCheckpoint | None:
        """Return the stored checkpoint, or None."""
        check_identifier(restore_id)
        with self._lock:
            return self._checkpoints.get(restore_id)

    def compare_and_set(
        self,
        restore_id: str,
        *,
        expected_generation: int,
        checkpoint: RecoveryCheckpoint,
    ) -> bool:
        """Store the checkpoint if the stored generation is as expected."""
        check_identifier(restore_id)
        if type(expected_generation) is not int or expected_generation < 0:
            raise ValueError(STORE_ARGUMENT_ERROR)
        if type(checkpoint) is not RecoveryCheckpoint:
            raise TypeError(STORE_ARGUMENT_ERROR)
        checkpoint.check_values()
        if checkpoint.restore_id != restore_id:
            raise ValueError(STORE_ARGUMENT_ERROR)
        if checkpoint.generation != expected_generation + 1:
            raise ValueError(STORE_GENERATION_ERROR)

        with self._lock:
            current = self._checkpoints.get(restore_id)
            current_generation = 0
            if current is not None:
                current_generation = current.generation
            if current_generation != expected_generation:
                return False
            self._checkpoints[restore_id] = checkpoint
            return True


def check_identifier(value: str) -> None:
    """Raise an error unless the value is a short opaque identifier."""
    if type(value) is not str:
        raise TypeError(IDENTIFIER_TYPE_ERROR)
    if len(value) == 0 or len(value) > MAX_IDENTIFIER_LENGTH:
        raise ValueError(IDENTIFIER_VALUE_ERROR)
    for character in value:
        if character not in IDENTIFIER_CHARACTERS:
            raise ValueError(IDENTIFIER_VALUE_ERROR)


def next_pending_step(checkpoint: RecoveryCheckpoint | None) -> str | None:
    """Return the next step to run, or None if every step is done."""
    if checkpoint is None:
        return STEP_ORDER[0]
    done_count = len(checkpoint.completed_steps)
    if done_count >= len(STEP_ORDER):
        return None
    return STEP_ORDER[done_count]


def is_bound_to(
    checkpoint: RecoveryCheckpoint,
    *,
    backup_set_digest: bytes,
    registry_digest: bytes,
    endpoint_id: str,
) -> bool:
    """Tell whether a checkpoint belongs to exactly these inputs.

    The ledger binding is checked separately, because the ledger is read again
    by every step that needs it.
    """
    if type(checkpoint) is not RecoveryCheckpoint:
        raise TypeError(CHECKPOINT_TYPE_ERROR)
    checkpoint.check_values()

    is_bound = True
    if not hmac.compare_digest(
        checkpoint.backup_set_digest, backup_set_digest
    ):
        is_bound = False
    if not hmac.compare_digest(checkpoint.registry_digest, registry_digest):
        is_bound = False
    if checkpoint.endpoint_id != endpoint_id:
        is_bound = False
    return is_bound


def _check_digest(value: bytes) -> None:
    """Raise an error unless the value is a SHA-256 digest."""
    if type(value) is not bytes:
        raise TypeError(CHECKPOINT_TYPE_ERROR)
    if len(value) != DIGEST_BYTE_LENGTH:
        raise ValueError(CHECKPOINT_VALUE_ERROR)
