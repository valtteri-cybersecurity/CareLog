"""The restored backup material and its canonical digests (SEC-12).

A RecoveryBundle is what a restored backup contains and what disaster recovery
needs to check: the encrypted records, their older versions, the accounts and
sessions and the counts that the backup should have. Trusted operator code
builds it. Nothing in it comes from a request.

The bundle cannot vouch for itself. The backup custodian attests its digest in
a BackupAttestation that is kept outside the bundle. The tag covers the
environment, the backup id, the restore point and the bundle digest. A
BackupAttestationVerifier with its own key material checks the tag.

The bundle holds only encrypted envelopes, opaque numbers and role names. It
holds no plaintext and no personal data. Its repr cannot show wrapped keys or
encrypted bytes, because the envelope classes keep them out of it.

The digests below use a fixed canonical encoding. Every number has a fixed
width and every text or byte value has a length prefix, so two different
inputs cannot produce the same bytes. Collections are sorted by the digests of
their items, so the order in which a backup lists them does not matter.

The registry digest includes every field of every key entry, also the backend
reference. The reference only goes into the hash and is never shown or logged.
"""

import hashlib
import struct
from dataclasses import dataclass
from dataclasses import field
from datetime import datetime
from typing import Any
from typing import Protocol

from carelog.security.aad import MAX_NUMBER
from carelog.security.aad import SCOPE_ID_BYTE_LENGTH
from carelog.security.envelope import EncryptedEnvelope
from carelog.security.key_registry import APPROVED_ENVIRONMENTS
from carelog.security.key_registry import KeyRegistry
from carelog.security.key_registry import check_key_registry
from carelog.security.recovery_checkpoint import check_identifier
from carelog.security.recovery_ledger import DIGEST_BYTE_LENGTH
from carelog.security.recovery_ledger import is_utc_datetime
from carelog.security.recovery_ledger import environment_code
from carelog.security.recovery_ledger import microseconds_since_epoch

BUNDLE_DIGEST_TAG = b"carelog-recovery-bundle-v1"
REGISTRY_DIGEST_TAG = b"carelog-recovery-registry-v1"
BACKUP_ATTESTATION_TAG = b"carelog-recovery-backup-attestation-v1"

MAX_FIELD_PART = 65535
FIELD_PART_COUNT = 3

BUNDLE_TYPE_ERROR = "recovery bundle has a value of the wrong type"
BUNDLE_VALUE_ERROR = "recovery bundle has an unacceptable value"
REGISTRY_ARGUMENT_ERROR = "registry must be KeyRegistry"
ATTESTATION_TYPE_ERROR = "attestation must be BackupAttestation"


@dataclass(frozen=True, kw_only=True, order=True)
class ScopeBinding:
    """The crypto scope of one organization. Both values are opaque."""

    organization_id: int
    scope_id: bytes

    def __post_init__(self) -> None:
        _check_number(self.organization_id, 1)
        _check_scope_id(self.scope_id)


@dataclass(frozen=True, kw_only=True)
class StoredLocation:
    """Where one stored value belongs: scope, field and record.

    All values are trusted server state, the same ones that go into the AAD.
    """

    scope_id: bytes
    field: tuple[int, int, int]
    record_id: int

    def __post_init__(self) -> None:
        _check_scope_id(self.scope_id)
        if type(self.field) is not tuple:
            raise TypeError(BUNDLE_TYPE_ERROR)
        if len(self.field) != FIELD_PART_COUNT:
            raise ValueError(BUNDLE_VALUE_ERROR)
        for part in self.field:
            _check_number(part, 0, maximum=MAX_FIELD_PART)
        _check_number(self.record_id, 1)


@dataclass(frozen=True, kw_only=True)
class StoredVersion:
    """One stored encrypted value at one revision of one record.

    The same class describes the current version of a record and every older
    version in its history.
    """

    location: StoredLocation
    revision: int
    envelope: EncryptedEnvelope

    def __post_init__(self) -> None:
        if type(self.location) is not StoredLocation:
            raise TypeError(BUNDLE_TYPE_ERROR)
        _check_number(self.revision, 1)
        if type(self.envelope) is not EncryptedEnvelope:
            raise TypeError(BUNDLE_TYPE_ERROR)


@dataclass(frozen=True, kw_only=True)
class RestoredAccount:
    """The state of one account in the restored data."""

    user_id: int
    is_active: bool
    role: str

    def __post_init__(self) -> None:
        _check_number(self.user_id, 1)
        if type(self.is_active) is not bool:
            raise TypeError(BUNDLE_TYPE_ERROR)
        check_identifier(self.role)


@dataclass(frozen=True, kw_only=True)
class RestoredSession:
    """The state of one session in the restored data."""

    session_id: int
    user_id: int
    is_active: bool

    def __post_init__(self) -> None:
        _check_number(self.session_id, 1)
        _check_number(self.user_id, 1)
        if type(self.is_active) is not bool:
            raise TypeError(BUNDLE_TYPE_ERROR)


@dataclass(frozen=True, kw_only=True)
class ResourceCount:
    """A number of stored versions of one resource id."""

    resource_id: int
    count: int

    def __post_init__(self) -> None:
        _check_number(self.resource_id, 0, maximum=MAX_FIELD_PART)
        _check_number(self.count, 0)


@dataclass(frozen=True, kw_only=True)
class RecoveryManifest:
    """The counts that the backup should contain.

    The counts are part of the bundle digest, so the attestation of the backup
    custodian covers them too.
    """

    record_counts: tuple[ResourceCount, ...]
    history_counts: tuple[ResourceCount, ...]
    account_count: int
    session_count: int

    def __post_init__(self) -> None:
        _check_items(self.record_counts, ResourceCount)
        _check_items(self.history_counts, ResourceCount)
        _check_number(self.account_count, 0)
        _check_number(self.session_count, 0)


@dataclass(frozen=True, kw_only=True)
class BackupAttestation:
    """What the backup custodian says about one backup.

    It must be kept outside the backup and protected separately from it. The
    tag authenticates the other values.
    """

    environment: str
    backup_id: str
    restore_point: datetime
    bundle_digest: bytes
    tag: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if type(self.environment) is not str:
            raise TypeError(BUNDLE_TYPE_ERROR)
        if self.environment not in APPROVED_ENVIRONMENTS:
            raise ValueError(BUNDLE_VALUE_ERROR)
        check_identifier(self.backup_id)
        if not is_utc_datetime(self.restore_point):
            raise TypeError(BUNDLE_TYPE_ERROR)
        _check_digest(self.bundle_digest)
        if type(self.tag) is not bytes:
            raise TypeError(BUNDLE_TYPE_ERROR)


class BackupAttestationVerifier(Protocol):
    """Checks the tag of a backup attestation, with its own key material."""

    def verify(self, message: bytes, tag: bytes) -> bool:
        """Return True only if the tag is valid for exactly this message."""


@dataclass(frozen=True, kw_only=True)
class RecoveryBundle:
    """The restored backup material of one environment."""

    source_environment: str
    backup_id: str
    restore_point: datetime
    scope_bindings: tuple[ScopeBinding, ...]
    records: tuple[StoredVersion, ...]
    history: tuple[StoredVersion, ...]
    accounts: tuple[RestoredAccount, ...]
    sessions: tuple[RestoredSession, ...]
    manifest: RecoveryManifest

    def __post_init__(self) -> None:
        if type(self.source_environment) is not str:
            raise TypeError(BUNDLE_TYPE_ERROR)
        if self.source_environment not in APPROVED_ENVIRONMENTS:
            raise ValueError(BUNDLE_VALUE_ERROR)
        check_identifier(self.backup_id)
        if not is_utc_datetime(self.restore_point):
            raise TypeError(BUNDLE_TYPE_ERROR)
        _check_items(self.scope_bindings, ScopeBinding)
        _check_items(self.records, StoredVersion)
        _check_items(self.history, StoredVersion)
        _check_items(self.accounts, RestoredAccount)
        _check_items(self.sessions, RestoredSession)
        if type(self.manifest) is not RecoveryManifest:
            raise TypeError(BUNDLE_TYPE_ERROR)


def compute_bundle_digest(bundle: RecoveryBundle) -> bytes:
    """Return the digest of everything in a bundle, with the expected counts.

    Any change of an envelope, a location, a revision, an account, a session,
    a scope binding or an expected count changes the digest.
    """
    if type(bundle) is not RecoveryBundle:
        raise TypeError(BUNDLE_TYPE_ERROR)

    hasher = hashlib.sha256()
    _add_bytes(hasher, BUNDLE_DIGEST_TAG)
    _add_text(hasher, bundle.source_environment)
    _add_text(hasher, bundle.backup_id)
    _add_int(hasher, microseconds_since_epoch(bundle.restore_point))

    bindings = []
    for binding in bundle.scope_bindings:
        bindings.append(_binding_digest(binding))
    _add_collection(hasher, bindings)

    records = []
    for version in bundle.records:
        records.append(_version_digest(version))
    _add_collection(hasher, records)

    history = []
    for version in bundle.history:
        history.append(_version_digest(version))
    _add_collection(hasher, history)

    accounts = []
    for account in bundle.accounts:
        accounts.append(_account_digest(account))
    _add_collection(hasher, accounts)

    sessions = []
    for session in bundle.sessions:
        sessions.append(_session_digest(session))
    _add_collection(hasher, sessions)

    manifest = bundle.manifest
    record_counts = []
    for item in manifest.record_counts:
        record_counts.append(_count_digest(item))
    _add_collection(hasher, record_counts)

    history_counts = []
    for item in manifest.history_counts:
        history_counts.append(_count_digest(item))
    _add_collection(hasher, history_counts)

    _add_int(hasher, manifest.account_count)
    _add_int(hasher, manifest.session_count)
    return hasher.digest()


def encode_backup_attestation(attestation: BackupAttestation) -> bytes:
    """Return the message that the tag of a backup attestation must cover."""
    if type(attestation) is not BackupAttestation:
        raise TypeError(ATTESTATION_TYPE_ERROR)
    backup_id = attestation.backup_id.encode("ascii")
    return (
        BACKUP_ATTESTATION_TAG
        + struct.pack(
            ">BH",
            environment_code(attestation.environment),
            len(backup_id),
        )
        + backup_id
        + struct.pack(
            ">q32s",
            microseconds_since_epoch(attestation.restore_point),
            attestation.bundle_digest,
        )
    )


def compute_registry_digest(registry: KeyRegistry) -> bytes:
    """Return the digest of the environment and every entry of a registry."""
    if type(registry) is not KeyRegistry:
        raise TypeError(REGISTRY_ARGUMENT_ERROR)
    check_key_registry(registry)

    hasher = hashlib.sha256()
    _add_bytes(hasher, REGISTRY_DIGEST_TAG)
    _add_text(hasher, registry.environment)

    entries = []
    for entry in registry.entries:
        entry_hasher = hashlib.sha256()
        _add_text(entry_hasher, entry.provider_id)
        _add_text(entry_hasher, entry.kek_id)
        _add_int(entry_hasher, entry.kek_version)
        _add_text(entry_hasher, entry.key_purpose)
        _add_text(entry_hasher, entry.backend_reference)
        _add_text(entry_hasher, entry.context_profile)
        _add_text(entry_hasher, entry.key_state)
        _add_text(entry_hasher, entry.owner_role)
        _add_text(entry_hasher, entry.backup_dependency)
        entries.append(entry_hasher.digest())
    _add_collection(hasher, entries)
    return hasher.digest()


def record_key(
    version: StoredVersion,
) -> tuple[bytes, tuple[int, int, int], int]:
    """Return what identifies the record that a stored version belongs to."""
    location = version.location
    return (location.scope_id, location.field, location.record_id)


def _check_number(
    value: int, minimum: int, *, maximum: int = MAX_NUMBER
) -> None:
    """Raise an error unless the value is an int in the allowed range."""
    if type(value) is not int:
        raise TypeError(BUNDLE_TYPE_ERROR)
    if value < minimum or value > maximum:
        raise ValueError(BUNDLE_VALUE_ERROR)


def _check_scope_id(scope_id: bytes) -> None:
    """Raise an error unless the value is a usable scope id."""
    if type(scope_id) is not bytes:
        raise TypeError(BUNDLE_TYPE_ERROR)
    if len(scope_id) != SCOPE_ID_BYTE_LENGTH:
        raise ValueError(BUNDLE_VALUE_ERROR)
    if scope_id == bytes(SCOPE_ID_BYTE_LENGTH):
        raise ValueError(BUNDLE_VALUE_ERROR)


def _check_digest(value: bytes) -> None:
    """Raise an error unless the value is a SHA-256 digest."""
    if type(value) is not bytes:
        raise TypeError(BUNDLE_TYPE_ERROR)
    if len(value) != DIGEST_BYTE_LENGTH:
        raise ValueError(BUNDLE_VALUE_ERROR)


def _check_items(value: tuple, item_type: type) -> None:
    """Raise an error unless the value is a tuple of exactly one type."""
    if type(value) is not tuple:
        raise TypeError(BUNDLE_TYPE_ERROR)
    for item in value:
        if type(item) is not item_type:
            raise TypeError(BUNDLE_TYPE_ERROR)


def _add_int(hasher: Any, value: int) -> None:
    """Add a number with a fixed width of 8 bytes."""
    hasher.update(value.to_bytes(8, "big", signed=True))


def _add_bytes(hasher: Any, value: bytes) -> None:
    """Add bytes with a length prefix of 8 bytes."""
    _add_int(hasher, len(value))
    hasher.update(value)


def _add_text(hasher: Any, value: str) -> None:
    """Add text as length prefixed UTF-8."""
    _add_bytes(hasher, value.encode("utf-8"))


def _add_collection(hasher: Any, item_digests: list[bytes]) -> None:
    """Add the digests of items in a sorted order, with their count."""
    item_digests.sort()
    _add_int(hasher, len(item_digests))
    for item_digest in item_digests:
        hasher.update(item_digest)


def _binding_digest(binding: ScopeBinding) -> bytes:
    hasher = hashlib.sha256()
    _add_int(hasher, binding.organization_id)
    _add_bytes(hasher, binding.scope_id)
    return hasher.digest()


def _version_digest(version: StoredVersion) -> bytes:
    hasher = hashlib.sha256()
    location = version.location
    _add_bytes(hasher, location.scope_id)
    for part in location.field:
        _add_int(hasher, part)
    _add_int(hasher, location.record_id)
    _add_int(hasher, version.revision)

    envelope = version.envelope
    _add_int(hasher, envelope.aad_version)
    _add_bytes(hasher, envelope.dek_id)
    _add_text(hasher, envelope.wrapped.provider_id)
    _add_text(hasher, envelope.wrapped.kek_id)
    _add_int(hasher, envelope.wrapped.kek_version)
    _add_bytes(hasher, envelope.wrapped.wrapped_key)
    _add_bytes(hasher, envelope.payload)
    return hasher.digest()


def _account_digest(account: RestoredAccount) -> bytes:
    hasher = hashlib.sha256()
    _add_int(hasher, account.user_id)
    _add_int(hasher, int(account.is_active))
    _add_text(hasher, account.role)
    return hasher.digest()


def _session_digest(session: RestoredSession) -> bytes:
    hasher = hashlib.sha256()
    _add_int(hasher, session.session_id)
    _add_int(hasher, session.user_id)
    _add_int(hasher, int(session.is_active))
    return hasher.digest()


def _count_digest(item: ResourceCount) -> bytes:
    hasher = hashlib.sha256()
    _add_int(hasher, item.resource_id)
    _add_int(hasher, item.count)
    return hasher.digest()
