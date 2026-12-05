"""The key policy of the capabilities outside the running application (SEC-08).

It covers key maintenance, key administration and the later reseal capability.
Only maintenance and administration code may import this module. The running
application uses the runtime policy in key_registry.py.

This is a testable model of the intended IAM permissions. It enforces nothing in
AWS or in any other key service, and it performs no key operation. Real IAM and
key policies must be written and tested separately. Real policies for editing,
disabling and deleting keys also need separate dual control and alarms, which
are not modelled here.

    maintenance           may re-encrypt from and to explicitly approved keys.
                          It may not create or decrypt data keys.
    key administration    may manage the keys of the registry. It may not use
                          them for any cryptographic operation.
    reseal                a later, temporary capability that needs its own
                          authorization. It is granted nothing now.

A rewrap needs more than permission for both keys. The pair must have the same
provider, purpose and context profile, and it must either move to a newer epoch
of the same kek_id or be a registry approved key replacement. A quarantined key
can be a source only if it is listed separately. Real IAM and key policies must
enforce the same.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import NoReturn

from carelog.security.errors import KeyUnavailableError
from carelog.security.key_lifecycle import KEY_STATE_DECRYPT_ONLY
from carelog.security.key_lifecycle import KEY_STATE_QUARANTINED
from carelog.security.key_lifecycle import is_rewrap_source_state
from carelog.security.key_management import KeyContext
from carelog.security.key_registry import KEY_REFERENCE_UNAVAILABLE_ERROR
from carelog.security.key_registry import KEY_STATE_ACTIVE
from carelog.security.key_registry import REGISTRY_CHANGE_ERROR
from carelog.security.key_registry import REGISTRY_COPY_ERROR
from carelog.security.key_registry import UNREGISTERED_ENTRY_ERROR
from carelog.security.key_registry import KeyEntry
from carelog.security.key_registry import KeyRegistry
from carelog.security.key_registry import check_key_entry
from carelog.security.key_registry import check_key_registry
from carelog.security.key_registry import check_policy_names
from carelog.security.key_registry import encryption_context_values

CAPABILITY_MAINTENANCE = "maintenance"
CAPABILITY_RESEAL = "reseal"
CAPABILITY_KEY_ADMINISTRATION = "key-administration"

OPERATION_REENCRYPT_FROM = "ReEncryptFrom"
OPERATION_REENCRYPT_TO = "ReEncryptTo"

OPERATION_DESCRIBE_KEY = "DescribeKey"
OPERATION_PUT_KEY_POLICY = "PutKeyPolicy"
OPERATION_ENABLE_KEY = "EnableKey"
OPERATION_DISABLE_KEY = "DisableKey"
OPERATION_SCHEDULE_KEY_DELETION = "ScheduleKeyDeletion"
ADMINISTRATION_OPERATIONS = frozenset(
    {
        OPERATION_DESCRIBE_KEY,
        OPERATION_PUT_KEY_POLICY,
        OPERATION_ENABLE_KEY,
        OPERATION_DISABLE_KEY,
        OPERATION_SCHEDULE_KEY_DELETION,
    }
)

APPROVED_ENTRIES_TYPE_ERROR = "approved entries must be a list or a tuple"
APPROVED_ENTRIES_VALUE_ERROR = "duplicate approved entry"
POLICY_TYPE_ERROR = "policy must be PrivilegedKeyPolicy"
POLICY_VALUE_ERROR = "incomplete key policy"
QUARANTINE_VALUE_ERROR = "invalid quarantine authorization"
REPLACEMENTS_TYPE_ERROR = "approved replacements must be KeyReplacement objects"
REPLACEMENT_VALUE_ERROR = "invalid key replacement"

# A key that is replaced is no longer active, and it must still be a possible
# source of a rewrap.
REPLACEABLE_STATES = frozenset({KEY_STATE_DECRYPT_ONLY, KEY_STATE_QUARANTINED})


@dataclass(frozen=True, kw_only=True)
class KeyReplacement:
    """The approval to move data keys from one logical key to another one."""

    source: KeyEntry
    destination: KeyEntry


class PrivilegedKeyPolicy:
    """The permissions outside the running application, for one registry.

    reencrypt_approved_entries lists the keys that maintenance was explicitly
    approved to re-encrypt. quarantine_source_entries lists the quarantined keys
    that may additionally be a source. approved_replacements lists the allowed
    moves to another kek_id. An empty list approves nothing. The object cannot
    be changed after it is created.
    """

    __slots__ = (
        "_registry",
        "_reencrypt_approved_entries",
        "_quarantine_source_entries",
        "_approved_replacements",
    )

    def __init__(
        self,
        *,
        registry: KeyRegistry,
        reencrypt_approved_entries: list[KeyEntry] | tuple[KeyEntry, ...],
        quarantine_source_entries: list[KeyEntry] | tuple[KeyEntry, ...] = (),
        approved_replacements: (
            list[KeyReplacement] | tuple[KeyReplacement, ...]
        ) = (),
    ) -> None:
        # Calling __init__ a second time would change an accepted policy.
        if hasattr(self, "_registry"):
            raise AttributeError(REGISTRY_CHANGE_ERROR)
        _check_list_or_tuple(
            reencrypt_approved_entries, APPROVED_ENTRIES_TYPE_ERROR
        )
        _check_list_or_tuple(
            quarantine_source_entries, APPROVED_ENTRIES_TYPE_ERROR
        )
        _check_list_or_tuple(approved_replacements, REPLACEMENTS_TYPE_ERROR)

        # A later change to a list of the caller must not reach the policy.
        approved_entries = tuple(reencrypt_approved_entries)
        quarantine_entries = tuple(quarantine_source_entries)
        replacements = tuple(approved_replacements)
        _check_policy_values(
            registry, approved_entries, quarantine_entries, replacements
        )

        object.__setattr__(self, "_registry", registry)
        object.__setattr__(
            self, "_reencrypt_approved_entries", approved_entries
        )
        object.__setattr__(
            self, "_quarantine_source_entries", quarantine_entries
        )
        object.__setattr__(self, "_approved_replacements", replacements)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError(REGISTRY_CHANGE_ERROR)

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError(REGISTRY_CHANGE_ERROR)

    def __reduce__(self) -> NoReturn:
        raise TypeError(REGISTRY_COPY_ERROR)

    @property
    def registry(self) -> KeyRegistry:
        """Return the registry that the policy applies to."""
        return self._registry

    @property
    def reencrypt_approved_entries(self) -> tuple[KeyEntry, ...]:
        """Return the keys that maintenance may re-encrypt."""
        return self._reencrypt_approved_entries

    @property
    def quarantine_source_entries(self) -> tuple[KeyEntry, ...]:
        """Return the quarantined keys that may be a source."""
        return self._quarantine_source_entries

    @property
    def approved_replacements(self) -> tuple[KeyReplacement, ...]:
        """Return the approved moves to another logical key."""
        return self._approved_replacements

    def check_values(self) -> None:
        """Raise TypeError or ValueError unless the policy is acceptable."""
        _check_policy_values(
            self._registry,
            self._reencrypt_approved_entries,
            self._quarantine_source_entries,
            self._approved_replacements,
        )

    def is_operation_allowed(
        self, *, capability: str, operation: str, entry: KeyEntry
    ) -> bool:
        """Tell whether a capability may perform an operation on a key.

        Everything is denied unless it is allowed below. Runtime capabilities
        are always denied here.
        """
        check_privileged_key_policy(self)
        check_policy_names(capability, operation)
        check_key_entry(entry)

        if not self._registry.contains_entry(entry):
            return False
        if capability == CAPABILITY_KEY_ADMINISTRATION:
            return operation in ADMINISTRATION_OPERATIONS
        if capability == CAPABILITY_MAINTENANCE:
            return self._is_maintenance_allowed(operation, entry)
        return False

    def is_rewrap_allowed(
        self, *, source: KeyEntry, destination: KeyEntry
    ) -> bool:
        """Tell whether maintenance may move a data key between two keys."""
        source_allowed = self.is_operation_allowed(
            capability=CAPABILITY_MAINTENANCE,
            operation=OPERATION_REENCRYPT_FROM,
            entry=source,
        )
        destination_allowed = self.is_operation_allowed(
            capability=CAPABILITY_MAINTENANCE,
            operation=OPERATION_REENCRYPT_TO,
            entry=destination,
        )
        if not source_allowed or not destination_allowed:
            return False
        # A rewrap never changes the provider, the purpose or the context form.
        if not _is_same_domain(source, destination):
            return False
        if source.kek_id == destination.kek_id:
            return destination.kek_version >= source.kek_version
        for replacement in self._approved_replacements:
            if replacement.source is not source:
                continue
            if replacement.destination is destination:
                return True
        return False

    def resolve_rewrap_source(
        self,
        *,
        provider_id: str,
        kek_id: str,
        kek_version: int,
        key_purpose: str,
        context_profile: str,
    ) -> KeyEntry:
        """Return the approved source key that stored metadata refers to.

        key_purpose must come from trusted server state. The other values only
        look up an entry, and no other entry is ever used instead.
        """
        check_privileged_key_policy(self)

        for entry in self._registry.entries:
            if entry.provider_id != provider_id:
                continue
            if entry.kek_id != kek_id:
                continue
            if entry.kek_version != kek_version:
                continue
            if entry.key_purpose != key_purpose:
                continue
            if entry.context_profile != context_profile:
                continue
            if self.is_operation_allowed(
                capability=CAPABILITY_MAINTENANCE,
                operation=OPERATION_REENCRYPT_FROM,
                entry=entry,
            ):
                return entry

        raise KeyUnavailableError(KEY_REFERENCE_UNAVAILABLE_ERROR)

    def build_rewrap_encryption_context(
        self, *, context: KeyContext, entry: KeyEntry
    ) -> Mapping[str, str]:
        """Return the KMS encryption context of one side of a rewrap."""
        is_source = self.is_operation_allowed(
            capability=CAPABILITY_MAINTENANCE,
            operation=OPERATION_REENCRYPT_FROM,
            entry=entry,
        )
        is_destination = self.is_operation_allowed(
            capability=CAPABILITY_MAINTENANCE,
            operation=OPERATION_REENCRYPT_TO,
            entry=entry,
        )
        if not is_source and not is_destination:
            raise KeyUnavailableError(KEY_REFERENCE_UNAVAILABLE_ERROR)

        return encryption_context_values(context=context, entry=entry)

    def _is_maintenance_allowed(self, operation: str, entry: KeyEntry) -> bool:
        """Tell whether maintenance may re-encrypt with a key."""
        if not _contains_object(self._reencrypt_approved_entries, entry):
            return False

        if operation == OPERATION_REENCRYPT_FROM:
            return is_rewrap_source_state(
                entry.key_state,
                is_quarantine_authorized=_contains_object(
                    self._quarantine_source_entries, entry
                ),
            )
        if operation == OPERATION_REENCRYPT_TO:
            return entry.key_state == KEY_STATE_ACTIVE
        return False


def check_privileged_key_policy(policy: PrivilegedKeyPolicy) -> None:
    """Raise an error unless the value is a complete and valid policy."""
    if type(policy) is not PrivilegedKeyPolicy:
        raise TypeError(POLICY_TYPE_ERROR)

    is_complete = True
    try:
        policy.check_values()
    except AttributeError:
        # A value was never set at all.
        is_complete = False
    if not is_complete:
        raise ValueError(POLICY_VALUE_ERROR)


def _check_policy_values(
    registry: KeyRegistry,
    approved_entries: tuple[KeyEntry, ...],
    quarantine_entries: tuple[KeyEntry, ...],
    replacements: tuple[KeyReplacement, ...],
) -> None:
    """Raise an error unless every approval refers to keys of the registry."""
    check_key_registry(registry)
    _check_entries(registry, approved_entries)
    _check_entries(registry, quarantine_entries)

    for entry in quarantine_entries:
        if entry.key_state != KEY_STATE_QUARANTINED:
            raise ValueError(QUARANTINE_VALUE_ERROR)
        if not _contains_object(approved_entries, entry):
            raise ValueError(QUARANTINE_VALUE_ERROR)

    if type(replacements) is not tuple:
        raise TypeError(REPLACEMENTS_TYPE_ERROR)
    for replacement in replacements:
        _check_replacement(replacement, approved_entries)


def _check_entries(
    registry: KeyRegistry, entries: tuple[KeyEntry, ...]
) -> None:
    """Raise an error unless the entries are distinct keys of the registry."""
    if type(entries) is not tuple:
        raise TypeError(APPROVED_ENTRIES_TYPE_ERROR)
    for position in range(len(entries)):
        entry = entries[position]
        check_key_entry(entry)
        if not registry.contains_entry(entry):
            raise ValueError(UNREGISTERED_ENTRY_ERROR)
        for other in entries[position + 1 :]:
            if other is entry:
                raise ValueError(APPROVED_ENTRIES_VALUE_ERROR)


def _check_replacement(
    replacement: KeyReplacement, approved_entries: tuple[KeyEntry, ...]
) -> None:
    """Raise an error unless a replacement stays within one key domain."""
    if type(replacement) is not KeyReplacement:
        raise TypeError(REPLACEMENTS_TYPE_ERROR)
    source = replacement.source
    destination = replacement.destination
    # Only approved entries, which are all keys of the registry, are accepted.
    if not _contains_object(approved_entries, source):
        raise ValueError(REPLACEMENT_VALUE_ERROR)
    if not _contains_object(approved_entries, destination):
        raise ValueError(REPLACEMENT_VALUE_ERROR)
    if not _is_same_domain(source, destination):
        raise ValueError(REPLACEMENT_VALUE_ERROR)
    if source.kek_id == destination.kek_id:
        raise ValueError(REPLACEMENT_VALUE_ERROR)
    if source.key_state not in REPLACEABLE_STATES:
        raise ValueError(REPLACEMENT_VALUE_ERROR)
    if destination.key_state != KEY_STATE_ACTIVE:
        raise ValueError(REPLACEMENT_VALUE_ERROR)


def _is_same_domain(source: KeyEntry, destination: KeyEntry) -> bool:
    """Tell whether two keys share provider, purpose and context profile."""
    if source.provider_id != destination.provider_id:
        return False
    if source.key_purpose != destination.key_purpose:
        return False
    return source.context_profile == destination.context_profile


def _contains_object(entries: tuple[KeyEntry, ...], entry: KeyEntry) -> bool:
    """Tell whether this exact object is listed."""
    for listed in entries:
        if listed is entry:
            return True
    return False


def _check_list_or_tuple(value: object, error_message: str) -> None:
    """Raise TypeError unless the value is exactly a list or a tuple."""
    if type(value) is not list and type(value) is not tuple:
        raise TypeError(error_message)
