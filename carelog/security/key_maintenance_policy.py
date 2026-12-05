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

ReEncrypt is decided per key only. The pairing of a source and a destination key
(same purpose and context profile) is not modelled here. Real IAM context
conditions must enforce it, and it must be settled in SEC-11.
"""

from typing import NoReturn

from carelog.security.key_registry import KEY_STATE_ACTIVE
from carelog.security.key_registry import REGISTRY_CHANGE_ERROR
from carelog.security.key_registry import REGISTRY_COPY_ERROR
from carelog.security.key_registry import UNREGISTERED_ENTRY_ERROR
from carelog.security.key_registry import USABLE_KEY_STATES
from carelog.security.key_registry import KeyEntry
from carelog.security.key_registry import KeyRegistry
from carelog.security.key_registry import check_key_entry
from carelog.security.key_registry import check_key_registry
from carelog.security.key_registry import check_policy_names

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


class PrivilegedKeyPolicy:
    """The permissions outside the running application, for one registry.

    reencrypt_approved_entries lists the keys that maintenance was explicitly
    approved to re-encrypt. An empty list approves nothing. The object cannot be
    changed after it is created.
    """

    __slots__ = ("_registry", "_reencrypt_approved_entries")

    def __init__(
        self,
        *,
        registry: KeyRegistry,
        reencrypt_approved_entries: list[KeyEntry] | tuple[KeyEntry, ...],
    ) -> None:
        # Calling __init__ a second time would change an accepted policy.
        if hasattr(self, "_registry"):
            raise AttributeError(REGISTRY_CHANGE_ERROR)
        if (
            type(reencrypt_approved_entries) is not list
            and type(reencrypt_approved_entries) is not tuple
        ):
            raise TypeError(APPROVED_ENTRIES_TYPE_ERROR)

        # A later change to the list of the caller must not reach the policy.
        approved_entries = tuple(reencrypt_approved_entries)
        _check_policy_values(registry, approved_entries)

        object.__setattr__(self, "_registry", registry)
        object.__setattr__(
            self, "_reencrypt_approved_entries", approved_entries
        )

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

    def check_values(self) -> None:
        """Raise TypeError or ValueError unless the policy is acceptable."""
        _check_policy_values(self._registry, self._reencrypt_approved_entries)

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

    def _is_maintenance_allowed(self, operation: str, entry: KeyEntry) -> bool:
        """Tell whether maintenance may re-encrypt with a key."""
        is_approved = False
        for approved_entry in self._reencrypt_approved_entries:
            if approved_entry is entry:
                is_approved = True
        if not is_approved:
            return False

        if operation == OPERATION_REENCRYPT_FROM:
            return entry.key_state in USABLE_KEY_STATES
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
    registry: KeyRegistry, approved_entries: tuple[KeyEntry, ...]
) -> None:
    """Raise an error unless every approved key is a key of the registry."""
    check_key_registry(registry)
    if type(approved_entries) is not tuple:
        raise TypeError(APPROVED_ENTRIES_TYPE_ERROR)
    for position in range(len(approved_entries)):
        entry = approved_entries[position]
        check_key_entry(entry)
        if not registry.contains_entry(entry):
            raise ValueError(UNREGISTERED_ENTRY_ERROR)
        for other in approved_entries[position + 1 :]:
            if other is entry:
                raise ValueError(APPROVED_ENTRIES_VALUE_ERROR)
