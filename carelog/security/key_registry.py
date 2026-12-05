"""The key inventory and the runtime key policy of CareLog (SEC-08, SR-08).

The registry lists every key encryption key (KEK) that one environment is
allowed to use. Trusted server code builds it from its own configuration. The
registry reads no files, environment variables or network services, and it
builds no key provider. AWS KMS is the intended primary production backend and
OpenBao stays an optional one, but this module contains no adapter for either.

Stored metadata can only look up an entry that is already in the registry. It
can never define a key ARN, a URL, a backend or a provider instance.

The runtime policy below is a testable model of the intended IAM permissions of
the running application. It enforces nothing in AWS or in any other key
service. Real IAM and key policies must be written and tested separately. Only
runtime capabilities are listed here. Every other capability belongs to a
separate module that the running application must not import.

Error contract, the same as in key_management.py:

    TypeError, ValueError   configuration or trusted code passed a wrong value
    EncryptedDataError      stored key metadata is malformed
    KeyUnavailableError     a well-formed reference is unknown or unusable

The key states are described in key_lifecycle.py. A purpose may have several
kek_ids, but only one active entry in one registry.

How the registry fields are meant:

    kek_version         the registry epoch of the CareLog application. It is not
                        a key material version of AWS KMS.
    backend_reference   an opaque value that only an adapter understands, for
                        example the full key ARN. It is never parsed here.
    owner_role          the name of a role, never the name of a person.
    backup_dependency   a short name for the backups that need this key to stay
                        readable.

One registry describes one environment. It cannot see the registries of other
environments, so the configuration must give every environment its own keys.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import NoReturn

from carelog.security.errors import EncryptedDataError
from carelog.security.errors import KeyUnavailableError
from carelog.security.key_management import ALIAS_CHARACTERS
from carelog.security.key_management import ALIAS_FIRST_CHARACTERS
from carelog.security.key_management import APPROVED_KEY_PURPOSES
from carelog.security.key_management import KEY_PURPOSE_AUTHENTICATOR_SEED
from carelog.security.key_management import KEY_PURPOSE_BUSINESS_FIELD
from carelog.security.key_management import MAX_ALIAS_LENGTH
from carelog.security.key_management import NON_PRODUCTION_ID_PREFIXES
from carelog.security.key_management import REJECTED_KEY_DATA_ERROR
from carelog.security.key_management import KeyContext
from carelog.security.key_management import check_kek_id
from carelog.security.key_management import check_kek_version
from carelog.security.key_management import check_key_context
from carelog.security.key_management import check_key_purpose
from carelog.security.key_management import check_provider_id
from carelog.security.key_lifecycle import APPROVED_KEY_STATES
from carelog.security.key_lifecycle import KEY_STATE_ACTIVE
from carelog.security.key_lifecycle import KEY_STATE_DECRYPT_ONLY
from carelog.security.key_lifecycle import KEY_STATE_DESTROYED
from carelog.security.key_lifecycle import KEY_STATE_DISABLED
from carelog.security.key_lifecycle import KEY_STATE_QUARANTINED
from carelog.security.key_lifecycle import USABLE_KEY_STATES

ENVIRONMENT_DEVELOPMENT = "development"
ENVIRONMENT_TEST = "test"
ENVIRONMENT_STAGING = "staging"
ENVIRONMENT_PRODUCTION = "production"
APPROVED_ENVIRONMENTS = frozenset(
    {
        ENVIRONMENT_DEVELOPMENT,
        ENVIRONMENT_TEST,
        ENVIRONMENT_STAGING,
        ENVIRONMENT_PRODUCTION,
    }
)

# A context profile names the exact form of the encryption context of a key.
CONTEXT_PROFILE_KMS_V1 = "kms-context-v1"
APPROVED_CONTEXT_PROFILES = frozenset({CONTEXT_PROFILE_KMS_V1})

# A backend reference is printable ASCII without spaces.
MAX_BACKEND_REFERENCE_LENGTH = 2048
FIRST_BACKEND_REFERENCE_CHARACTER = "!"
LAST_BACKEND_REFERENCE_CHARACTER = "~"

ENCRYPTION_CONTEXT_APP = "CareLog"

CAPABILITY_BUSINESS_RUNTIME = "business-runtime"
CAPABILITY_MFA_RUNTIME = "mfa-runtime"

OPERATION_GENERATE_DATA_KEY = "GenerateDataKey"
OPERATION_DECRYPT = "Decrypt"

# Everything that is not listed here is denied. Each item is a capability, an
# operation and a key purpose.
RUNTIME_GRANTS = frozenset(
    {
        (
            CAPABILITY_BUSINESS_RUNTIME,
            OPERATION_GENERATE_DATA_KEY,
            KEY_PURPOSE_BUSINESS_FIELD,
        ),
        (
            CAPABILITY_BUSINESS_RUNTIME,
            OPERATION_DECRYPT,
            KEY_PURPOSE_BUSINESS_FIELD,
        ),
        (
            CAPABILITY_MFA_RUNTIME,
            OPERATION_GENERATE_DATA_KEY,
            KEY_PURPOSE_AUTHENTICATOR_SEED,
        ),
        (
            CAPABILITY_MFA_RUNTIME,
            OPERATION_DECRYPT,
            KEY_PURPOSE_AUTHENTICATOR_SEED,
        ),
    }
)
# The key states in which each runtime operation is possible.
RUNTIME_OPERATION_STATES = MappingProxyType(
    {
        OPERATION_GENERATE_DATA_KEY: frozenset({KEY_STATE_ACTIVE}),
        OPERATION_DECRYPT: USABLE_KEY_STATES,
    }
)

# Error messages are fixed so that input values never appear in them.
ENVIRONMENT_TYPE_ERROR = "environment must be str"
ENVIRONMENT_VALUE_ERROR = "unsupported environment"
BACKEND_REFERENCE_TYPE_ERROR = "backend_reference must be str"
BACKEND_REFERENCE_VALUE_ERROR = "invalid backend_reference"
CONTEXT_PROFILE_TYPE_ERROR = "context_profile must be str"
CONTEXT_PROFILE_VALUE_ERROR = "unsupported context_profile"
KEY_STATE_TYPE_ERROR = "key_state must be str"
KEY_STATE_VALUE_ERROR = "unsupported key_state"
OWNER_ROLE_TYPE_ERROR = "owner_role must be str"
OWNER_ROLE_VALUE_ERROR = "invalid owner_role"
BACKUP_DEPENDENCY_TYPE_ERROR = "backup_dependency must be str"
BACKUP_DEPENDENCY_VALUE_ERROR = "invalid backup_dependency"
ENTRY_TYPE_ERROR = "entry must be KeyEntry"
ENTRY_VALUE_ERROR = "incomplete key entry"
ENTRIES_TYPE_ERROR = "entries must be a list or a tuple"
ENTRIES_EMPTY_ERROR = "entries must not be empty"
REGISTRY_TYPE_ERROR = "registry must be KeyRegistry"
REGISTRY_VALUE_ERROR = "incomplete key registry"
NON_PRODUCTION_PROVIDER_ERROR = "provider is not allowed in production"
DUPLICATE_ENTRY_ERROR = "duplicate key entry"
DUPLICATE_BACKEND_REFERENCE_ERROR = "duplicate backend_reference"
SHARED_KEK_ID_ERROR = "kek_id is used for more than one purpose"
ACTIVE_ENTRY_ERROR = "each key purpose needs exactly one active entry"
NEWER_EPOCH_ERROR = "kek_version above the active version"
UNREGISTERED_ENTRY_ERROR = "entry is not part of the registry"
CONTEXT_PURPOSE_ERROR = "entry does not match the key context"
KEY_REFERENCE_UNAVAILABLE_ERROR = "key reference is not available"
CAPABILITY_TYPE_ERROR = "capability must be str"
OPERATION_TYPE_ERROR = "operation must be str"
REGISTRY_CHANGE_ERROR = "key registry objects cannot be changed"
REGISTRY_COPY_ERROR = "key registry objects cannot be pickled or copied"


class KeyEntry:
    """One approved version of one key encryption key.

    The object cannot be changed after it is created.
    """

    # A plain class with __slots__ has no __dict__ and is not a dataclass, so
    # general tools such as vars(), asdict() or a JSON encoder cannot collect
    # the backend reference from it.
    __slots__ = (
        "_provider_id",
        "_kek_id",
        "_kek_version",
        "_key_purpose",
        "_backend_reference",
        "_context_profile",
        "_key_state",
        "_owner_role",
        "_backup_dependency",
    )

    def __init__(
        self,
        *,
        provider_id: str,
        kek_id: str,
        kek_version: int,
        key_purpose: str,
        backend_reference: str,
        context_profile: str,
        key_state: str,
        owner_role: str,
        backup_dependency: str,
    ) -> None:
        # Calling __init__ a second time would change an accepted entry.
        if hasattr(self, "_provider_id"):
            raise AttributeError(REGISTRY_CHANGE_ERROR)

        _check_entry_values(
            provider_id=provider_id,
            kek_id=kek_id,
            kek_version=kek_version,
            key_purpose=key_purpose,
            backend_reference=backend_reference,
            context_profile=context_profile,
            key_state=key_state,
            owner_role=owner_role,
            backup_dependency=backup_dependency,
        )

        # object.__setattr__ is needed because __setattr__ below refuses.
        object.__setattr__(self, "_provider_id", provider_id)
        object.__setattr__(self, "_kek_id", kek_id)
        object.__setattr__(self, "_kek_version", kek_version)
        object.__setattr__(self, "_key_purpose", key_purpose)
        object.__setattr__(self, "_backend_reference", backend_reference)
        object.__setattr__(self, "_context_profile", context_profile)
        object.__setattr__(self, "_key_state", key_state)
        object.__setattr__(self, "_owner_role", owner_role)
        object.__setattr__(self, "_backup_dependency", backup_dependency)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        # The values were checked in __init__, so no later change is allowed.
        raise AttributeError(REGISTRY_CHANGE_ERROR)

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError(REGISTRY_CHANGE_ERROR)

    def __reduce__(self) -> NoReturn:
        # Pickling and copying are refused, because they would rebuild the
        # object without the checks of __init__.
        raise TypeError(REGISTRY_COPY_ERROR)

    def __repr__(self) -> str:
        # The backend reference is left out on purpose.
        return (
            f"KeyEntry(provider_id={self._provider_id!r}, "
            f"kek_id={self._kek_id!r}, "
            f"kek_version={self._kek_version!r}, "
            f"key_purpose={self._key_purpose!r}, "
            f"context_profile={self._context_profile!r}, "
            f"key_state={self._key_state!r})"
        )

    @property
    def provider_id(self) -> str:
        """Return the provider that holds the key."""
        return self._provider_id

    @property
    def kek_id(self) -> str:
        """Return the logical name of the key."""
        return self._kek_id

    @property
    def kek_version(self) -> int:
        """Return the registry epoch of the key."""
        return self._kek_version

    @property
    def key_purpose(self) -> str:
        """Return the only purpose this key may be used for."""
        return self._key_purpose

    @property
    def backend_reference(self) -> str:
        """Return the opaque value that the server configured for an adapter."""
        return self._backend_reference

    @property
    def context_profile(self) -> str:
        """Return the form of the encryption context of the key."""
        return self._context_profile

    @property
    def key_state(self) -> str:
        """Return the lifecycle state of the key."""
        return self._key_state

    @property
    def owner_role(self) -> str:
        """Return the role that is responsible for the key."""
        return self._owner_role

    @property
    def backup_dependency(self) -> str:
        """Return the name of the backups that depend on the key."""
        return self._backup_dependency

    def check_values(self) -> None:
        """Raise TypeError or ValueError unless every value is acceptable."""
        _check_entry_values(
            provider_id=self._provider_id,
            kek_id=self._kek_id,
            kek_version=self._kek_version,
            key_purpose=self._key_purpose,
            backend_reference=self._backend_reference,
            context_profile=self._context_profile,
            key_state=self._key_state,
            owner_role=self._owner_role,
            backup_dependency=self._backup_dependency,
        )


class KeyRegistry:
    """The approved keys of one environment.

    A registry is accepted as a whole or not at all. Every approved key purpose
    needs exactly one active entry. No two entries may share a provider, kek_id
    and kek_version, or a backend reference. A kek_id belongs to one purpose.
    No entry of the same provider and kek_id may have a higher version than the
    active one. The object cannot be changed after it is created.
    """

    __slots__ = ("_environment", "_entries")

    def __init__(
        self, *, environment: str, entries: list[KeyEntry] | tuple[KeyEntry, ...]
    ) -> None:
        # Calling __init__ a second time would change an accepted registry.
        if hasattr(self, "_environment"):
            raise AttributeError(REGISTRY_CHANGE_ERROR)
        if type(entries) is not list and type(entries) is not tuple:
            raise TypeError(ENTRIES_TYPE_ERROR)

        # A later change to the list of the caller must not reach the registry.
        accepted_entries = tuple(entries)
        _check_registry_rules(environment, accepted_entries)

        object.__setattr__(self, "_environment", environment)
        object.__setattr__(self, "_entries", accepted_entries)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError(REGISTRY_CHANGE_ERROR)

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError(REGISTRY_CHANGE_ERROR)

    def __reduce__(self) -> NoReturn:
        raise TypeError(REGISTRY_COPY_ERROR)

    def __repr__(self) -> str:
        return f"KeyRegistry(environment={self._environment!r})"

    @property
    def environment(self) -> str:
        """Return the environment that the registry describes."""
        return self._environment

    @property
    def entries(self) -> tuple[KeyEntry, ...]:
        """Return every entry of the inventory, also the unusable ones."""
        return self._entries

    def check_values(self) -> None:
        """Raise TypeError or ValueError unless the registry is acceptable."""
        _check_registry_rules(self._environment, self._entries)

    def contains_entry(self, entry: KeyEntry) -> bool:
        """Tell whether this exact object is one of the approved entries."""
        check_key_registry(self)
        # An equal looking entry that was built elsewhere is not approved.
        for approved_entry in self._entries:
            if approved_entry is entry:
                return True
        return False

    def select_active_entry(self, *, key_purpose: str) -> KeyEntry:
        """Return the entry that new data keys of a purpose must use.

        The purpose must come from trusted server state.
        """
        check_key_registry(self)
        check_key_purpose(key_purpose)

        for entry in self._entries:
            if entry.key_purpose != key_purpose:
                continue
            if entry.key_state == KEY_STATE_ACTIVE:
                return entry

        raise KeyUnavailableError(KEY_REFERENCE_UNAVAILABLE_ERROR)

    def resolve_stored_reference(
        self,
        *,
        provider_id: str,
        kek_id: str,
        kek_version: int,
        key_purpose: str,
        context_profile: str,
    ) -> KeyEntry:
        """Return the approved entry that stored key metadata refers to.

        key_purpose must come from trusted server state, as in a KeyContext.
        The other values may come from storage and are only used to look up an
        entry. All of them must match one usable entry. No other entry is ever
        used instead.
        """
        check_key_registry(self)
        check_key_purpose(key_purpose)
        if not _is_well_formed_reference(
            provider_id, kek_id, kek_version, context_profile
        ):
            raise EncryptedDataError(REJECTED_KEY_DATA_ERROR)

        for entry in self._entries:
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
            if entry.key_state in USABLE_KEY_STATES:
                return entry

        raise KeyUnavailableError(KEY_REFERENCE_UNAVAILABLE_ERROR)

    def build_encryption_context(
        self, *, context: KeyContext, entry: KeyEntry
    ) -> Mapping[str, str]:
        """Return the KMS encryption context of one use of an approved key.

        The result is a new read-only mapping. It holds no record ids, no
        personal data and nothing that was read from storage, because KMS writes
        it to its audit log in plain text.
        """
        check_key_registry(self)
        check_key_context(context)
        check_key_entry(entry)
        if not self.contains_entry(entry):
            raise ValueError(UNREGISTERED_ENTRY_ERROR)
        if entry.key_state not in USABLE_KEY_STATES:
            raise KeyUnavailableError(KEY_REFERENCE_UNAVAILABLE_ERROR)

        return encryption_context_values(context=context, entry=entry)


def encryption_context_values(
    *, context: KeyContext, entry: KeyEntry
) -> Mapping[str, str]:
    """Return the form of the KMS encryption context of a key.

    This only builds the values and permits nothing. The caller must first have
    checked that the key may be used.
    """
    check_key_context(context)
    check_key_entry(entry)
    if entry.key_purpose != context.key_purpose:
        raise ValueError(CONTEXT_PURPOSE_ERROR)

    # This context binds a wrapped key to a scope and a purpose. It does not by
    # itself authorize a tenant. The application must still authorize the caller
    # and take the scope id from trusted server state.
    values = {
        "app": ENCRYPTION_CONTEXT_APP,
        "scope": context.scope_id.hex(),
        "purpose": context.key_purpose,
        "profile": entry.context_profile,
    }

    return MappingProxyType(values)


def is_runtime_operation_allowed(
    *,
    registry: KeyRegistry,
    capability: str,
    operation: str,
    entry: KeyEntry,
) -> bool:
    """Tell whether a runtime capability may use a key for an operation.

    The answer is False unless a grant, the key state and the membership of the
    entry in the registry all allow it.
    """
    check_key_registry(registry)
    check_policy_names(capability, operation)
    check_key_entry(entry)

    if not registry.contains_entry(entry):
        return False
    if (capability, operation, entry.key_purpose) not in RUNTIME_GRANTS:
        return False
    return entry.key_state in RUNTIME_OPERATION_STATES[operation]


def check_policy_names(capability: str, operation: str) -> None:
    """Raise TypeError unless both names of a policy question are text."""
    if type(capability) is not str:
        raise TypeError(CAPABILITY_TYPE_ERROR)
    if type(operation) is not str:
        raise TypeError(OPERATION_TYPE_ERROR)


def check_key_entry(entry: KeyEntry) -> None:
    """Raise an error unless the value is a complete and valid KeyEntry.

    A value that is not exactly a KeyEntry raises TypeError. An object that was
    built without __init__ raises ValueError.
    """
    if type(entry) is not KeyEntry:
        raise TypeError(ENTRY_TYPE_ERROR)

    is_complete = True
    try:
        entry.check_values()
    except AttributeError:
        # A value was never set at all.
        is_complete = False
    if not is_complete:
        raise ValueError(ENTRY_VALUE_ERROR)


def check_key_registry(registry: KeyRegistry) -> None:
    """Raise an error unless the value is a complete and valid KeyRegistry."""
    if type(registry) is not KeyRegistry:
        raise TypeError(REGISTRY_TYPE_ERROR)

    is_complete = True
    try:
        registry.check_values()
    except AttributeError:
        is_complete = False
    if not is_complete:
        raise ValueError(REGISTRY_VALUE_ERROR)


def _check_entry_values(
    *,
    provider_id: str,
    kek_id: str,
    kek_version: int,
    key_purpose: str,
    backend_reference: str,
    context_profile: str,
    key_state: str,
    owner_role: str,
    backup_dependency: str,
) -> None:
    """Raise an error unless every value of a key entry is acceptable."""
    check_provider_id(provider_id)
    check_kek_id(kek_id)
    check_kek_version(kek_version)
    check_key_purpose(key_purpose)
    _check_backend_reference(backend_reference)
    _check_listed_value(
        context_profile,
        APPROVED_CONTEXT_PROFILES,
        CONTEXT_PROFILE_TYPE_ERROR,
        CONTEXT_PROFILE_VALUE_ERROR,
    )
    _check_listed_value(
        key_state,
        APPROVED_KEY_STATES,
        KEY_STATE_TYPE_ERROR,
        KEY_STATE_VALUE_ERROR,
    )
    _check_name(owner_role, OWNER_ROLE_TYPE_ERROR, OWNER_ROLE_VALUE_ERROR)
    _check_name(
        backup_dependency,
        BACKUP_DEPENDENCY_TYPE_ERROR,
        BACKUP_DEPENDENCY_VALUE_ERROR,
    )


def _check_backend_reference(backend_reference: str) -> None:
    """Raise an error unless the value is bounded printable ASCII."""
    if type(backend_reference) is not str:
        raise TypeError(BACKEND_REFERENCE_TYPE_ERROR)
    if len(backend_reference) == 0:
        raise ValueError(BACKEND_REFERENCE_VALUE_ERROR)
    if len(backend_reference) > MAX_BACKEND_REFERENCE_LENGTH:
        raise ValueError(BACKEND_REFERENCE_VALUE_ERROR)
    for character in backend_reference:
        if character < FIRST_BACKEND_REFERENCE_CHARACTER:
            raise ValueError(BACKEND_REFERENCE_VALUE_ERROR)
        if character > LAST_BACKEND_REFERENCE_CHARACTER:
            raise ValueError(BACKEND_REFERENCE_VALUE_ERROR)


def _check_listed_value(
    value: str, allowed: frozenset[str], type_error: str, value_error: str
) -> None:
    """Raise an error unless the value is one of the allowed texts."""
    if type(value) is not str:
        raise TypeError(type_error)
    if value not in allowed:
        raise ValueError(value_error)


def _check_name(value: str, type_error: str, value_error: str) -> None:
    """Raise an error unless the value is a short lowercase ASCII name."""
    if type(value) is not str:
        raise TypeError(type_error)
    if len(value) == 0:
        raise ValueError(value_error)
    if len(value) > MAX_ALIAS_LENGTH:
        raise ValueError(value_error)
    if value[0] not in ALIAS_FIRST_CHARACTERS:
        raise ValueError(value_error)
    for character in value:
        if character not in ALIAS_CHARACTERS:
            raise ValueError(value_error)


def _is_well_formed_reference(
    provider_id: object,
    kek_id: object,
    kek_version: object,
    context_profile: object,
) -> bool:
    """Tell whether stored key metadata has an acceptable form."""
    try:
        check_provider_id(provider_id)
        check_kek_id(kek_id)
        check_kek_version(kek_version)
        _check_name(
            context_profile,
            CONTEXT_PROFILE_TYPE_ERROR,
            CONTEXT_PROFILE_VALUE_ERROR,
        )
    except (TypeError, ValueError):
        return False
    return True


def _check_registry_rules(
    environment: str, entries: tuple[KeyEntry, ...]
) -> None:
    """Raise an error unless the entries form an acceptable registry."""
    _check_listed_value(
        environment,
        APPROVED_ENVIRONMENTS,
        ENVIRONMENT_TYPE_ERROR,
        ENVIRONMENT_VALUE_ERROR,
    )
    if type(entries) is not tuple:
        raise TypeError(ENTRIES_TYPE_ERROR)
    if len(entries) == 0:
        raise ValueError(ENTRIES_EMPTY_ERROR)
    for entry in entries:
        check_key_entry(entry)

    if environment == ENVIRONMENT_PRODUCTION:
        _check_production_providers(entries)
    _check_separate_entries(entries)
    _check_active_entries(entries)
    _check_epoch_order(entries)


def _check_production_providers(entries: tuple[KeyEntry, ...]) -> None:
    """Raise an error if a development or test provider is listed."""
    for entry in entries:
        if entry.provider_id.startswith(NON_PRODUCTION_ID_PREFIXES):
            raise ValueError(NON_PRODUCTION_PROVIDER_ERROR)


def _check_separate_entries(entries: tuple[KeyEntry, ...]) -> None:
    """Raise an error if two entries are not clearly separate keys."""
    for position in range(len(entries)):
        entry = entries[position]
        for other in entries[position + 1 :]:
            if (
                entry.provider_id == other.provider_id
                and entry.kek_id == other.kek_id
                and entry.kek_version == other.kek_version
            ):
                raise ValueError(DUPLICATE_ENTRY_ERROR)
            if entry.backend_reference == other.backend_reference:
                raise ValueError(DUPLICATE_BACKEND_REFERENCE_ERROR)
            if (
                entry.kek_id == other.kek_id
                and entry.key_purpose != other.key_purpose
            ):
                raise ValueError(SHARED_KEK_ID_ERROR)


def _check_active_entries(entries: tuple[KeyEntry, ...]) -> None:
    """Raise an error unless every purpose has exactly one active entry."""
    for key_purpose in APPROVED_KEY_PURPOSES:
        active_count = 0
        for entry in entries:
            if entry.key_purpose != key_purpose:
                continue
            if entry.key_state == KEY_STATE_ACTIVE:
                active_count = active_count + 1
        if active_count != 1:
            raise ValueError(ACTIVE_ENTRY_ERROR)


def _check_epoch_order(entries: tuple[KeyEntry, ...]) -> None:
    """Raise an error if a key has a version above its active version."""
    for active_entry in entries:
        if active_entry.key_state != KEY_STATE_ACTIVE:
            continue
        for other in entries:
            if other.provider_id != active_entry.provider_id:
                continue
            if other.kek_id != active_entry.kek_id:
                continue
            if other.kek_version > active_entry.kek_version:
                raise ValueError(NEWER_EPOCH_ERROR)
