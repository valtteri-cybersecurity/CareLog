"""An in-memory maintenance key provider for development and tests only.

NEVER use this provider for real data. See dev_keyring.py for the keys and
their lifecycle.

A real key service rewraps a data key internally. This class simulates that
inside the same program: the plaintext data key exists only within
rewrap_data_key and only the new wrapped key is returned. Only maintenance code
may import this module.
"""

from typing import NoReturn

from carelog.security.dev_keyring import DEV_PROVIDER_ID
from carelog.security.dev_keyring import KEY_NOT_AVAILABLE_ERROR
from carelog.security.dev_keyring import DevKey
from carelog.security.dev_keyring import DevKeyring
from carelog.security.dev_keyring import check_keyring
from carelog.security.dev_keyring import unwrap_for_rewrap
from carelog.security.dev_keyring import wrap_with_key
from carelog.security.errors import KeyUnavailableError
from carelog.security.key_management import SECRET_CHANGE_ERROR
from carelog.security.key_management import SECRET_COPY_ERROR
from carelog.security.key_management import KeyContext
from carelog.security.key_management import WrappedDataKey
from carelog.security.key_management import check_key_context
from carelog.security.key_management import check_wrapped_data_key

APPROVALS_TYPE_ERROR = "approvals must be tuples"


class DevMaintenanceKeyProvider:
    """A maintenance key provider that uses a development keyring.

    The keyring has already checked that the environment is allowed.
    """

    __slots__ = ("_keyring", "_quarantine_sources", "_approved_replacements")

    def __init__(
        self,
        *,
        keyring: DevKeyring,
        quarantine_sources: tuple[tuple[str, int], ...] = (),
        approved_replacements: tuple[
            tuple[tuple[str, int], tuple[str, int]], ...
        ] = (),
    ) -> None:
        """Create the provider.

        quarantine_sources lists (kek_id, kek_version) pairs of quarantined
        keys that may be rewrapped. approved_replacements lists (source,
        destination) pairs of such pairs that may change the kek_id.
        """
        check_keyring(keyring)
        if type(quarantine_sources) is not tuple:
            raise TypeError(APPROVALS_TYPE_ERROR)
        if type(approved_replacements) is not tuple:
            raise TypeError(APPROVALS_TYPE_ERROR)
        # object.__setattr__ is needed because __setattr__ below refuses.
        object.__setattr__(self, "_keyring", keyring)
        object.__setattr__(self, "_quarantine_sources", quarantine_sources)
        object.__setattr__(
            self, "_approved_replacements", approved_replacements
        )

    def __setattr__(self, name: str, value: object) -> NoReturn:
        # The value was checked in __init__, so no later change is allowed.
        raise AttributeError(SECRET_CHANGE_ERROR)

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError(SECRET_CHANGE_ERROR)

    @property
    def provider_id(self) -> str:
        """Return the fixed id, which cannot be given to the constructor."""
        return DEV_PROVIDER_ID

    @property
    def environment(self) -> str:
        """Return the environment of the keyring."""
        return self._keyring.environment

    def __repr__(self) -> str:
        return "DevMaintenanceKeyProvider(<development and test only>)"

    def __reduce__(self) -> NoReturn:
        # A copy or a pickle of the provider would duplicate all of its keys.
        raise TypeError(SECRET_COPY_ERROR)

    def rewrap_data_key(
        self, wrapped: WrappedDataKey, *, context: KeyContext
    ) -> WrappedDataKey:
        """Wrap the same data key with the active version of the same key."""
        plaintext_key = self._unwrap_source(wrapped, context)
        active_key = self._keyring.find_active_key(context.key_purpose)
        if active_key.kek_id != wrapped.kek_id:
            raise KeyUnavailableError(KEY_NOT_AVAILABLE_ERROR)
        if active_key.kek_version < wrapped.kek_version:
            raise KeyUnavailableError(KEY_NOT_AVAILABLE_ERROR)

        return wrap_with_key(active_key, plaintext_key, context)

    def replace_data_key(
        self,
        wrapped: WrappedDataKey,
        *,
        context: KeyContext,
        destination_kek_id: str,
        destination_kek_version: int,
    ) -> WrappedDataKey:
        """Wrap the same data key with an approved replacement key."""
        check_wrapped_data_key(wrapped)
        check_key_context(context)
        active_key = self._find_replacement(
            wrapped, context, destination_kek_id, destination_kek_version
        )
        plaintext_key = self._unwrap_source(wrapped, context)

        return wrap_with_key(active_key, plaintext_key, context)

    def _find_replacement(
        self,
        wrapped: WrappedDataKey,
        context: KeyContext,
        destination_kek_id: str,
        destination_kek_version: int,
    ) -> DevKey:
        """Return the destination key of an approved replacement or fail."""
        active_key = self._keyring.find_active_key(context.key_purpose)
        source = (wrapped.kek_id, wrapped.kek_version)
        destination = (destination_kek_id, destination_kek_version)
        if (active_key.kek_id, active_key.kek_version) != destination:
            raise KeyUnavailableError(KEY_NOT_AVAILABLE_ERROR)
        if active_key.kek_id == wrapped.kek_id:
            raise KeyUnavailableError(KEY_NOT_AVAILABLE_ERROR)
        if (source, destination) not in self._approved_replacements:
            raise KeyUnavailableError(KEY_NOT_AVAILABLE_ERROR)

        return active_key

    def _unwrap_source(
        self, wrapped: WrappedDataKey, context: KeyContext
    ) -> bytes:
        """Return the data key of an allowed rewrap source."""
        # Unwrapping first applies every check to the old wrapped key.
        check_wrapped_data_key(wrapped)
        source = (wrapped.kek_id, wrapped.kek_version)

        return unwrap_for_rewrap(
            self._keyring,
            wrapped,
            context,
            is_quarantine_authorized=source in self._quarantine_sources,
        )
