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
from carelog.security.dev_keyring import DevKeyring
from carelog.security.dev_keyring import check_keyring
from carelog.security.dev_keyring import unwrap_with_keyring
from carelog.security.dev_keyring import wrap_with_key
from carelog.security.key_management import SECRET_CHANGE_ERROR
from carelog.security.key_management import SECRET_COPY_ERROR
from carelog.security.key_management import KeyContext
from carelog.security.key_management import WrappedDataKey


class DevMaintenanceKeyProvider:
    """A maintenance key provider that uses a development keyring.

    The keyring has already checked that the environment is allowed.
    """

    __slots__ = ("_keyring",)

    def __init__(self, *, keyring: DevKeyring) -> None:
        check_keyring(keyring)
        # object.__setattr__ is needed because __setattr__ below refuses.
        object.__setattr__(self, "_keyring", keyring)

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
        """Wrap the same data key again with the active key version."""
        # Unwrapping first applies every check to the old wrapped key.
        plaintext_key = unwrap_with_keyring(self._keyring, wrapped, context)
        # One purpose has only one kek_id, so the logical key stays the same.
        active_key = self._keyring.find_active_key(context.key_purpose)

        return wrap_with_key(active_key, plaintext_key, context)
