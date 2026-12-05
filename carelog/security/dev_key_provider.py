"""An in-memory runtime key provider for development and tests only.

NEVER use this provider for real data. See dev_keyring.py for the keys and
their lifecycle.

This provider can only create and unwrap data keys. Rewrapping is offered by
dev_key_maintenance.py, which the application runtime must not import.
"""

import secrets
from typing import NoReturn

from carelog.security.aead import KEY_BYTE_LENGTH
from carelog.security.dev_keyring import DEV_PROVIDER_ID
from carelog.security.dev_keyring import DevKeyring
from carelog.security.dev_keyring import check_keyring
from carelog.security.dev_keyring import unwrap_with_keyring
from carelog.security.dev_keyring import wrap_with_key
from carelog.security.key_management import SECRET_CHANGE_ERROR
from carelog.security.key_management import SECRET_COPY_ERROR
from carelog.security.key_management import GeneratedDataKey
from carelog.security.key_management import KeyContext
from carelog.security.key_management import WrappedDataKey
from carelog.security.key_management import check_key_context


class DevKeyProvider:
    """A runtime key provider that uses the keys of a development keyring.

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
        return "DevKeyProvider(<development and test only>)"

    def __reduce__(self) -> NoReturn:
        # A copy or a pickle of the provider would duplicate all of its keys.
        raise TypeError(SECRET_COPY_ERROR)

    def create_data_key(self, *, context: KeyContext) -> GeneratedDataKey:
        """Return a new random data key, wrapped with the active key."""
        check_key_context(context)
        active_key = self._keyring.find_active_key(context.key_purpose)

        plaintext_key = secrets.token_bytes(KEY_BYTE_LENGTH)
        wrapped = wrap_with_key(active_key, plaintext_key, context)

        return GeneratedDataKey(plaintext_key=plaintext_key, wrapped=wrapped)

    def unwrap_data_key(
        self, wrapped: WrappedDataKey, *, context: KeyContext
    ) -> bytes:
        """Return the plaintext data key if the context is permitted."""
        return unwrap_with_keyring(self._keyring, wrapped, context)
