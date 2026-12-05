"""An in-memory key provider for development and tests only.

NEVER use this provider for real data. Its key encryption keys are ordinary
bytes in the memory of the application, which gives none of the protection of a
real key service.

The keys are never saved. Data that was encrypted with generated keys cannot be
read after the program ends. Separate processes can read each other's data only
if their caller gives them the same keys.

Key lifecycle. The keys of a provider cannot be changed after it is created. A
change is made by creating a new provider with a new tuple of keys.

    active      the highest version of a key. It wraps and unwraps.
    older       a lower version. It only unwraps.
    retired     a version created with retired=True. It cannot be used.
    removed     a version that is left out. It cannot be used.

If the highest version is retired, no older version takes its place.
"""

import secrets
from typing import NoReturn

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from carelog.security.aead import KEY_BYTE_LENGTH
from carelog.security.aead import NONCE_BYTE_LENGTH
from carelog.security.aead import TAG_BYTE_LENGTH
from carelog.security.errors import EncryptedDataError
from carelog.security.errors import KeyUnavailableError
from carelog.security.key_management import REJECTED_KEY_DATA_ERROR
from carelog.security.key_management import SECRET_CHANGE_ERROR
from carelog.security.key_management import SECRET_COPY_ERROR
from carelog.security.key_management import GeneratedDataKey
from carelog.security.key_management import WrappedDataKey
from carelog.security.key_management import check_kek_id
from carelog.security.key_management import check_kek_version
from carelog.security.key_management import check_key_purpose
from carelog.security.key_management import check_wrapped_data_key

# The "dev-" prefix is reserved and always rejected for production use.
DEV_PROVIDER_ID = "dev-in-memory"

# The only accepted environment names. Production is deliberately not one.
ALLOWED_ENVIRONMENTS = ("development", "test")

# A wrapped key is the nonce, followed by the encrypted key and its tag.
WRAPPED_KEY_BYTE_LENGTH = NONCE_BYTE_LENGTH + KEY_BYTE_LENGTH + TAG_BYTE_LENGTH

# This label keeps key wrapping separate from every other use of AES-GCM.
WRAP_AAD_LABEL = "carelog-dev-key-wrap-v1"

ENVIRONMENT_TYPE_ERROR = "environment must be str"
ENVIRONMENT_VALUE_ERROR = "development key provider is not allowed here"
KEY_BYTES_TYPE_ERROR = "key_bytes must be bytes"
KEY_BYTES_VALUE_ERROR = "invalid key_bytes length"
RETIRED_TYPE_ERROR = "retired must be bool"
KEYS_TYPE_ERROR = "keys must be a tuple of DevKey"
KEYS_VALUE_ERROR = "invalid development keys"
KEY_NOT_AVAILABLE_ERROR = "key is not available"


class DevKey:
    """One version of one development key encryption key."""

    # A plain class with __slots__ has no __dict__ and is not a dataclass, so
    # general tools such as vars(), asdict() or a JSON encoder cannot collect
    # the key from it.
    __slots__ = (
        "_key_purpose",
        "_kek_id",
        "_kek_version",
        "_key_bytes",
        "_retired",
    )

    def __init__(
        self,
        *,
        key_purpose: str,
        kek_id: str,
        kek_version: int,
        key_bytes: bytes,
        retired: bool = False,
    ) -> None:
        check_key_purpose(key_purpose)
        check_kek_id(kek_id)
        check_kek_version(kek_version)
        if type(key_bytes) is not bytes:
            raise TypeError(KEY_BYTES_TYPE_ERROR)
        if len(key_bytes) != KEY_BYTE_LENGTH:
            raise ValueError(KEY_BYTES_VALUE_ERROR)
        if type(retired) is not bool:
            raise TypeError(RETIRED_TYPE_ERROR)

        # object.__setattr__ is needed because __setattr__ below refuses.
        object.__setattr__(self, "_key_purpose", key_purpose)
        object.__setattr__(self, "_kek_id", kek_id)
        object.__setattr__(self, "_kek_version", kek_version)
        object.__setattr__(self, "_key_bytes", key_bytes)
        object.__setattr__(self, "_retired", retired)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        # The values were checked in __init__, so no later change is allowed.
        raise AttributeError(SECRET_CHANGE_ERROR)

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError(SECRET_CHANGE_ERROR)

    @property
    def key_purpose(self) -> str:
        """Return the only purpose this key may be used for."""
        return self._key_purpose

    @property
    def kek_id(self) -> str:
        """Return the id of the logical key."""
        return self._kek_id

    @property
    def kek_version(self) -> int:
        """Return the version of the key."""
        return self._kek_version

    @property
    def key_bytes(self) -> bytes:
        """Return the secret key bytes."""
        return self._key_bytes

    @property
    def retired(self) -> bool:
        """Tell whether this version may no longer be used."""
        return self._retired

    def __repr__(self) -> str:
        # A fixed text keeps the key out of logs and debug output.
        return "DevKey(<hidden>)"

    def __reduce__(self) -> NoReturn:
        # Pickling and copying are refused, because they would duplicate the
        # key and rebuild the object without the checks of __init__.
        raise TypeError(SECRET_COPY_ERROR)


def generate_dev_key(
    *, key_purpose: str, kek_id: str, kek_version: int
) -> DevKey:
    """Return a new development key with random key bytes."""
    return DevKey(
        key_purpose=key_purpose,
        kek_id=kek_id,
        kek_version=kek_version,
        key_bytes=secrets.token_bytes(KEY_BYTE_LENGTH),
    )


class DevKeyProvider:
    """A key provider that keeps its keys in memory.

    The environment has no default and nothing is read from environment
    variables or files. The caller must state where the provider is used.
    """

    __slots__ = ("_environment", "_keys")

    def __init__(self, *, environment: str, keys: tuple[DevKey, ...]) -> None:
        _check_environment(environment)
        _check_keys(keys)
        object.__setattr__(self, "_environment", environment)
        object.__setattr__(self, "_keys", keys)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        # The values were checked in __init__, so no later change is allowed.
        raise AttributeError(SECRET_CHANGE_ERROR)

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError(SECRET_CHANGE_ERROR)

    @property
    def provider_id(self) -> str:
        """Return the fixed id, which cannot be given to the constructor."""
        return DEV_PROVIDER_ID

    @property
    def environment(self) -> str:
        """Return the environment named by the caller."""
        return self._environment

    @property
    def keys(self) -> tuple[DevKey, ...]:
        """Return the keys, for example to build a provider with more keys."""
        return self._keys

    def __repr__(self) -> str:
        return "DevKeyProvider(<development and test only>)"

    def __reduce__(self) -> NoReturn:
        # A copy or a pickle of the provider would duplicate all of its keys.
        raise TypeError(SECRET_COPY_ERROR)

    def create_data_key(self, *, key_purpose: str) -> GeneratedDataKey:
        """Return a new random data key, wrapped with the active key."""
        check_key_purpose(key_purpose)
        active_key = self._find_active_key(key_purpose)

        plaintext_key = secrets.token_bytes(KEY_BYTE_LENGTH)
        wrapped = _wrap(active_key, plaintext_key)

        return GeneratedDataKey(plaintext_key=plaintext_key, wrapped=wrapped)

    def unwrap_data_key(
        self, wrapped: WrappedDataKey, *, key_purpose: str
    ) -> bytes:
        """Return the plaintext data key if the purpose is permitted."""
        check_wrapped_data_key(wrapped)
        check_key_purpose(key_purpose)
        if wrapped.provider_id != self.provider_id:
            raise EncryptedDataError(REJECTED_KEY_DATA_ERROR)

        key = self._find_key(wrapped.kek_id, wrapped.kek_version)
        # A key of one purpose must never open data of another purpose.
        if key.key_purpose != key_purpose:
            raise EncryptedDataError(REJECTED_KEY_DATA_ERROR)
        if key.retired:
            raise KeyUnavailableError(KEY_NOT_AVAILABLE_ERROR)

        return _unwrap(key, wrapped.wrapped_key)

    def rewrap_data_key(
        self, wrapped: WrappedDataKey, *, key_purpose: str
    ) -> WrappedDataKey:
        """Wrap the same data key again with the active key version."""
        # Unwrapping first applies every check to the old wrapped key.
        plaintext_key = self.unwrap_data_key(wrapped, key_purpose=key_purpose)
        # One purpose has only one kek_id, so the logical key stays the same.
        active_key = self._find_active_key(key_purpose)

        return _wrap(active_key, plaintext_key)

    def _find_key(self, kek_id: str, kek_version: int) -> DevKey:
        """Return exactly the requested key version or fail."""
        for key in self.keys:
            if key.kek_id == kek_id and key.kek_version == kek_version:
                return key
        # No other version is tried, because guessing keys is not safe.
        raise KeyUnavailableError(KEY_NOT_AVAILABLE_ERROR)

    def _find_active_key(self, key_purpose: str) -> DevKey:
        """Return the highest key version of the purpose or fail."""
        active_key = None
        for key in self.keys:
            if key.key_purpose != key_purpose:
                continue
            if active_key is None or key.kek_version > active_key.kek_version:
                active_key = key

        if active_key is None:
            raise KeyUnavailableError(KEY_NOT_AVAILABLE_ERROR)
        # Falling back to an older version would silently undo a rotation.
        if active_key.retired:
            raise KeyUnavailableError(KEY_NOT_AVAILABLE_ERROR)

        return active_key


def _check_environment(environment: str) -> None:
    """Raise an error unless the environment is development or test."""
    if type(environment) is not str:
        raise TypeError(ENVIRONMENT_TYPE_ERROR)
    # Only exact names are accepted, so an unknown name is refused.
    if environment not in ALLOWED_ENVIRONMENTS:
        raise ValueError(ENVIRONMENT_VALUE_ERROR)


def _check_keys(keys: tuple[DevKey, ...]) -> None:
    """Raise an error unless the keys form a clear and safe set."""
    # A tuple cannot be changed later, so the provider is safe to share.
    if type(keys) is not tuple:
        raise TypeError(KEYS_TYPE_ERROR)
    if len(keys) == 0:
        raise ValueError(KEYS_VALUE_ERROR)

    checked_keys = []
    for key in keys:
        if type(key) is not DevKey:
            raise TypeError(KEYS_TYPE_ERROR)
        for other_key in checked_keys:
            _check_key_pair(key, other_key)
        checked_keys.append(key)


def _check_key_pair(first: DevKey, second: DevKey) -> None:
    """Raise ValueError if two keys of one provider conflict."""
    same_id = first.kek_id == second.kek_id
    same_purpose = first.key_purpose == second.key_purpose

    # One kek_id belongs to only one purpose.
    if same_id and not same_purpose:
        raise ValueError(KEYS_VALUE_ERROR)
    # One purpose has only one kek_id.
    if same_purpose and not same_id:
        raise ValueError(KEYS_VALUE_ERROR)
    # Each version of a key may be listed only once.
    if same_id and first.kek_version == second.kek_version:
        raise ValueError(KEYS_VALUE_ERROR)
    # Every purpose and version needs its own independent key bytes.
    if first.key_bytes == second.key_bytes:
        raise ValueError(KEYS_VALUE_ERROR)


def _build_wrap_aad(key: DevKey) -> bytes:
    """Return the data that ties a wrapped key to its exact key and purpose."""
    # The "|" separator cannot occur in any of the parts, so two different
    # sets of values can never produce the same bytes.
    parts = [
        WRAP_AAD_LABEL,
        DEV_PROVIDER_ID,
        key.kek_id,
        str(key.kek_version),
        key.key_purpose,
    ]
    return "|".join(parts).encode("ascii")


def _wrap(key: DevKey, plaintext_key: bytes) -> WrappedDataKey:
    """Encrypt a data key with a key encryption key."""
    # A new random nonce for every call, because reusing a nonce with the same
    # key would break AES-GCM. Random nonces are only safe for a limited number
    # of calls per key (NIST gives 2**32). This long-lived key is not counted
    # or rotated automatically, which is acceptable for development use only.
    nonce = secrets.token_bytes(NONCE_BYTE_LENGTH)
    aad = _build_wrap_aad(key)
    cipher = AESGCM(key.key_bytes)
    ciphertext_and_tag = cipher.encrypt(nonce, plaintext_key, aad)

    return WrappedDataKey(
        provider_id=DEV_PROVIDER_ID,
        kek_id=key.kek_id,
        kek_version=key.kek_version,
        wrapped_key=nonce + ciphertext_and_tag,
    )


def _unwrap(key: DevKey, wrapped_key: bytes) -> bytes:
    """Decrypt a wrapped data key or reject it."""
    if len(wrapped_key) != WRAPPED_KEY_BYTE_LENGTH:
        raise EncryptedDataError(REJECTED_KEY_DATA_ERROR)

    nonce = wrapped_key[:NONCE_BYTE_LENGTH]
    ciphertext_and_tag = wrapped_key[NONCE_BYTE_LENGTH:]
    aad = _build_wrap_aad(key)

    plaintext_key = None
    try:
        plaintext_key = AESGCM(key.key_bytes).decrypt(
            nonce, ciphertext_and_tag, aad
        )
    except InvalidTag:
        # The new error is raised below, outside this block, so that the
        # library error is not attached to it in the exception chain.
        pass

    if plaintext_key is None:
        raise EncryptedDataError(REJECTED_KEY_DATA_ERROR)

    return plaintext_key
