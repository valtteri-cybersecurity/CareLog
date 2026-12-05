"""The shared in-memory keys of the development key providers.

NEVER use these keys for real data. The key encryption keys are ordinary bytes
in the memory of the program, which gives none of the protection of a real key
service.

The runtime provider is in dev_key_provider.py and the maintenance provider is
in dev_key_maintenance.py. Both use one DevKeyring.

The keys are never saved. Data that was encrypted with generated keys cannot be
read after the program ends. Separate processes can read each other's data only
if their caller gives them the same keys.

Key lifecycle. The keys of a keyring cannot be changed after it is created. A
change is made by creating a new keyring with a new tuple of keys. Every key has
one of the states of key_lifecycle.py. A purpose may have several kek_ids but at
most one active key, and no version of a kek_id may be above its active version.
A key that is left out cannot be used at all. If a purpose has no active key, no
older key takes its place.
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
from carelog.security.key_lifecycle import APPROVED_KEY_STATES
from carelog.security.key_lifecycle import KEY_STATE_ACTIVE
from carelog.security.key_lifecycle import USABLE_KEY_STATES
from carelog.security.key_lifecycle import is_rewrap_source_state
from carelog.security.key_management import REJECTED_KEY_DATA_ERROR
from carelog.security.key_management import SECRET_CHANGE_ERROR
from carelog.security.key_management import SECRET_COPY_ERROR
from carelog.security.key_management import KeyContext
from carelog.security.key_management import WrappedDataKey
from carelog.security.key_management import check_kek_id
from carelog.security.key_management import check_kek_version
from carelog.security.key_management import check_key_context
from carelog.security.key_management import check_key_purpose
from carelog.security.key_management import check_wrapped_data_key

# The "dev-" prefix is reserved and always rejected for production use.
DEV_PROVIDER_ID = "dev-in-memory"

# The only accepted environment names. Production is deliberately not one.
ALLOWED_ENVIRONMENTS = ("development", "test")

# A wrapped key is the nonce, followed by the encrypted key and its tag.
WRAPPED_KEY_BYTE_LENGTH = NONCE_BYTE_LENGTH + KEY_BYTE_LENGTH + TAG_BYTE_LENGTH

# This label keeps key wrapping separate from every other use of AES-GCM.
WRAP_AAD_LABEL = "carelog-dev-key-wrap-v2"

ENVIRONMENT_TYPE_ERROR = "environment must be str"
ENVIRONMENT_VALUE_ERROR = "development key provider is not allowed here"
KEY_BYTES_TYPE_ERROR = "key_bytes must be bytes"
KEY_BYTES_VALUE_ERROR = "invalid key_bytes length"
KEY_STATE_TYPE_ERROR = "key_state must be str"
KEY_STATE_VALUE_ERROR = "unsupported key_state"
KEYS_TYPE_ERROR = "keys must be a tuple of DevKey"
KEYS_VALUE_ERROR = "invalid development keys"
KEYRING_TYPE_ERROR = "keyring must be DevKeyring"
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
        "_key_state",
    )

    def __init__(
        self,
        *,
        key_purpose: str,
        kek_id: str,
        kek_version: int,
        key_bytes: bytes,
        key_state: str = KEY_STATE_ACTIVE,
    ) -> None:
        check_key_purpose(key_purpose)
        check_kek_id(kek_id)
        check_kek_version(kek_version)
        if type(key_bytes) is not bytes:
            raise TypeError(KEY_BYTES_TYPE_ERROR)
        if len(key_bytes) != KEY_BYTE_LENGTH:
            raise ValueError(KEY_BYTES_VALUE_ERROR)
        if type(key_state) is not str:
            raise TypeError(KEY_STATE_TYPE_ERROR)
        if key_state not in APPROVED_KEY_STATES:
            raise ValueError(KEY_STATE_VALUE_ERROR)

        # object.__setattr__ is needed because __setattr__ below refuses.
        object.__setattr__(self, "_key_purpose", key_purpose)
        object.__setattr__(self, "_kek_id", kek_id)
        object.__setattr__(self, "_kek_version", kek_version)
        object.__setattr__(self, "_key_bytes", key_bytes)
        object.__setattr__(self, "_key_state", key_state)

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
    def key_state(self) -> str:
        """Return the lifecycle state of the key."""
        return self._key_state

    def __repr__(self) -> str:
        # A fixed text keeps the key out of logs and debug output.
        return "DevKey(<hidden>)"

    def __reduce__(self) -> NoReturn:
        # Pickling and copying are refused, because they would duplicate the
        # key and rebuild the object without the checks of __init__.
        raise TypeError(SECRET_COPY_ERROR)


def generate_dev_key(
    *,
    key_purpose: str,
    kek_id: str,
    kek_version: int,
    key_state: str = KEY_STATE_ACTIVE,
) -> DevKey:
    """Return a new development key with random key bytes."""
    return DevKey(
        key_purpose=key_purpose,
        kek_id=kek_id,
        kek_version=kek_version,
        key_bytes=secrets.token_bytes(KEY_BYTE_LENGTH),
        key_state=key_state,
    )


class DevKeyring:
    """A checked set of development keys that stays in memory.

    The environment has no default and nothing is read from environment
    variables or files. The caller must state where the keys are used.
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
    def environment(self) -> str:
        """Return the environment named by the caller."""
        return self._environment

    @property
    def keys(self) -> tuple[DevKey, ...]:
        """Return the keys, for example to build a keyring with more keys."""
        return self._keys

    def __repr__(self) -> str:
        return "DevKeyring(<development and test only>)"

    def __reduce__(self) -> NoReturn:
        # A copy or a pickle of the keyring would duplicate all of its keys.
        raise TypeError(SECRET_COPY_ERROR)

    def find_key(self, kek_id: str, kek_version: int) -> DevKey:
        """Return exactly the requested key version or fail."""
        for key in self.keys:
            if key.kek_id == kek_id and key.kek_version == kek_version:
                return key
        # No other version is tried, because guessing keys is not safe.
        raise KeyUnavailableError(KEY_NOT_AVAILABLE_ERROR)

    def find_active_key(self, key_purpose: str) -> DevKey:
        """Return the one active key of the purpose or fail."""
        for key in self.keys:
            if key.key_purpose != key_purpose:
                continue
            if key.key_state == KEY_STATE_ACTIVE:
                return key
        # Falling back to an older key would silently undo a rotation.
        raise KeyUnavailableError(KEY_NOT_AVAILABLE_ERROR)


def check_keyring(keyring: DevKeyring) -> None:
    """Raise TypeError unless the value is exactly a DevKeyring."""
    if type(keyring) is not DevKeyring:
        raise TypeError(KEYRING_TYPE_ERROR)


def wrap_with_key(
    key: DevKey, plaintext_key: bytes, context: KeyContext
) -> WrappedDataKey:
    """Encrypt a data key with a key encryption key for one context."""
    check_key_context(context)
    # A key of one purpose must never wrap a key of another purpose.
    if key.key_purpose != context.key_purpose:
        raise KeyUnavailableError(KEY_NOT_AVAILABLE_ERROR)

    # A new random nonce for every call, because reusing a nonce with the same
    # key would break AES-GCM. Random nonces are only safe for a limited number
    # of calls per key (NIST gives 2**32). This long-lived key is not counted
    # or rotated automatically, which is acceptable for development use only.
    nonce = secrets.token_bytes(NONCE_BYTE_LENGTH)
    aad = _build_wrap_aad(key, context.scope_id)
    cipher = AESGCM(key.key_bytes)
    ciphertext_and_tag = cipher.encrypt(nonce, plaintext_key, aad)

    return WrappedDataKey(
        provider_id=DEV_PROVIDER_ID,
        kek_id=key.kek_id,
        kek_version=key.kek_version,
        wrapped_key=nonce + ciphertext_and_tag,
    )


def unwrap_with_keyring(
    keyring: DevKeyring, wrapped: WrappedDataKey, context: KeyContext
) -> bytes:
    """Check a wrapped key and decrypt it for the runtime, or reject it."""
    key = _find_wrapping_key(keyring, wrapped, context)
    if key.key_state not in USABLE_KEY_STATES:
        raise KeyUnavailableError(KEY_NOT_AVAILABLE_ERROR)

    # Another scope builds other AAD bytes, so decryption then fails.
    return _decrypt_data_key(key, wrapped.wrapped_key, context.scope_id)


def unwrap_for_rewrap(
    keyring: DevKeyring,
    wrapped: WrappedDataKey,
    context: KeyContext,
    *,
    is_quarantine_authorized: bool,
) -> bytes:
    """Decrypt the source of a simulated rewrap, for maintenance only.

    A real key service does this internally and never releases the data key.
    """
    key = _find_wrapping_key(keyring, wrapped, context)
    is_allowed = is_rewrap_source_state(
        key.key_state, is_quarantine_authorized=is_quarantine_authorized
    )
    if not is_allowed:
        raise KeyUnavailableError(KEY_NOT_AVAILABLE_ERROR)

    return _decrypt_data_key(key, wrapped.wrapped_key, context.scope_id)


def _find_wrapping_key(
    keyring: DevKeyring, wrapped: WrappedDataKey, context: KeyContext
) -> DevKey:
    """Return the key that a stored wrapped key names, or reject it."""
    check_wrapped_data_key(wrapped)
    check_key_context(context)
    if wrapped.provider_id != DEV_PROVIDER_ID:
        raise EncryptedDataError(REJECTED_KEY_DATA_ERROR)

    key = keyring.find_key(wrapped.kek_id, wrapped.kek_version)
    # A key of one purpose must never open data of another purpose.
    if key.key_purpose != context.key_purpose:
        raise EncryptedDataError(REJECTED_KEY_DATA_ERROR)

    return key


def _check_environment(environment: str) -> None:
    """Raise an error unless the environment is development or test."""
    if type(environment) is not str:
        raise TypeError(ENVIRONMENT_TYPE_ERROR)
    # Only exact names are accepted, so an unknown name is refused.
    if environment not in ALLOWED_ENVIRONMENTS:
        raise ValueError(ENVIRONMENT_VALUE_ERROR)


def _check_keys(keys: tuple[DevKey, ...]) -> None:
    """Raise an error unless the keys form a clear and safe set."""
    # A tuple cannot be changed later, so the keyring is safe to share.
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
    _check_active_epochs(keys)


def _check_key_pair(first: DevKey, second: DevKey) -> None:
    """Raise ValueError if two keys of one keyring conflict."""
    same_id = first.kek_id == second.kek_id
    same_purpose = first.key_purpose == second.key_purpose

    # One kek_id belongs to only one purpose.
    if same_id and not same_purpose:
        raise ValueError(KEYS_VALUE_ERROR)
    # One purpose has at most one active key.
    both_active = (
        first.key_state == KEY_STATE_ACTIVE
        and second.key_state == KEY_STATE_ACTIVE
    )
    if same_purpose and both_active:
        raise ValueError(KEYS_VALUE_ERROR)
    # Each version of a key may be listed only once.
    if same_id and first.kek_version == second.kek_version:
        raise ValueError(KEYS_VALUE_ERROR)
    # Every purpose and version needs its own independent key bytes.
    if first.key_bytes == second.key_bytes:
        raise ValueError(KEYS_VALUE_ERROR)


def _check_active_epochs(keys: tuple[DevKey, ...]) -> None:
    """Raise ValueError if a version is above the active one of its kek_id."""
    for active_key in keys:
        if active_key.key_state != KEY_STATE_ACTIVE:
            continue
        for other_key in keys:
            if other_key.kek_id != active_key.kek_id:
                continue
            if other_key.kek_version > active_key.kek_version:
                raise ValueError(KEYS_VALUE_ERROR)


def _build_wrap_aad(key: DevKey, scope_id: bytes) -> bytes:
    """Return the data that ties a wrapped key to its key and context."""
    # The "|" separator cannot occur in any of the parts, so two different
    # sets of values can never produce the same bytes. The raw scope bytes
    # could contain it, so they are written as hexadecimal text.
    parts = [
        WRAP_AAD_LABEL,
        DEV_PROVIDER_ID,
        key.kek_id,
        str(key.kek_version),
        key.key_purpose,
        scope_id.hex(),
    ]
    return "|".join(parts).encode("ascii")


def _decrypt_data_key(
    key: DevKey, wrapped_key: bytes, scope_id: bytes
) -> bytes:
    """Decrypt a wrapped data key or reject it."""
    if len(wrapped_key) != WRAPPED_KEY_BYTE_LENGTH:
        raise EncryptedDataError(REJECTED_KEY_DATA_ERROR)

    nonce = wrapped_key[:NONCE_BYTE_LENGTH]
    ciphertext_and_tag = wrapped_key[NONCE_BYTE_LENGTH:]
    aad = _build_wrap_aad(key, scope_id)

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
