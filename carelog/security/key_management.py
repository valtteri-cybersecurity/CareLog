"""The key management boundary of CareLog.

CareLog uses envelope encryption. Every stored value is encrypted with its own
data encryption key (DEK). A key encryption key (KEK) that is held by a key
provider wraps, which means encrypts, that DEK. Only the wrapped DEK is stored.

This module only describes what a key provider must do for the running
application: create a data key and unwrap one. Rewrapping is a separate
maintenance capability in key_maintenance.py, which the application runtime
must not import. Neither module encrypts application data or knows anything
about files, databases or cloud services. The application receives a provider
from its configuration and calls it through the "checked" functions below, so
that one provider can be replaced by another without changing how data is
encrypted.

Every provider call takes a KeyContext, which states the scope and the purpose
of the key. For business data the scope id is an immutable random crypto scope
of one deployment and organization pair. Both values must come from trusted
server state and never from a request or from the stored wrapped key.

Error contract:

    TypeError, ValueError   the calling code passed a wrong argument
    EncryptedDataError      wrapped key data or its metadata was rejected
    KeyUnavailableError     a key or the key provider cannot be used

Values read from storage must be turned into objects with
wrapped_data_key_from_storage, so that damaged data is not reported as a
programming error. A well-formed but unknown kek_id or version is a
KeyUnavailableError, because a removed key and changed metadata look the same.
A service must therefore give the same generic response for EncryptedDataError
and KeyUnavailableError.

Rules for every provider adapter:

    - Translate the errors of the backend into the two security errors, and do
      not attach the backend error or its response to them.
    - Validate every backend response before building a result object. A bad
      response is a KeyUnavailableError, not a TypeError or ValueError.
    - Bind every wrapped key to the scope id and the purpose of its context, so
      that it cannot be used with another context.

How a later AWS KMS adapter could map onto this boundary. These points are
unverified assumptions that must be checked against the AWS documentation:

    create_data_key    GenerateDataKey with KeySpec AES_256
    unwrap_data_key    Decrypt, always with an explicit KeyId
    rewrap_data_key    ReEncrypt, with explicit source and destination keys.
                       It must not require the application to have Decrypt
                       permission. This must be proven with IAM tests. The
                       adapter verifies the source and destination key ids that
                       are returned.
    EncryptionContext  a fixed application name, the opaque scope id, the key
                       purpose and the name of the wrapping profile. Scope and
                       purpose come from the KeyContext and are the same on
                       both sides of a rewrap. It may appear in AWS audit logs,
                       so it holds no record ids and no personal data.
    kek_id             a short alias. The adapter's configuration maps it to
                       the full key ARN, which does not fit this grammar.
    kek_version        AWS can rotate key material without telling the caller.
                       The number then does not identify key material. It
                       would only count which configured KMS key the alias
                       points to, so rewrapping may keep the same number.
    wrapped_key        the CiphertextBlob, assumed to fit the size limit
"""

import hmac
from collections.abc import Mapping
from dataclasses import dataclass
from dataclasses import field
from typing import NoReturn
from typing import Protocol

from carelog.security.aad import PURPOSE_AUTHENTICATOR_SEED
from carelog.security.aad import PURPOSE_BUSINESS_FIELD
from carelog.security.aad import SCOPE_ID_BYTE_LENGTH
from carelog.security.aad import SCOPE_ID_TYPE_ERROR
from carelog.security.aad import SCOPE_ID_VALUE_ERROR
from carelog.security.aead import KEY_BYTE_LENGTH
from carelog.security.errors import EncryptedDataError
from carelog.security.errors import KeyUnavailableError

# Each purpose has its own key encryption key. The names match the purpose ids
# of the additional authenticated data in aad.py.
KEY_PURPOSE_BUSINESS_FIELD = "business-field"
KEY_PURPOSE_AUTHENTICATOR_SEED = "authenticator-seed"
APPROVED_KEY_PURPOSES = frozenset(
    {
        KEY_PURPOSE_BUSINESS_FIELD,
        KEY_PURPOSE_AUTHENTICATOR_SEED,
    }
)

# Provider ids and key ids are short names chosen in server configuration. A
# narrow set of characters keeps them safe to store and to compare.
MAX_ALIAS_LENGTH = 64
ALIAS_FIRST_CHARACTERS = "abcdefghijklmnopqrstuvwxyz"
ALIAS_CHARACTERS = ALIAS_FIRST_CHARACTERS + "0123456789-"

# Provider ids that start like this are reserved for providers that must never
# protect production data.
NON_PRODUCTION_ID_PREFIXES = ("dev-", "test-")

# Key versions start at 1. The upper limit is the largest value of a
# PostgreSQL integer column.
MIN_KEK_VERSION = 1
MAX_KEK_VERSION = 2**31 - 1

MIN_WRAPPED_KEY_BYTE_LENGTH = 1
MAX_WRAPPED_KEY_BYTE_LENGTH = 4096

# Error messages are fixed so that keys and input values never appear in them.
PROVIDER_ID_TYPE_ERROR = "provider_id must be str"
PROVIDER_ID_VALUE_ERROR = "invalid provider_id"
KEK_ID_TYPE_ERROR = "kek_id must be str"
KEK_ID_VALUE_ERROR = "invalid kek_id"
KEK_VERSION_TYPE_ERROR = "kek_version must be int"
KEK_VERSION_VALUE_ERROR = "invalid kek_version"
WRAPPED_KEY_TYPE_ERROR = "wrapped_key must be bytes"
WRAPPED_KEY_VALUE_ERROR = "invalid wrapped_key length"
DATA_KEY_TYPE_ERROR = "plaintext_key must be bytes"
DATA_KEY_VALUE_ERROR = "invalid plaintext_key length"
WRAPPED_TYPE_ERROR = "wrapped must be WrappedDataKey"
KEY_PURPOSE_TYPE_ERROR = "key_purpose must be str"
KEY_PURPOSE_VALUE_ERROR = "unsupported key_purpose"
KEY_CONTEXT_TYPE_ERROR = "context must be KeyContext"
KEY_CONTEXT_VALUE_ERROR = "incomplete key context"
PURPOSE_ID_TYPE_ERROR = "purpose_id must be int"
PURPOSE_ID_VALUE_ERROR = "unsupported purpose_id"
APPROVED_PROVIDERS_TYPE_ERROR = "approved_providers must be a mapping"
ADAPTER_TYPE_ERROR = "approved adapter must be a class"
SECRET_CHANGE_ERROR = "key objects cannot be changed"
SECRET_COPY_ERROR = "objects holding keys cannot be pickled or copied"
REJECTED_KEY_DATA_ERROR = "wrapped key data was rejected"
PROVIDER_RESPONSE_ERROR = "key provider returned an unusable response"
PROVIDER_UNUSABLE_ERROR = "key provider is not usable"
PROVIDER_NOT_APPROVED_ERROR = "key provider is not approved for production"


@dataclass(frozen=True, kw_only=True)
class KeyContext:
    """The scope and the purpose that a data key belongs to.

    The scope id is exactly 16 bytes and not all zero. The object cannot be
    changed after it is created.
    """

    scope_id: bytes
    key_purpose: str

    def __post_init__(self) -> None:
        self.check_values()

    def check_values(self) -> None:
        """Raise TypeError or ValueError unless every value is acceptable.

        Unpickling creates an object without calling __post_init__, so
        check_key_context calls this again.
        """
        _check_scope_id(self.scope_id)
        check_key_purpose(self.key_purpose)


@dataclass(frozen=True, kw_only=True)
class WrappedDataKey:
    """A wrapped data key and the information needed to unwrap it.

    These four values are stored next to the encrypted data. The object cannot
    be changed after it is created.
    """

    provider_id: str
    kek_id: str
    kek_version: int
    # Wrapped bytes are encrypted, but they are still kept out of logs.
    wrapped_key: bytes = field(repr=False)

    def __post_init__(self) -> None:
        self.check_values()

    def check_values(self) -> None:
        """Raise TypeError or ValueError unless every value is acceptable.

        Unpickling creates an object without calling __post_init__, so the
        checked functions call this again.
        """
        check_provider_id(self.provider_id)
        check_kek_id(self.kek_id)
        check_kek_version(self.kek_version)
        _check_wrapped_key(self.wrapped_key)


class GeneratedDataKey:
    """A new data key in both its plaintext and its wrapped form.

    Use the plaintext key for one encryption only and never store it.
    """

    # This is a plain class with __slots__ on purpose. The object has no
    # __dict__ and is not a dataclass, so general tools such as vars(),
    # asdict() or a JSON encoder cannot collect the key from it.
    __slots__ = ("_plaintext_key", "_wrapped")

    def __init__(
        self, *, plaintext_key: bytes, wrapped: WrappedDataKey
    ) -> None:
        _check_data_key(plaintext_key)
        check_wrapped_data_key(wrapped)
        # object.__setattr__ is needed because __setattr__ below refuses.
        object.__setattr__(self, "_plaintext_key", plaintext_key)
        object.__setattr__(self, "_wrapped", wrapped)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        # The values were checked in __init__, so no later change is allowed.
        raise AttributeError(SECRET_CHANGE_ERROR)

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError(SECRET_CHANGE_ERROR)

    @property
    def plaintext_key(self) -> bytes:
        """Return the secret data key."""
        return self._plaintext_key

    @property
    def wrapped(self) -> WrappedDataKey:
        """Return the wrapped form of the data key."""
        return self._wrapped

    def __repr__(self) -> str:
        # A fixed text keeps the key out of logs and debug output.
        return "GeneratedDataKey(<hidden>)"

    def __reduce__(self) -> NoReturn:
        # Pickling and copying are refused, because they would duplicate the
        # key and rebuild the object without the checks of __init__.
        raise TypeError(SECRET_COPY_ERROR)


class RuntimeKeyProvider(Protocol):
    """What a key provider of the running application must offer.

    A class does not need to inherit from this one. It only needs to have the
    same property and methods.
    """

    @property
    def provider_id(self) -> str:
        """Return the name that is stored with every key of this provider."""

    def create_data_key(self, *, context: KeyContext) -> GeneratedDataKey:
        """Return a new random data key, wrapped with the active key."""

    def unwrap_data_key(
        self, wrapped: WrappedDataKey, *, context: KeyContext
    ) -> bytes:
        """Return the plaintext data key if the context is permitted."""


def wrapped_data_key_from_storage(
    *,
    provider_id: str,
    kek_id: str,
    kek_version: int,
    wrapped_key: bytes,
) -> WrappedDataKey:
    """Build a WrappedDataKey from values that were read from storage.

    Values of a wrong type or form mean that the stored data was damaged or
    changed, so they raise EncryptedDataError. Well-formed values that name a
    missing kek_id or version are only noticed by the provider, which raises
    KeyUnavailableError. A service must give the same generic response for
    both.
    """
    wrapped = None
    try:
        wrapped = WrappedDataKey(
            provider_id=provider_id,
            kek_id=kek_id,
            kek_version=kek_version,
            wrapped_key=wrapped_key,
        )
    except (TypeError, ValueError):
        # The new error is raised below, outside this block, so that the first
        # error is not attached to it in the exception chain.
        pass

    if wrapped is None:
        raise EncryptedDataError(REJECTED_KEY_DATA_ERROR)

    return wrapped


def create_checked_data_key(
    provider: RuntimeKeyProvider, *, context: KeyContext
) -> GeneratedDataKey:
    """Ask the provider for a new data key and check the answer."""
    provider_id = read_provider_id(provider)
    check_key_context(context)

    generated = provider.create_data_key(context=context)

    # Check the contents again and do not rely only on the constructor.
    if not _is_valid_generated_data_key(generated):
        raise KeyUnavailableError(PROVIDER_RESPONSE_ERROR)
    if generated.wrapped.provider_id != provider_id:
        raise KeyUnavailableError(PROVIDER_RESPONSE_ERROR)

    return generated


def unwrap_checked_data_key(
    provider: RuntimeKeyProvider,
    wrapped: WrappedDataKey,
    *,
    context: KeyContext,
) -> bytes:
    """Unwrap a stored data key and check the answer."""
    provider_id = read_provider_id(provider)
    check_stored_key_request(provider_id, wrapped, context)

    plaintext_key = provider.unwrap_data_key(wrapped, context=context)

    # An unusable key must never reach the encryption code.
    if not _is_usable_data_key(plaintext_key):
        raise KeyUnavailableError(PROVIDER_RESPONSE_ERROR)

    return plaintext_key


def require_production_provider(
    provider: object, *, approved_providers: Mapping[str, type]
) -> None:
    """Raise KeyUnavailableError unless the provider may be used in production.

    This works for runtime and maintenance adapters. approved_providers maps
    each approved provider id to the exact adapter class that this program may
    use. It must come from trusted server code and configuration. No provider
    is approved yet, so an empty mapping rejects every provider. Production
    startup code must call this before it handles any data.
    """
    _check_approved_providers(approved_providers)
    provider_id = read_provider_id(provider)

    # This is checked first, so that a configuration mistake cannot approve a
    # development or test provider.
    if provider_id.startswith(NON_PRODUCTION_ID_PREFIXES):
        raise KeyUnavailableError(PROVIDER_NOT_APPROVED_ERROR)
    if provider_id not in approved_providers:
        raise KeyUnavailableError(PROVIDER_NOT_APPROVED_ERROR)
    # An id is only a name that any class can claim. The exact class must match
    # too, and subclasses are not accepted.
    if type(provider) is not approved_providers[provider_id]:
        raise KeyUnavailableError(PROVIDER_NOT_APPROVED_ERROR)


def key_purpose_for_id(purpose_id: int) -> str:
    """Return the key purpose that belongs to an AAD purpose id."""
    # Check the type first, because True would otherwise be equal to 1.
    if type(purpose_id) is not int:
        raise TypeError(PURPOSE_ID_TYPE_ERROR)
    if purpose_id == PURPOSE_BUSINESS_FIELD:
        return KEY_PURPOSE_BUSINESS_FIELD
    if purpose_id == PURPOSE_AUTHENTICATOR_SEED:
        return KEY_PURPOSE_AUTHENTICATOR_SEED
    raise ValueError(PURPOSE_ID_VALUE_ERROR)


def check_key_purpose(key_purpose: str) -> None:
    """Raise an error unless the key purpose is one of the approved ones."""
    if type(key_purpose) is not str:
        raise TypeError(KEY_PURPOSE_TYPE_ERROR)
    if key_purpose not in APPROVED_KEY_PURPOSES:
        raise ValueError(KEY_PURPOSE_VALUE_ERROR)


def check_key_context(context: KeyContext) -> None:
    """Raise an error unless the value is a complete and valid KeyContext.

    A value that is not exactly a KeyContext raises TypeError. An object that
    was built without __init__ raises TypeError or ValueError.
    """
    if type(context) is not KeyContext:
        raise TypeError(KEY_CONTEXT_TYPE_ERROR)

    is_complete = True
    try:
        context.check_values()
    except AttributeError:
        # A value was never set at all.
        is_complete = False
    if not is_complete:
        raise ValueError(KEY_CONTEXT_VALUE_ERROR)


def check_provider_id(provider_id: str) -> None:
    """Raise an error unless the value is a well-formed provider id."""
    _check_alias(provider_id, PROVIDER_ID_TYPE_ERROR, PROVIDER_ID_VALUE_ERROR)


def check_kek_id(kek_id: str) -> None:
    """Raise an error unless the value is a well-formed key id."""
    _check_alias(kek_id, KEK_ID_TYPE_ERROR, KEK_ID_VALUE_ERROR)


def check_kek_version(kek_version: int) -> None:
    """Raise an error unless the value is a usable key version number."""
    if type(kek_version) is not int:
        raise TypeError(KEK_VERSION_TYPE_ERROR)
    if kek_version < MIN_KEK_VERSION:
        raise ValueError(KEK_VERSION_VALUE_ERROR)
    if kek_version > MAX_KEK_VERSION:
        raise ValueError(KEK_VERSION_VALUE_ERROR)


def check_wrapped_data_key(wrapped: WrappedDataKey) -> None:
    """Raise TypeError unless the value is exactly a WrappedDataKey."""
    if type(wrapped) is not WrappedDataKey:
        raise TypeError(WRAPPED_TYPE_ERROR)


def check_stored_key_request(
    provider_id: str, wrapped: WrappedDataKey, context: KeyContext
) -> None:
    """Check the input of a call that sends a stored key to a provider.

    provider_id is the id of the provider that is going to be called.
    """
    check_wrapped_data_key(wrapped)
    check_key_context(context)
    if not is_valid_wrapped_data_key(wrapped):
        raise EncryptedDataError(REJECTED_KEY_DATA_ERROR)
    # Stored data must never decide which provider is used.
    if wrapped.provider_id != provider_id:
        raise EncryptedDataError(REJECTED_KEY_DATA_ERROR)


def is_valid_wrapped_data_key(wrapped: object) -> bool:
    """Tell whether the value is a WrappedDataKey with acceptable values."""
    if type(wrapped) is not WrappedDataKey:
        return False
    try:
        wrapped.check_values()
    except (AttributeError, TypeError, ValueError):
        # AttributeError means that a value was never set at all.
        return False
    return True


def read_provider_id(provider: object) -> str:
    """Return the id of the provider or fail if the id is not usable."""
    is_valid = True
    try:
        # Read the id once, so that the checked value is also the value used.
        provider_id = provider.provider_id
        check_provider_id(provider_id)
    except (AttributeError, TypeError, ValueError):
        is_valid = False
    # A bad or missing id is a provider problem and says nothing about stored
    # data.
    if not is_valid:
        raise KeyUnavailableError(PROVIDER_UNUSABLE_ERROR)

    return provider_id


def _check_scope_id(scope_id: bytes) -> None:
    """Raise an error unless the scope id is usable."""
    if type(scope_id) is not bytes:
        raise TypeError(SCOPE_ID_TYPE_ERROR)
    if len(scope_id) != SCOPE_ID_BYTE_LENGTH:
        raise ValueError(SCOPE_ID_VALUE_ERROR)
    # A scope of only zero bytes usually means that it was never set.
    if scope_id == bytes(SCOPE_ID_BYTE_LENGTH):
        raise ValueError(SCOPE_ID_VALUE_ERROR)


def _check_alias(value: str, type_error: str, value_error: str) -> None:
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


def _check_wrapped_key(wrapped_key: bytes) -> None:
    """Raise an error unless the wrapped bytes are within the size limits."""
    if type(wrapped_key) is not bytes:
        raise TypeError(WRAPPED_KEY_TYPE_ERROR)
    if len(wrapped_key) < MIN_WRAPPED_KEY_BYTE_LENGTH:
        raise ValueError(WRAPPED_KEY_VALUE_ERROR)
    if len(wrapped_key) > MAX_WRAPPED_KEY_BYTE_LENGTH:
        raise ValueError(WRAPPED_KEY_VALUE_ERROR)


def _check_data_key(plaintext_key: bytes) -> None:
    """Raise an error unless the data key is exactly 32 bytes."""
    if type(plaintext_key) is not bytes:
        raise TypeError(DATA_KEY_TYPE_ERROR)
    if len(plaintext_key) != KEY_BYTE_LENGTH:
        raise ValueError(DATA_KEY_VALUE_ERROR)


def _is_usable_data_key(plaintext_key: object) -> bool:
    """Tell whether a value from a provider can be used as a data key."""
    if type(plaintext_key) is not bytes:
        return False
    if len(plaintext_key) != KEY_BYTE_LENGTH:
        return False
    # A key of only zero bytes means that no real key was ever produced.
    if hmac.compare_digest(plaintext_key, bytes(KEY_BYTE_LENGTH)):
        return False
    return True


def _is_valid_generated_data_key(generated: object) -> bool:
    """Tell whether the value is a GeneratedDataKey with usable contents."""
    if type(generated) is not GeneratedDataKey:
        return False
    try:
        plaintext_key = generated.plaintext_key
        wrapped = generated.wrapped
    except AttributeError:
        # An object that was created without __init__ has no values.
        return False
    if not _is_usable_data_key(plaintext_key):
        return False
    return is_valid_wrapped_data_key(wrapped)


def _check_approved_providers(approved_providers: Mapping[str, type]) -> None:
    """Raise an error unless the production allowlist is well formed."""
    if not isinstance(approved_providers, Mapping):
        raise TypeError(APPROVED_PROVIDERS_TYPE_ERROR)
    for provider_id, adapter_type in approved_providers.items():
        check_provider_id(provider_id)
        if not isinstance(adapter_type, type):
            raise TypeError(ADAPTER_TYPE_ERROR)
