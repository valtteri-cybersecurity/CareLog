"""AWS KMS compatible key provider adapters (SEC-10).

The module holds two separate classes:

    KmsKeyProvider             runtime: GenerateDataKey and Decrypt
    KmsMaintenanceKeyProvider  maintenance: ReEncrypt only, no plaintext key

No AWS SDK is imported. The composition root creates the KMS client, with
temporary workload credentials, and injects it together with the exception
classes of the SDK. Nothing is created when this module is imported, no static
access key is accepted and no plaintext data key is cached. An adapter keeps no
result between calls, so every operation asks KMS again. The injected client
holds the temporary credentials and must refresh them. How fast a revocation
reaches a warm serverless environment needs the cloud review.

Keys and their ARNs come only from the approved KeyRegistry. Stored metadata can
only look up a registered entry.

Retries and time limits. The SDK must make exactly one attempt per call, so that
SDK retries and the retries below cannot multiply. required_client_settings()
of KmsCallLimits lists the needed client settings and every adapter checks them.
One deadline covers all attempts and waits of one operation. An attempt is only
started if the whole connect and read time still fits in the deadline, and a
result that arrives after the deadline is discarded. The adapter cannot
interrupt a running call: that relies on the timeouts of the injected client.

Logging. Only the operation, a fixed error category and a correlation id are
logged. Backend errors are never logged or chained.

These points are assumptions about AWS KMS and the SDK that unit tests cannot
prove. They need a separately authorized cloud review: the client configuration
attributes, the error codes, the response fields, IAM and key policies, TLS,
quotas, credential revocation and ReEncrypt permissions.
"""

import logging
import math
import time
from collections.abc import Callable
from collections.abc import Mapping
from dataclasses import dataclass
from typing import NoReturn

from carelog.security.aead import KEY_BYTE_LENGTH
from carelog.security.errors import EncryptedDataError
from carelog.security.errors import KeyUnavailableError
from carelog.security.key_management import MAX_WRAPPED_KEY_BYTE_LENGTH
from carelog.security.key_management import PROVIDER_NOT_APPROVED_ERROR
from carelog.security.key_management import PROVIDER_RESPONSE_ERROR
from carelog.security.key_management import REJECTED_KEY_DATA_ERROR
from carelog.security.key_management import SECRET_CHANGE_ERROR
from carelog.security.key_management import SECRET_COPY_ERROR
from carelog.security.key_management import GeneratedDataKey
from carelog.security.key_management import KeyContext
from carelog.security.key_management import WrappedDataKey
from carelog.security.key_management import check_key_context
from carelog.security.key_management import check_provider_id
from carelog.security.key_management import check_stored_key_request
from carelog.security.key_registry import CAPABILITY_BUSINESS_RUNTIME
from carelog.security.key_registry import CAPABILITY_MFA_RUNTIME
from carelog.security.key_registry import CONTEXT_PROFILE_KMS_V1
from carelog.security.key_registry import KEY_REFERENCE_UNAVAILABLE_ERROR
from carelog.security.key_registry import OPERATION_DECRYPT
from carelog.security.key_registry import OPERATION_GENERATE_DATA_KEY
from carelog.security.key_registry import KeyEntry
from carelog.security.key_registry import KeyRegistry
from carelog.security.key_registry import check_key_registry
from carelog.security.key_registry import is_runtime_operation_allowed

KEY_SPEC = "AES_256"
ENCRYPTION_ALGORITHM = "SYMMETRIC_DEFAULT"

# No more than this many attempts can be configured for one operation.
MAX_TOTAL_ATTEMPTS = 2

# Upper bounds, so that a configuration mistake cannot remove the limits.
MAX_CONNECT_TIMEOUT_SECONDS = 5.0
MAX_READ_TIMEOUT_SECONDS = 10.0
MAX_DEADLINE_SECONDS = 30.0
MAX_RETRY_DELAY_SECONDS = 1.0

OPERATION_REENCRYPT = "ReEncrypt"

# The only error categories that are ever logged.
CATEGORY_THROTTLED = "throttled"
CATEGORY_TEMPORARY = "temporary"
CATEGORY_CONNECTION = "connection"
CATEGORY_REFUSED = "refused"
CATEGORY_REJECTED_DATA = "rejected-data"
CATEGORY_BACKEND = "backend"
CATEGORY_BAD_RESPONSE = "bad-response"
CATEGORY_DEADLINE = "deadline"
RETRYABLE_CATEGORIES = frozenset(
    {CATEGORY_THROTTLED, CATEGORY_TEMPORARY, CATEGORY_CONNECTION}
)

# Only these error codes are retried. Every code that is not listed here or in
# REJECTED_DATA_CODES is refused without a retry, for example denied access, a
# disabled or missing key and expired or revoked credentials.
THROTTLING_CODES = frozenset({"ThrottlingException"})
TEMPORARY_CODES = frozenset(
    {
        "DependencyTimeoutException",
        "KMSInternalException",
        "KeyUnavailableException",
    }
)
REJECTED_DATA_CODES = frozenset(
    {"IncorrectKeyException", "InvalidCiphertextException"}
)

ARN_PART_COUNT = 6
ARN_ACCOUNT_LENGTH = 12
ARN_KEY_PREFIX = "key/"
DIGITS = "0123456789"

MAX_CORRELATION_ID_LENGTH = 64
CORRELATION_ID_CHARACTERS = (
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"
)
UNKNOWN_CORRELATION_ID = "unknown"

LIMITS_TYPE_ERROR = "limits must be KmsCallLimits"
LIMITS_VALUE_ERROR = "invalid kms call limits"
ERROR_TYPES_TYPE_ERROR = "error_types must be KmsErrorTypes"
ERROR_TYPES_VALUE_ERROR = "invalid kms error types"
CLIENT_VALUE_ERROR = "kms client is not configured safely"
CAPABILITY_VALUE_ERROR = "unsupported runtime capability"
REGISTRY_REFERENCE_ERROR = "registry has no usable kms key references"
REJECTED_BY_KMS_ERROR = REJECTED_KEY_DATA_ERROR
KMS_UNAVAILABLE_ERROR = "key service operation failed"
LOG_MESSAGE = "kms operation failed: operation=%s category=%s correlation_id=%s"

LOGGER = logging.getLogger(__name__)


# Defined before KmsCallLimits, because the default limits of the adapters
# are created and checked while this module is imported.


def _check_seconds(value: float) -> None:
    """Raise an error unless the value is a finite time of zero or more."""
    if type(value) is not float and type(value) is not int:
        raise TypeError(LIMITS_VALUE_ERROR)
    if not math.isfinite(value) or value < 0:
        raise ValueError(LIMITS_VALUE_ERROR)


def _check_not_above(value: float, maximum: float) -> None:
    """Raise ValueError if a time is above its upper bound."""
    if value > maximum:
        raise ValueError(LIMITS_VALUE_ERROR)


def _check_positive_seconds(value: float) -> None:
    """Raise an error unless the value is a finite time above zero."""
    _check_seconds(value)
    if value == 0:
        raise ValueError(LIMITS_VALUE_ERROR)


@dataclass(frozen=True, kw_only=True)
class KmsCallLimits:
    """The time and retry limits of one KMS operation.

    The defaults are preliminary test values. Production values need load,
    quota and outage tests.
    """

    connect_timeout_seconds: float = 1.0
    read_timeout_seconds: float = 2.0
    max_attempts: int = 2
    deadline_seconds: float = 6.5
    retry_delay_seconds: float = 0.1

    def __post_init__(self) -> None:
        _check_positive_seconds(self.connect_timeout_seconds)
        _check_positive_seconds(self.read_timeout_seconds)
        _check_positive_seconds(self.deadline_seconds)
        _check_seconds(self.retry_delay_seconds)
        _check_not_above(
            self.connect_timeout_seconds, MAX_CONNECT_TIMEOUT_SECONDS
        )
        _check_not_above(self.read_timeout_seconds, MAX_READ_TIMEOUT_SECONDS)
        _check_not_above(self.deadline_seconds, MAX_DEADLINE_SECONDS)
        _check_not_above(self.retry_delay_seconds, MAX_RETRY_DELAY_SECONDS)
        if type(self.max_attempts) is not int:
            raise TypeError(LIMITS_VALUE_ERROR)
        if self.max_attempts < 1 or self.max_attempts > MAX_TOTAL_ATTEMPTS:
            raise ValueError(LIMITS_VALUE_ERROR)
        # Otherwise not even the first attempt would fit in the deadline.
        if self.deadline_seconds < self.attempt_seconds():
            raise ValueError(LIMITS_VALUE_ERROR)

    def attempt_seconds(self) -> float:
        """Return the longest time that one attempt is allowed to take."""
        return self.connect_timeout_seconds + self.read_timeout_seconds

    def required_client_settings(self) -> dict[str, object]:
        """Return the settings that the SDK client must be created with."""
        return {
            "connect_timeout": self.connect_timeout_seconds,
            "read_timeout": self.read_timeout_seconds,
            "retries": {"total_max_attempts": 1, "mode": "standard"},
        }


@dataclass(frozen=True, kw_only=True)
class KmsErrorTypes:
    """The exception classes of the injected SDK client.

    With botocore these would be:

        service_error     ClientError, which carries a response mapping
        transient_errors  ConnectTimeoutError, ReadTimeoutError,
                          EndpointConnectionError and ConnectionClosedError.
                          Not the general ConnectionError class, because TLS
                          failures belong to it and must not be retried.
        backend_error     BotoCoreError, the base of every other SDK error,
                          including missing and unusable credentials
    """

    service_error: type[Exception]
    transient_errors: tuple[type[Exception], ...]
    backend_error: type[Exception]

    def __post_init__(self) -> None:
        _check_error_type(self.service_error)
        _check_error_type(self.backend_error)
        if type(self.transient_errors) is not tuple:
            raise TypeError(ERROR_TYPES_TYPE_ERROR)
        if len(self.transient_errors) == 0:
            raise ValueError(ERROR_TYPES_VALUE_ERROR)
        for error_type in self.transient_errors:
            _check_error_type(error_type)


def read_unknown_correlation_id() -> str:
    """Return the correlation id that is used when none is configured."""
    return UNKNOWN_CORRELATION_ID


class _KmsAdapter:
    """What both adapters share: checked settings and bounded calls."""

    __slots__ = (
        "_client",
        "_registry",
        "_provider_id",
        "_error_types",
        "_limits",
        "_clock",
        "_sleep",
        "_read_correlation_id",
    )

    def __init__(
        self,
        *,
        client: object,
        registry: KeyRegistry,
        provider_id: str,
        error_types: KmsErrorTypes,
        limits: KmsCallLimits,
        clock: Callable[[], float],
        sleep: Callable[[float], None],
        read_correlation_id: Callable[[], str],
    ) -> None:
        check_provider_id(provider_id)
        check_key_registry(registry)
        if type(error_types) is not KmsErrorTypes:
            raise TypeError(ERROR_TYPES_TYPE_ERROR)
        if type(limits) is not KmsCallLimits:
            raise TypeError(LIMITS_TYPE_ERROR)
        _check_client_settings(client, limits)
        _check_key_references(registry, provider_id)

        # object.__setattr__ is needed because __setattr__ below refuses.
        object.__setattr__(self, "_client", client)
        object.__setattr__(self, "_registry", registry)
        object.__setattr__(self, "_provider_id", provider_id)
        object.__setattr__(self, "_error_types", error_types)
        object.__setattr__(self, "_limits", limits)
        object.__setattr__(self, "_clock", clock)
        object.__setattr__(self, "_sleep", sleep)
        object.__setattr__(self, "_read_correlation_id", read_correlation_id)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError(SECRET_CHANGE_ERROR)

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError(SECRET_CHANGE_ERROR)

    def __reduce__(self) -> NoReturn:
        raise TypeError(SECRET_COPY_ERROR)

    @property
    def provider_id(self) -> str:
        """Return the name that is stored with every key of this adapter."""
        return self._provider_id

    def _call(
        self,
        operation: str,
        method: Callable[..., object],
        request: dict[str, object],
    ) -> object:
        """Make one KMS operation within the attempt and time limits."""
        limits = self._limits
        deadline = self._clock() + limits.deadline_seconds
        attempt = 0
        category = CATEGORY_DEADLINE

        while True:
            attempt = attempt + 1
            response = None
            category = None
            try:
                response = method(**request)
            except self._error_types.transient_errors:
                category = CATEGORY_CONNECTION
            except self._error_types.service_error as error:
                category = _classify_service_error(error)
            except self._error_types.backend_error:
                category = CATEGORY_BACKEND

            if category is None:
                if self._clock() > deadline:
                    category = CATEGORY_DEADLINE
                    break
                return response

            if category not in RETRYABLE_CATEGORIES:
                break
            if attempt >= limits.max_attempts:
                break
            needed = limits.retry_delay_seconds + limits.attempt_seconds()
            if deadline - self._clock() < needed:
                break
            self._sleep(limits.retry_delay_seconds)
            # The wait may have taken longer than asked.
            if deadline - self._clock() < limits.attempt_seconds():
                category = CATEGORY_DEADLINE
                break

        # The errors are raised here, outside the except blocks, so that no
        # backend error is attached to them.
        self._log_failure(operation, category)
        if category == CATEGORY_REJECTED_DATA:
            raise EncryptedDataError(REJECTED_BY_KMS_ERROR)
        raise KeyUnavailableError(KMS_UNAVAILABLE_ERROR)

    def _reject_response(self, operation: str) -> NoReturn:
        """Report a response that cannot be trusted."""
        self._log_failure(operation, CATEGORY_BAD_RESPONSE)
        raise KeyUnavailableError(PROVIDER_RESPONSE_ERROR)

    def _log_failure(self, operation: str, category: str) -> None:
        """Log the operation, the category and the correlation id only."""
        correlation_id = self._read_correlation_id()
        if not _is_safe_correlation_id(correlation_id):
            correlation_id = UNKNOWN_CORRELATION_ID
        LOGGER.warning(LOG_MESSAGE, operation, category, correlation_id)


class KmsKeyProvider(_KmsAdapter):
    """The runtime key provider of one workload capability.

    A business workload can only use business keys and an authenticator
    workload only authenticator keys. Real IAM policies must enforce the same.
    """

    __slots__ = ("_capability",)

    def __init__(
        self,
        *,
        client: object,
        registry: KeyRegistry,
        provider_id: str,
        capability: str,
        error_types: KmsErrorTypes,
        limits: KmsCallLimits = KmsCallLimits(),
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        read_correlation_id: Callable[[], str] = read_unknown_correlation_id,
    ) -> None:
        if capability not in (CAPABILITY_BUSINESS_RUNTIME, CAPABILITY_MFA_RUNTIME):
            raise ValueError(CAPABILITY_VALUE_ERROR)
        super().__init__(
            client=client,
            registry=registry,
            provider_id=provider_id,
            error_types=error_types,
            limits=limits,
            clock=clock,
            sleep=sleep,
            read_correlation_id=read_correlation_id,
        )
        object.__setattr__(self, "_capability", capability)

    def __repr__(self) -> str:
        return f"KmsKeyProvider(provider_id={self._provider_id!r})"

    def create_data_key(self, *, context: KeyContext) -> GeneratedDataKey:
        """Return a new data key from GenerateDataKey with the active key."""
        check_key_context(context)
        entry = self._registry.select_active_entry(
            key_purpose=context.key_purpose
        )
        self._require_grant(OPERATION_GENERATE_DATA_KEY, entry)
        encryption_context = self._registry.build_encryption_context(
            context=context, entry=entry
        )

        response = self._call(
            OPERATION_GENERATE_DATA_KEY,
            self._client.generate_data_key,
            {
                "KeyId": entry.backend_reference,
                "KeySpec": KEY_SPEC,
                "EncryptionContext": dict(encryption_context),
            },
        )

        plaintext_key = _read_data_key(response, entry)
        wrapped_key = None
        if plaintext_key is not None:
            wrapped_key = response.get("CiphertextBlob")
        if not _is_wrapped_key(wrapped_key):
            # A traceback must not keep the data key of a rejected response.
            response = None
            plaintext_key = None
            self._reject_response(OPERATION_GENERATE_DATA_KEY)

        wrapped = _wrapped_for_entry(entry, wrapped_key)
        return GeneratedDataKey(plaintext_key=plaintext_key, wrapped=wrapped)

    def unwrap_data_key(
        self, wrapped: WrappedDataKey, *, context: KeyContext
    ) -> bytes:
        """Return the plaintext data key from Decrypt with the exact key."""
        check_stored_key_request(self._provider_id, wrapped, context)
        entry = self._registry.resolve_stored_reference(
            provider_id=wrapped.provider_id,
            kek_id=wrapped.kek_id,
            kek_version=wrapped.kek_version,
            key_purpose=context.key_purpose,
            context_profile=CONTEXT_PROFILE_KMS_V1,
        )
        self._require_grant(OPERATION_DECRYPT, entry)
        encryption_context = self._registry.build_encryption_context(
            context=context, entry=entry
        )

        response = self._call(
            OPERATION_DECRYPT,
            self._client.decrypt,
            {
                "KeyId": entry.backend_reference,
                "CiphertextBlob": wrapped.wrapped_key,
                "EncryptionContext": dict(encryption_context),
                "EncryptionAlgorithm": ENCRYPTION_ALGORITHM,
            },
        )

        plaintext_key = _read_data_key(response, entry)
        if plaintext_key is not None:
            if response.get("EncryptionAlgorithm") != ENCRYPTION_ALGORITHM:
                plaintext_key = None
        if plaintext_key is None:
            # A traceback must not keep the data key of a rejected response.
            response = None
            self._reject_response(OPERATION_DECRYPT)

        return plaintext_key

    def _require_grant(self, operation: str, entry: KeyEntry) -> None:
        """Raise unless this workload may use the key for the operation."""
        if entry.provider_id != self._provider_id:
            raise KeyUnavailableError(KEY_REFERENCE_UNAVAILABLE_ERROR)
        is_allowed = is_runtime_operation_allowed(
            registry=self._registry,
            capability=self._capability,
            operation=operation,
            entry=entry,
        )
        if not is_allowed:
            raise KeyUnavailableError(PROVIDER_NOT_APPROVED_ERROR)


class KmsMaintenanceKeyProvider(_KmsAdapter):
    """The maintenance key provider: ReEncrypt only.

    KMS moves the data key from one key to another internally. This class never
    receives a plaintext data key and calls neither GenerateDataKey nor Decrypt.
    """

    __slots__ = ("_policy",)

    def __init__(
        self,
        *,
        client: object,
        policy: object,
        provider_id: str,
        error_types: KmsErrorTypes,
        limits: KmsCallLimits = KmsCallLimits(),
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        read_correlation_id: Callable[[], str] = read_unknown_correlation_id,
    ) -> None:
        # Imported here, so that importing this module for the runtime adapter
        # never loads the privileged policy.
        from carelog.security import key_maintenance_policy

        key_maintenance_policy.check_privileged_key_policy(policy)
        super().__init__(
            client=client,
            registry=policy.registry,
            provider_id=provider_id,
            error_types=error_types,
            limits=limits,
            clock=clock,
            sleep=sleep,
            read_correlation_id=read_correlation_id,
        )
        object.__setattr__(self, "_policy", policy)

    def __repr__(self) -> str:
        return f"KmsMaintenanceKeyProvider(provider_id={self._provider_id!r})"

    def rewrap_data_key(
        self, wrapped: WrappedDataKey, *, context: KeyContext
    ) -> WrappedDataKey:
        """Move a wrapped data key to the active epoch of the same kek_id."""
        source = self._resolve_source(wrapped, context)
        destination = self._registry.select_active_entry(
            key_purpose=context.key_purpose
        )
        if destination.kek_id != source.kek_id:
            raise KeyUnavailableError(KEY_REFERENCE_UNAVAILABLE_ERROR)

        return self._reencrypt(wrapped, context, source, destination)

    def replace_data_key(
        self,
        wrapped: WrappedDataKey,
        *,
        context: KeyContext,
        destination_kek_id: str,
        destination_kek_version: int,
    ) -> WrappedDataKey:
        """Move a wrapped data key to an approved replacement key."""
        source = self._resolve_source(wrapped, context)
        destination = self._registry.select_active_entry(
            key_purpose=context.key_purpose
        )
        # The named destination only selects: it must be the active key.
        if destination.kek_id != destination_kek_id:
            raise KeyUnavailableError(KEY_REFERENCE_UNAVAILABLE_ERROR)
        if destination.kek_version != destination_kek_version:
            raise KeyUnavailableError(KEY_REFERENCE_UNAVAILABLE_ERROR)
        if destination.kek_id == source.kek_id:
            raise KeyUnavailableError(KEY_REFERENCE_UNAVAILABLE_ERROR)

        return self._reencrypt(wrapped, context, source, destination)

    def _resolve_source(
        self, wrapped: WrappedDataKey, context: KeyContext
    ) -> KeyEntry:
        """Return the approved source key of a stored wrapped key."""
        check_stored_key_request(self._provider_id, wrapped, context)

        return self._policy.resolve_rewrap_source(
            provider_id=wrapped.provider_id,
            kek_id=wrapped.kek_id,
            kek_version=wrapped.kek_version,
            key_purpose=context.key_purpose,
            context_profile=CONTEXT_PROFILE_KMS_V1,
        )

    def _reencrypt(
        self,
        wrapped: WrappedDataKey,
        context: KeyContext,
        source: KeyEntry,
        destination: KeyEntry,
    ) -> WrappedDataKey:
        """Call ReEncrypt for an allowed pair and check the answer."""
        if not self._policy.is_rewrap_allowed(
            source=source, destination=destination
        ):
            raise KeyUnavailableError(PROVIDER_NOT_APPROVED_ERROR)

        # One KeyContext builds both sides, so the scope and the purpose
        # cannot change.
        source_context = self._policy.build_rewrap_encryption_context(
            context=context, entry=source
        )
        destination_context = self._policy.build_rewrap_encryption_context(
            context=context, entry=destination
        )
        response = self._call(
            OPERATION_REENCRYPT,
            self._client.re_encrypt,
            {
                "CiphertextBlob": wrapped.wrapped_key,
                "SourceKeyId": source.backend_reference,
                "SourceEncryptionContext": dict(source_context),
                "SourceEncryptionAlgorithm": ENCRYPTION_ALGORITHM,
                "DestinationKeyId": destination.backend_reference,
                "DestinationEncryptionContext": dict(destination_context),
                "DestinationEncryptionAlgorithm": ENCRYPTION_ALGORITHM,
            },
        )

        if not _is_successful_response(response):
            self._reject_response(OPERATION_REENCRYPT)
        # ReEncrypt never returns a plaintext key.
        if "Plaintext" in response:
            self._reject_response(OPERATION_REENCRYPT)
        if not _names_key(response, "SourceKeyId", source):
            self._reject_response(OPERATION_REENCRYPT)
        if not _names_key(response, "KeyId", destination):
            self._reject_response(OPERATION_REENCRYPT)
        if response.get("SourceEncryptionAlgorithm") != ENCRYPTION_ALGORITHM:
            self._reject_response(OPERATION_REENCRYPT)
        if response.get("DestinationEncryptionAlgorithm") != ENCRYPTION_ALGORITHM:
            self._reject_response(OPERATION_REENCRYPT)
        wrapped_key = response.get("CiphertextBlob")
        if not _is_wrapped_key(wrapped_key):
            self._reject_response(OPERATION_REENCRYPT)

        return _wrapped_for_entry(destination, wrapped_key)


def _wrapped_for_entry(entry: KeyEntry, wrapped_key: bytes) -> WrappedDataKey:
    """Return the stored form of a data key that a registered key wrapped."""
    return WrappedDataKey(
        provider_id=entry.provider_id,
        kek_id=entry.kek_id,
        kek_version=entry.kek_version,
        wrapped_key=wrapped_key,
    )


def _read_data_key(response: object, entry: KeyEntry) -> bytes | None:
    """Return the data key of a trustworthy response of one key, or None."""
    if not _is_successful_response(response):
        return None
    if not _names_key(response, "KeyId", entry):
        return None
    plaintext_key = response.get("Plaintext")
    if not _is_data_key(plaintext_key):
        return None
    return plaintext_key


def _classify_service_error(error: Exception) -> str:
    """Return the category of an error answer of the key service."""
    code = None
    response = getattr(error, "response", None)
    if isinstance(response, Mapping):
        details = response.get("Error")
        if isinstance(details, Mapping):
            code = details.get("Code")

    if type(code) is not str:
        return CATEGORY_REFUSED
    if code in THROTTLING_CODES:
        return CATEGORY_THROTTLED
    if code in TEMPORARY_CODES:
        return CATEGORY_TEMPORARY
    if code in REJECTED_DATA_CODES:
        return CATEGORY_REJECTED_DATA
    return CATEGORY_REFUSED


def _is_successful_response(response: object) -> bool:
    """Tell whether a response is a successful single attempt answer."""
    if not isinstance(response, Mapping):
        return False
    metadata = response.get("ResponseMetadata")
    if not isinstance(metadata, Mapping):
        return False
    status = metadata.get("HTTPStatusCode")
    if type(status) is not int or status != 200:
        return False
    # A retry inside the SDK would multiply the retries of this adapter.
    retries = metadata.get("RetryAttempts")
    if type(retries) is not int or retries != 0:
        return False
    return True


def _names_key(
    response: Mapping[str, object], name: str, entry: KeyEntry
) -> bool:
    """Tell whether a response names exactly the expected key ARN."""
    key_id = response.get(name)
    if type(key_id) is not str:
        return False
    return key_id == entry.backend_reference


def _is_data_key(plaintext_key: object) -> bool:
    """Tell whether a value is a usable 32 byte data key."""
    if type(plaintext_key) is not bytes:
        return False
    if len(plaintext_key) != KEY_BYTE_LENGTH:
        return False
    return plaintext_key != bytes(KEY_BYTE_LENGTH)


def _is_wrapped_key(wrapped_key: object) -> bool:
    """Tell whether a value is a wrapped key within the size limit."""
    if type(wrapped_key) is not bytes:
        return False
    if len(wrapped_key) == 0:
        return False
    return len(wrapped_key) <= MAX_WRAPPED_KEY_BYTE_LENGTH


def _is_safe_correlation_id(value: object) -> bool:
    """Tell whether a correlation id can be written to a log."""
    if type(value) is not str:
        return False
    if len(value) == 0 or len(value) > MAX_CORRELATION_ID_LENGTH:
        return False
    for character in value:
        if character not in CORRELATION_ID_CHARACTERS:
            return False
    return True


def _check_error_type(error_type: type[Exception]) -> None:
    """Raise an error unless the value is a specific exception class."""
    if not isinstance(error_type, type):
        raise TypeError(ERROR_TYPES_TYPE_ERROR)
    if not issubclass(error_type, Exception):
        raise ValueError(ERROR_TYPES_VALUE_ERROR)
    # Catching every error would hide programming errors.
    if error_type is Exception:
        raise ValueError(ERROR_TYPES_VALUE_ERROR)


def _check_client_settings(client: object, limits: KmsCallLimits) -> None:
    """Raise ValueError unless the client keeps within the limits."""
    meta = getattr(client, "meta", None)
    config = getattr(meta, "config", None)
    connect_timeout = getattr(config, "connect_timeout", None)
    read_timeout = getattr(config, "read_timeout", None)
    retries = getattr(config, "retries", None)

    if not _is_timeout_within(connect_timeout, limits.connect_timeout_seconds):
        raise ValueError(CLIENT_VALUE_ERROR)
    if not _is_timeout_within(read_timeout, limits.read_timeout_seconds):
        raise ValueError(CLIENT_VALUE_ERROR)
    if not isinstance(retries, Mapping):
        raise ValueError(CLIENT_VALUE_ERROR)
    attempts = retries.get("total_max_attempts")
    if type(attempts) is not int or attempts != 1:
        raise ValueError(CLIENT_VALUE_ERROR)
    # The adaptive mode can delay a call on the client side without a limit.
    if retries.get("mode") == "adaptive":
        raise ValueError(CLIENT_VALUE_ERROR)


def _is_timeout_within(value: object, limit: float) -> bool:
    """Tell whether a client timeout is set and not above the limit."""
    if type(value) is not float and type(value) is not int:
        return False
    return value > 0 and value <= limit


def _check_key_references(registry: KeyRegistry, provider_id: str) -> None:
    """Raise ValueError unless every key of the provider is a full key ARN."""
    count = 0
    for entry in registry.entries:
        if entry.provider_id != provider_id:
            continue
        if not _is_key_arn(entry.backend_reference):
            raise ValueError(REGISTRY_REFERENCE_ERROR)
        count = count + 1
    if count == 0:
        raise ValueError(REGISTRY_REFERENCE_ERROR)


def _is_key_arn(reference: str) -> bool:
    """Tell whether a reference is the full ARN of one KMS key, not an alias."""
    parts = reference.split(":")
    if len(parts) != ARN_PART_COUNT:
        return False
    prefix, partition, service, region, account, resource = parts
    if prefix != "arn" or service != "kms":
        return False
    if partition == "" or region == "":
        return False
    if len(account) != ARN_ACCOUNT_LENGTH:
        return False
    for character in account:
        if character not in DIGITS:
            return False
    if not resource.startswith(ARN_KEY_PREFIX):
        return False
    return len(resource) > len(ARN_KEY_PREFIX)
