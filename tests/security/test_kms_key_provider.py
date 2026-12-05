"""Tests for the AWS KMS compatible key provider (SEC-10).

They cover carelog.security.kms_key_provider with a fake KMS client, a fake
clock and a fake sleep. No AWS SDK, network, database or real waiting is used.
All keys, ARNs and secrets are synthetic.
"""

import ast
import json
import logging
import math
import subprocess
import sys
import traceback
from dataclasses import dataclass
from pathlib import Path

import pytest

from carelog.security import aad
from carelog.security import envelope as env
from carelog.security import key_maintenance_policy as privileged
from carelog.security import key_management as km
from carelog.security import key_registry as kr
from carelog.security import kms_key_provider as kms
from carelog.security.errors import EncryptedDataError
from carelog.security.errors import KeyUnavailableError

PROJECT_ROOT = Path(__file__).resolve().parents[2]
KMS_PATH = PROJECT_ROOT / "carelog" / "security" / "kms_key_provider.py"

PROVIDER_ID = "fake-kms"
BUSINESS = km.KEY_PURPOSE_BUSINESS_FIELD
MFA = km.KEY_PURPOSE_AUTHENTICATOR_SEED
BUSINESS_KEK = "business-kek"
MFA_KEK = "mfa-kek"
PROFILE = "kms-context-v1"
ALGORITHM = "SYMMETRIC_DEFAULT"
SCOPE_ID = bytes(range(0xA0, 0xB0))
OTHER_SCOPE_ID = bytes(range(0xB0, 0xC0))
ARN_BUSINESS_V1 = "arn:aws:kms:eu-north-1:000000000000:key/FAKE-business-1"
ARN_BUSINESS_V2 = "arn:aws:kms:eu-north-1:000000000000:key/FAKE-business-2"
ARN_MFA_V1 = "arn:aws:kms:eu-north-1:000000000000:key/FAKE-mfa-1"
ARN_OTHER = "arn:aws:kms:eu-north-1:000000000000:key/FAKE-other-1"
CORRELATION_ID = "req-test-0001"
# The canary is a synthetic backend secret that must never leave the adapter.
CANARY = "canary-7731-secret"

OP_GENERATE = "GenerateDataKey"
OP_DECRYPT = "Decrypt"
OP_REENCRYPT = "ReEncrypt"

KMS_UNAVAILABLE = "key service operation failed"
RESPONSE_ERROR = "key provider returned an unusable response"
REJECTED_ERROR = "wrapped key data was rejected"
NOT_APPROVED_ERROR = "key provider is not approved for production"
REFERENCE_ERROR = "key reference is not available"

REFUSED_CODES = [
    "AccessDeniedException",
    "DisabledException",
    "NotFoundException",
    "KMSInvalidStateException",
    "ExpiredTokenException",
    "UnknownFutureException",
]
RETRY_CODES = [
    "ThrottlingException",
    "DependencyTimeoutException",
    "KMSInternalException",
    "KeyUnavailableException",
]
REJECTED_DATA_CODES = ["InvalidCiphertextException", "IncorrectKeyException"]


# Fake SDK error classes


class FakeServiceError(Exception):
    """Mimics ClientError: an error answer that carries a response mapping."""

    def __init__(self, response, message="fake service error"):
        super().__init__(message)
        self.response = response


class FakeTransportError(Exception):
    pass


class FakeTimeout(Exception):
    pass


class FakeBackendError(Exception):
    pass


ERROR_TYPES = kms.KmsErrorTypes(
    service_error=FakeServiceError,
    transient_errors=(FakeTransportError, FakeTimeout),
    backend_error=FakeBackendError,
)


def service_error(code, message="fake service error"):
    return FakeServiceError({"Error": {"Code": code}}, message)


# Scripted outcomes for the fake client


@dataclass
class Reply:
    """Return this value as the whole answer, without any check."""

    value: object


@dataclass
class Edit:
    """Change the honest answer: set some keys and remove others."""

    changes: dict
    remove: tuple = ()


@dataclass
class Delay:
    """Advance the fake clock, then give the outcome (None means honest)."""

    seconds: float
    outcome: object = None


def apply_edit(response, edit):
    changed = dict(response)
    for name in edit.remove:
        changed.pop(name, None)
    for name in edit.changes:
        changed[name] = edit.changes[name]
    return changed


def success_response(fields):
    response = dict(fields)
    response["ResponseMetadata"] = {"HTTPStatusCode": 200, "RetryAttempts": 0}
    return response


# Fake clock, fake sleep and fake client


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def read(self):
        return self.now

    def advance(self, seconds):
        self.now = self.now + seconds


class FakeSleep:
    """Records each requested wait and moves the fake clock forward."""

    def __init__(self, clock, extra_seconds=0.0):
        self.clock = clock
        self.extra_seconds = extra_seconds
        self.requested = []

    def __call__(self, seconds):
        self.requested.append(seconds)
        self.clock.advance(seconds + self.extra_seconds)


class FakeConfig:
    def __init__(self, connect_timeout, read_timeout, retries):
        self.connect_timeout = connect_timeout
        self.read_timeout = read_timeout
        self.retries = retries


class FakeMeta:
    def __init__(self, config):
        self.config = config


def default_meta():
    retries = {"total_max_attempts": 1, "mode": "standard"}
    return FakeMeta(FakeConfig(1.0, 2.0, retries))


class FakeKmsClient:
    """A tiny KMS: it keeps ciphertext -> (key arn, context, plaintext).

    Every call is recorded. Scripted outcomes are used first, in order, and the
    honest answer is used when nothing is scripted.
    """

    def __init__(self, clock, meta=None):
        if meta is None:
            meta = default_meta()
        self.meta = meta
        self.clock = clock
        self.calls = []
        self.queues = {OP_GENERATE: [], OP_DECRYPT: [], OP_REENCRYPT: []}
        self.store = {}
        self.counter = 0

    def script(self, operation, *outcomes):
        for outcome in outcomes:
            self.queues[operation].append(outcome)

    def generate_data_key(self, **request):
        return self._run(OP_GENERATE, request, self._honest_generate)

    def decrypt(self, **request):
        return self._run(OP_DECRYPT, request, self._honest_decrypt)

    def re_encrypt(self, **request):
        return self._run(OP_REENCRYPT, request, self._honest_reencrypt)

    def _run(self, operation, request, honest):
        self.calls.append((operation, dict(request)))
        outcome = None
        if self.queues[operation]:
            outcome = self.queues[operation].pop(0)
        if isinstance(outcome, Delay):
            self.clock.advance(outcome.seconds)
            outcome = outcome.outcome
        if isinstance(outcome, BaseException):
            raise outcome
        if isinstance(outcome, Reply):
            return outcome.value
        response = honest(request)
        if isinstance(outcome, Edit):
            response = apply_edit(response, outcome)
        return response

    def _new_blob(self):
        self.counter = self.counter + 1
        return b"FAKE-BLOB-" + self.counter.to_bytes(8, "big")

    def _new_plaintext(self):
        # Never all zero, and different for every new key.
        return b"\x01" * 16 + self.counter.to_bytes(16, "big")

    def _honest_generate(self, request):
        blob = self._new_blob()
        plaintext = self._new_plaintext()
        context = dict(request["EncryptionContext"])
        self.store[blob] = (request["KeyId"], context, plaintext)
        return success_response(
            {
                "KeyId": request["KeyId"],
                "Plaintext": plaintext,
                "CiphertextBlob": blob,
            }
        )

    def _honest_decrypt(self, request):
        stored = self.store.get(request["CiphertextBlob"])
        if stored is None:
            raise service_error("InvalidCiphertextException")
        key_id, context, plaintext = stored
        if key_id != request["KeyId"]:
            raise service_error("IncorrectKeyException")
        if context != request["EncryptionContext"]:
            raise service_error("IncorrectKeyException")
        return success_response(
            {
                "KeyId": key_id,
                "Plaintext": plaintext,
                "EncryptionAlgorithm": request["EncryptionAlgorithm"],
            }
        )

    def _honest_reencrypt(self, request):
        stored = self.store.get(request["CiphertextBlob"])
        if stored is None:
            raise service_error("InvalidCiphertextException")
        key_id, context, plaintext = stored
        if key_id != request["SourceKeyId"]:
            raise service_error("IncorrectKeyException")
        if context != request["SourceEncryptionContext"]:
            raise service_error("IncorrectKeyException")
        blob = self._new_blob()
        destination_context = dict(request["DestinationEncryptionContext"])
        self.store[blob] = (
            request["DestinationKeyId"],
            destination_context,
            plaintext,
        )
        return success_response(
            {
                "CiphertextBlob": blob,
                "SourceKeyId": request["SourceKeyId"],
                "KeyId": request["DestinationKeyId"],
                "SourceEncryptionAlgorithm": request["SourceEncryptionAlgorithm"],
                "DestinationEncryptionAlgorithm": request[
                    "DestinationEncryptionAlgorithm"
                ],
            }
        )


# Registry and adapter helpers


def make_entry(
    *, key_purpose, kek_id, kek_version, key_state, backend_reference
):
    return kr.KeyEntry(
        provider_id=PROVIDER_ID,
        kek_id=kek_id,
        kek_version=kek_version,
        key_purpose=key_purpose,
        backend_reference=backend_reference,
        context_profile=PROFILE,
        key_state=key_state,
        owner_role="security-operations",
        backup_dependency="database-backups",
    )


def make_registry(business_v2_reference=ARN_BUSINESS_V2):
    """Business version 1 is decrypt-only, version 2 is active."""
    entries = [
        make_entry(
            key_purpose=BUSINESS,
            kek_id=BUSINESS_KEK,
            kek_version=1,
            key_state="decrypt-only",
            backend_reference=ARN_BUSINESS_V1,
        ),
        make_entry(
            key_purpose=BUSINESS,
            kek_id=BUSINESS_KEK,
            kek_version=2,
            key_state="active",
            backend_reference=business_v2_reference,
        ),
        make_entry(
            key_purpose=MFA,
            kek_id=MFA_KEK,
            kek_version=1,
            key_state="active",
            backend_reference=ARN_MFA_V1,
        ),
    ]
    return kr.KeyRegistry(environment="test", entries=entries)


def make_old_registry():
    """The registry from before the rotation: business version 1 is active."""
    entries = [
        make_entry(
            key_purpose=BUSINESS,
            kek_id=BUSINESS_KEK,
            kek_version=1,
            key_state="active",
            backend_reference=ARN_BUSINESS_V1,
        ),
        make_entry(
            key_purpose=MFA,
            kek_id=MFA_KEK,
            kek_version=1,
            key_state="active",
            backend_reference=ARN_MFA_V1,
        ),
    ]
    return kr.KeyRegistry(environment="test", entries=entries)


def find_entry(registry, key_purpose, kek_version):
    for entry in registry.entries:
        if entry.key_purpose != key_purpose:
            continue
        if entry.kek_version == kek_version:
            return entry
    raise AssertionError("missing test entry")


def make_context(purpose=BUSINESS, scope_id=SCOPE_ID):
    return km.KeyContext(scope_id=scope_id, key_purpose=purpose)


def expected_context(purpose=BUSINESS, scope_id=SCOPE_ID):
    return {
        "app": "CareLog",
        "scope": scope_id.hex(),
        "purpose": purpose,
        "profile": PROFILE,
    }


class Harness:
    """One fake KMS world: client, clock, sleep, registries and adapters."""

    def __init__(self, *, limits=None, extra_sleep=0.0, meta=None):
        self.clock = FakeClock()
        self.sleep = FakeSleep(self.clock, extra_sleep)
        self.client = FakeKmsClient(self.clock, meta=meta)
        self.registry = make_registry()
        self.old_registry = make_old_registry()
        self.limits = limits
        if self.limits is None:
            self.limits = kms.KmsCallLimits()
        self.correlation_id = CORRELATION_ID

    def read_correlation(self):
        return self.correlation_id

    def runtime(self, *, capability=kr.CAPABILITY_BUSINESS_RUNTIME, registry=None):
        if registry is None:
            registry = self.registry
        return kms.KmsKeyProvider(
            client=self.client,
            registry=registry,
            provider_id=PROVIDER_ID,
            capability=capability,
            error_types=ERROR_TYPES,
            limits=self.limits,
            clock=self.clock.read,
            sleep=self.sleep,
            read_correlation_id=self.read_correlation,
        )

    def maintenance(self, approved):
        policy = privileged.PrivilegedKeyPolicy(
            registry=self.registry,
            reencrypt_approved_entries=approved,
        )
        return kms.KmsMaintenanceKeyProvider(
            client=self.client,
            policy=policy,
            provider_id=PROVIDER_ID,
            error_types=ERROR_TYPES,
            limits=self.limits,
            clock=self.clock.read,
            sleep=self.sleep,
            read_correlation_id=self.read_correlation,
        )


def business_epochs(harness):
    return [
        find_entry(harness.registry, BUSINESS, 1),
        find_entry(harness.registry, BUSINESS, 2),
    ]


def wrap_with_old_key(harness):
    """Create a data key wrapped by business version 1, then clear the calls."""
    provider = harness.runtime(registry=harness.old_registry)
    generated = provider.create_data_key(context=make_context())
    harness.client.calls.clear()
    return generated


def operation_names(client):
    names = []
    for name, request in client.calls:
        names.append(name)
    return names


def log_messages(caplog):
    messages = []
    for record in caplog.records:
        messages.append(record.getMessage())
    return messages


def ids_of(cases):
    ids = []
    for case in cases:
        ids.append(case[0])
    return ids


def assert_clean_error(error, expected_message):
    """Check the message, the chain and the traceback of a raised error."""
    assert str(error) == expected_message
    assert error.__cause__ is None
    assert error.__context__ is None
    text = "".join(traceback.format_exception(type(error), error, error.__traceback__))
    assert CANARY not in text
    assert ARN_BUSINESS_V2 not in text
    assert "FAKE-BLOB" not in text


def run_runtime(harness, operation, wrapped):
    """Run one runtime operation with the default business context."""
    provider = harness.runtime()
    if operation == OP_GENERATE:
        return provider.create_data_key(context=make_context())
    return provider.unwrap_data_key(wrapped, context=make_context())


# Round trip and envelope


def test_create_then_unwrap_returns_the_same_data_key():
    harness = Harness()
    provider = harness.runtime()

    generated = provider.create_data_key(context=make_context())
    plaintext = provider.unwrap_data_key(generated.wrapped, context=make_context())

    assert len(plaintext) == 32
    assert plaintext == generated.plaintext_key
    assert generated.wrapped.kek_id == BUSINESS_KEK
    assert generated.wrapped.kek_version == 2
    assert generated.wrapped.provider_id == PROVIDER_ID


def test_seal_field_and_open_field_round_trip_through_the_runtime_adapter():
    harness = Harness()
    provider = harness.runtime()

    sealed = env.seal_field(
        provider,
        scope_id=SCOPE_ID,
        field=aad.CLIENT_CITY,
        record_id=7,
        revision=1,
        plaintext=b"Helsinki",
    )
    plaintext = env.open_field(
        provider,
        sealed,
        scope_id=SCOPE_ID,
        field=aad.CLIENT_CITY,
        record_id=7,
        revision=1,
    )

    assert plaintext == b"Helsinki"
    assert sealed.wrapped.kek_version == 2
    assert operation_names(harness.client) == [OP_GENERATE, OP_DECRYPT]


def test_reencrypt_rewraps_to_the_newer_epoch_and_keeps_the_data_key():
    harness = Harness()
    generated = wrap_with_old_key(harness)
    maintenance = harness.maintenance(approved=business_epochs(harness))

    rewrapped = maintenance.rewrap_data_key(generated.wrapped, context=make_context())

    assert rewrapped.kek_id == BUSINESS_KEK
    assert rewrapped.kek_version == 2
    assert rewrapped.provider_id == PROVIDER_ID
    assert rewrapped.wrapped_key != generated.wrapped.wrapped_key
    plaintext = harness.runtime().unwrap_data_key(rewrapped, context=make_context())
    assert plaintext == generated.plaintext_key


# Exact request parameters


def test_generate_data_key_request_has_the_exact_parameters():
    harness = Harness()

    harness.runtime().create_data_key(context=make_context())

    assert harness.client.calls == [
        (
            OP_GENERATE,
            {
                "KeyId": ARN_BUSINESS_V2,
                "KeySpec": "AES_256",
                "EncryptionContext": expected_context(),
            },
        )
    ]


def test_decrypt_request_has_the_exact_parameters():
    harness = Harness()
    generated = harness.runtime().create_data_key(context=make_context())
    harness.client.calls.clear()

    harness.runtime().unwrap_data_key(generated.wrapped, context=make_context())

    assert harness.client.calls == [
        (
            OP_DECRYPT,
            {
                "KeyId": ARN_BUSINESS_V2,
                "CiphertextBlob": generated.wrapped.wrapped_key,
                "EncryptionContext": expected_context(),
                "EncryptionAlgorithm": ALGORITHM,
            },
        )
    ]


def test_reencrypt_request_has_source_and_destination_with_identical_contexts():
    harness = Harness()
    generated = wrap_with_old_key(harness)

    harness.maintenance(approved=business_epochs(harness)).rewrap_data_key(
        generated.wrapped, context=make_context()
    )

    assert harness.client.calls == [
        (
            OP_REENCRYPT,
            {
                "CiphertextBlob": generated.wrapped.wrapped_key,
                "SourceKeyId": ARN_BUSINESS_V1,
                "SourceEncryptionContext": expected_context(),
                "SourceEncryptionAlgorithm": ALGORITHM,
                "DestinationKeyId": ARN_BUSINESS_V2,
                "DestinationEncryptionContext": expected_context(),
                "DestinationEncryptionAlgorithm": ALGORITHM,
            },
        )
    ]


def test_mfa_context_profile_and_purpose_are_sent_for_the_mfa_key():
    harness = Harness()

    harness.runtime(capability=kr.CAPABILITY_MFA_RUNTIME).create_data_key(
        context=make_context(purpose=MFA)
    )

    name, request = harness.client.calls[0]
    assert name == OP_GENERATE
    assert request["KeyId"] == ARN_MFA_V1
    assert request["EncryptionContext"] == expected_context(purpose=MFA)


# Wrong key, scope and purpose


def test_generate_answer_for_another_key_is_refused():
    harness = Harness()
    harness.client.script(OP_GENERATE, Edit({"KeyId": ARN_OTHER}))

    with pytest.raises(KeyUnavailableError) as info:
        harness.runtime().create_data_key(context=make_context())

    assert str(info.value) == RESPONSE_ERROR
    assert operation_names(harness.client) == [OP_GENERATE]


def test_decrypt_answer_for_another_key_is_refused():
    harness = Harness()
    generated = harness.runtime().create_data_key(context=make_context())
    harness.client.script(OP_DECRYPT, Edit({"KeyId": ARN_OTHER}))
    harness.client.calls.clear()

    with pytest.raises(KeyUnavailableError) as info:
        harness.runtime().unwrap_data_key(generated.wrapped, context=make_context())

    assert str(info.value) == RESPONSE_ERROR
    assert operation_names(harness.client) == [OP_DECRYPT]


def test_reencrypt_answer_with_another_source_key_is_refused():
    harness = Harness()
    generated = wrap_with_old_key(harness)
    harness.client.script(OP_REENCRYPT, Edit({"SourceKeyId": ARN_OTHER}))

    with pytest.raises(KeyUnavailableError) as info:
        harness.maintenance(approved=business_epochs(harness)).rewrap_data_key(
            generated.wrapped, context=make_context()
        )

    assert str(info.value) == RESPONSE_ERROR
    assert operation_names(harness.client) == [OP_REENCRYPT]


def test_reencrypt_answer_with_another_destination_key_is_refused():
    harness = Harness()
    generated = wrap_with_old_key(harness)
    harness.client.script(OP_REENCRYPT, Edit({"KeyId": ARN_OTHER}))

    with pytest.raises(KeyUnavailableError) as info:
        harness.maintenance(approved=business_epochs(harness)).rewrap_data_key(
            generated.wrapped, context=make_context()
        )

    assert str(info.value) == RESPONSE_ERROR
    assert operation_names(harness.client) == [OP_REENCRYPT]


def test_unwrap_with_another_scope_is_refused_by_the_kms_context():
    harness = Harness()
    generated = harness.runtime().create_data_key(context=make_context())
    harness.client.calls.clear()

    with pytest.raises(EncryptedDataError) as info:
        harness.runtime().unwrap_data_key(
            generated.wrapped, context=make_context(scope_id=OTHER_SCOPE_ID)
        )

    assert str(info.value) == REJECTED_ERROR
    assert operation_names(harness.client) == [OP_DECRYPT]
    assert harness.client.calls[0][1]["EncryptionContext"] == expected_context(
        scope_id=OTHER_SCOPE_ID
    )


def test_unwrap_with_another_purpose_is_unavailable_without_a_kms_call():
    harness = Harness()
    generated = harness.runtime().create_data_key(context=make_context())
    harness.client.calls.clear()

    with pytest.raises(KeyUnavailableError) as info:
        harness.runtime().unwrap_data_key(
            generated.wrapped, context=make_context(purpose=MFA)
        )

    assert str(info.value) == REFERENCE_ERROR
    assert harness.client.calls == []


PURPOSE_CASES = [
    ("mfa-runtime-on-business-key", kr.CAPABILITY_MFA_RUNTIME, kr.CAPABILITY_BUSINESS_RUNTIME, BUSINESS),
    ("business-runtime-on-mfa-key", kr.CAPABILITY_BUSINESS_RUNTIME, kr.CAPABILITY_MFA_RUNTIME, MFA),
]


@pytest.mark.parametrize(
    ("name", "intruder", "owner", "purpose"),
    PURPOSE_CASES,
    ids=ids_of(PURPOSE_CASES),
)
def test_other_runtime_capability_is_refused_on_create_without_a_kms_call(
    name, intruder, owner, purpose
):
    harness = Harness()

    with pytest.raises(KeyUnavailableError) as info:
        harness.runtime(capability=intruder).create_data_key(
            context=make_context(purpose=purpose)
        )

    assert str(info.value) == NOT_APPROVED_ERROR
    assert harness.client.calls == []


@pytest.mark.parametrize(
    ("name", "intruder", "owner", "purpose"),
    PURPOSE_CASES,
    ids=ids_of(PURPOSE_CASES),
)
def test_other_runtime_capability_is_refused_on_unwrap_without_a_kms_call(
    name, intruder, owner, purpose
):
    harness = Harness()
    generated = harness.runtime(capability=owner).create_data_key(
        context=make_context(purpose=purpose)
    )
    harness.client.calls.clear()

    with pytest.raises(KeyUnavailableError) as info:
        harness.runtime(capability=intruder).unwrap_data_key(
            generated.wrapped, context=make_context(purpose=purpose)
        )

    assert str(info.value) == NOT_APPROVED_ERROR
    assert harness.client.calls == []


# Error codes: one attempt, fixed category


@pytest.mark.parametrize("operation", [OP_GENERATE, OP_DECRYPT])
@pytest.mark.parametrize("code", REFUSED_CODES, ids=REFUSED_CODES)
def test_refused_service_code_gives_unavailable_after_one_attempt(operation, code):
    harness = Harness()
    wrapped = None
    if operation == OP_DECRYPT:
        wrapped = harness.runtime().create_data_key(context=make_context()).wrapped
        harness.client.calls.clear()
    harness.client.script(operation, service_error(code))

    with pytest.raises(KeyUnavailableError) as info:
        run_runtime(harness, operation, wrapped)

    assert str(info.value) == KMS_UNAVAILABLE
    assert operation_names(harness.client) == [operation]
    assert harness.sleep.requested == []


MISSING_CODE_RESPONSES = [
    ("code-missing", {"Error": {}}),
    ("error-missing", {}),
    ("code-not-text", {"Error": {"Code": 7}}),
    ("response-none", None),
]


@pytest.mark.parametrize("operation", [OP_GENERATE, OP_DECRYPT])
@pytest.mark.parametrize(
    ("name", "response"),
    MISSING_CODE_RESPONSES,
    ids=ids_of(MISSING_CODE_RESPONSES),
)
def test_service_error_without_a_usable_code_is_unavailable_after_one_attempt(
    operation, name, response
):
    harness = Harness()
    wrapped = None
    if operation == OP_DECRYPT:
        wrapped = harness.runtime().create_data_key(context=make_context()).wrapped
        harness.client.calls.clear()
    harness.client.script(operation, FakeServiceError(response))

    with pytest.raises(KeyUnavailableError) as info:
        run_runtime(harness, operation, wrapped)

    assert str(info.value) == KMS_UNAVAILABLE
    assert operation_names(harness.client) == [operation]


@pytest.mark.parametrize("operation", [OP_GENERATE, OP_DECRYPT])
def test_backend_error_is_unavailable_after_one_attempt(operation):
    harness = Harness()
    wrapped = None
    if operation == OP_DECRYPT:
        wrapped = harness.runtime().create_data_key(context=make_context()).wrapped
        harness.client.calls.clear()
    harness.client.script(operation, FakeBackendError("no credentials"))

    with pytest.raises(KeyUnavailableError) as info:
        run_runtime(harness, operation, wrapped)

    assert str(info.value) == KMS_UNAVAILABLE
    assert operation_names(harness.client) == [operation]
    assert harness.sleep.requested == []


@pytest.mark.parametrize("code", REJECTED_DATA_CODES)
def test_rejected_data_code_gives_encrypted_data_error_after_one_attempt(code):
    harness = Harness()
    generated = harness.runtime().create_data_key(context=make_context())
    harness.client.calls.clear()
    harness.client.script(OP_DECRYPT, service_error(code))

    with pytest.raises(EncryptedDataError) as info:
        harness.runtime().unwrap_data_key(generated.wrapped, context=make_context())

    assert str(info.value) == REJECTED_ERROR
    assert operation_names(harness.client) == [OP_DECRYPT]
    assert harness.sleep.requested == []


# Bad responses: each answer that cannot be trusted is refused after one call


COMMON_DAMAGE = [
    ("not-a-mapping", Reply("not a mapping")),
    ("metadata-missing", Edit({}, ("ResponseMetadata",))),
    ("metadata-not-mapping", Edit({"ResponseMetadata": 200})),
    (
        "status-500",
        Edit({"ResponseMetadata": {"HTTPStatusCode": 500, "RetryAttempts": 0}}),
    ),
    (
        "status-text",
        Edit({"ResponseMetadata": {"HTTPStatusCode": "200", "RetryAttempts": 0}}),
    ),
    (
        "retry-attempts-1",
        Edit({"ResponseMetadata": {"HTTPStatusCode": 200, "RetryAttempts": 1}}),
    ),
]
PLAINTEXT_DAMAGE = [
    ("plaintext-missing", Edit({}, ("Plaintext",))),
    ("plaintext-short", Edit({"Plaintext": b"\x05" * 31})),
    ("plaintext-long", Edit({"Plaintext": b"\x05" * 33})),
    ("plaintext-all-zero", Edit({"Plaintext": bytes(32)})),
    ("plaintext-text", Edit({"Plaintext": "\x05" * 32})),
]
KEY_ID_DAMAGE = [
    ("key-id-other", Edit({"KeyId": ARN_OTHER})),
    ("key-id-missing", Edit({}, ("KeyId",))),
    ("key-id-not-text", Edit({"KeyId": 5})),
]
BLOB_DAMAGE = [
    ("blob-empty", Edit({"CiphertextBlob": b""})),
    ("blob-oversize", Edit({"CiphertextBlob": b"x" * 4097})),
    ("blob-text", Edit({"CiphertextBlob": "FAKE-BLOB"})),
    ("blob-missing", Edit({}, ("CiphertextBlob",))),
]
GENERATE_DAMAGE = COMMON_DAMAGE + PLAINTEXT_DAMAGE + KEY_ID_DAMAGE + BLOB_DAMAGE
DECRYPT_DAMAGE = (
    COMMON_DAMAGE
    + PLAINTEXT_DAMAGE
    + KEY_ID_DAMAGE
    + [
        (
            "algorithm-wrong",
            Edit({"EncryptionAlgorithm": "RSAES_OAEP_SHA_256"}),
        ),
        ("algorithm-missing", Edit({}, ("EncryptionAlgorithm",))),
    ]
)
REENCRYPT_DAMAGE = COMMON_DAMAGE + [
    ("plaintext-present", Edit({"Plaintext": b"\x05" * 32})),
    ("source-key-other", Edit({"SourceKeyId": ARN_OTHER})),
    ("source-key-missing", Edit({}, ("SourceKeyId",))),
    ("destination-key-other", Edit({"KeyId": ARN_OTHER})),
    ("destination-key-missing", Edit({}, ("KeyId",))),
    (
        "source-algorithm-wrong",
        Edit({"SourceEncryptionAlgorithm": "RSAES_OAEP_SHA_256"}),
    ),
    (
        "destination-algorithm-wrong",
        Edit({"DestinationEncryptionAlgorithm": "RSAES_OAEP_SHA_256"}),
    ),
    (
        "destination-algorithm-missing",
        Edit({}, ("DestinationEncryptionAlgorithm",)),
    ),
    ("blob-empty", Edit({"CiphertextBlob": b""})),
    ("blob-oversize", Edit({"CiphertextBlob": b"x" * 4097})),
    ("blob-missing", Edit({}, ("CiphertextBlob",))),
]


@pytest.mark.parametrize(
    ("name", "outcome"), GENERATE_DAMAGE, ids=ids_of(GENERATE_DAMAGE)
)
def test_bad_generate_answer_is_refused_after_one_call(name, outcome):
    harness = Harness()
    harness.client.script(OP_GENERATE, outcome)

    with pytest.raises(KeyUnavailableError) as info:
        harness.runtime().create_data_key(context=make_context())

    assert str(info.value) == RESPONSE_ERROR
    assert operation_names(harness.client) == [OP_GENERATE]


@pytest.mark.parametrize(
    ("name", "outcome"), DECRYPT_DAMAGE, ids=ids_of(DECRYPT_DAMAGE)
)
def test_bad_decrypt_answer_is_refused_after_one_call(name, outcome):
    harness = Harness()
    generated = harness.runtime().create_data_key(context=make_context())
    harness.client.calls.clear()
    harness.client.script(OP_DECRYPT, outcome)

    with pytest.raises(KeyUnavailableError) as info:
        harness.runtime().unwrap_data_key(generated.wrapped, context=make_context())

    assert str(info.value) == RESPONSE_ERROR
    assert operation_names(harness.client) == [OP_DECRYPT]


@pytest.mark.parametrize(
    ("name", "outcome"), REENCRYPT_DAMAGE, ids=ids_of(REENCRYPT_DAMAGE)
)
def test_bad_reencrypt_answer_is_refused_after_one_call(name, outcome):
    harness = Harness()
    generated = wrap_with_old_key(harness)
    harness.client.script(OP_REENCRYPT, outcome)

    with pytest.raises(KeyUnavailableError) as info:
        harness.maintenance(approved=business_epochs(harness)).rewrap_data_key(
            generated.wrapped, context=make_context()
        )

    assert str(info.value) == RESPONSE_ERROR
    assert operation_names(harness.client) == [OP_REENCRYPT]


# ReEncrypt service errors use the same classes as GenerateDataKey and Decrypt


@pytest.mark.parametrize("code", ["AccessDeniedException", "DisabledException"])
def test_reencrypt_access_or_disabled_key_is_unavailable_after_one_call(code):
    harness = Harness()
    generated = wrap_with_old_key(harness)
    harness.client.script(OP_REENCRYPT, service_error(code))

    with pytest.raises(KeyUnavailableError) as info:
        harness.maintenance(approved=business_epochs(harness)).rewrap_data_key(
            generated.wrapped, context=make_context()
        )

    assert str(info.value) == KMS_UNAVAILABLE
    assert operation_names(harness.client) == [OP_REENCRYPT]
    assert harness.sleep.requested == []


@pytest.mark.parametrize("code", REJECTED_DATA_CODES)
def test_reencrypt_invalid_ciphertext_is_encrypted_data_error_after_one_call(code):
    harness = Harness()
    generated = wrap_with_old_key(harness)
    harness.client.script(OP_REENCRYPT, service_error(code))

    with pytest.raises(EncryptedDataError) as info:
        harness.maintenance(approved=business_epochs(harness)).rewrap_data_key(
            generated.wrapped, context=make_context()
        )

    assert str(info.value) == REJECTED_ERROR
    assert operation_names(harness.client) == [OP_REENCRYPT]
    assert harness.sleep.requested == []


def test_reencrypt_throttling_stops_after_two_attempts():
    harness = Harness()
    generated = wrap_with_old_key(harness)
    harness.client.script(
        OP_REENCRYPT,
        service_error("ThrottlingException"),
        service_error("ThrottlingException"),
        service_error("ThrottlingException"),
    )

    with pytest.raises(KeyUnavailableError) as info:
        harness.maintenance(approved=business_epochs(harness)).rewrap_data_key(
            generated.wrapped, context=make_context()
        )

    assert str(info.value) == KMS_UNAVAILABLE
    assert operation_names(harness.client) == [OP_REENCRYPT, OP_REENCRYPT]
    assert harness.sleep.requested == [0.1]


# Retries: only throttling, temporary codes and transient transport errors


@pytest.mark.parametrize("code", RETRY_CODES, ids=RETRY_CODES)
def test_retryable_code_succeeds_on_the_second_attempt(code):
    harness = Harness()
    harness.client.script(OP_GENERATE, service_error(code))

    generated = harness.runtime().create_data_key(context=make_context())

    assert len(generated.plaintext_key) == 32
    assert operation_names(harness.client) == [OP_GENERATE, OP_GENERATE]
    assert harness.sleep.requested == [0.1]


@pytest.mark.parametrize("error_type", [FakeTransportError, FakeTimeout])
def test_transient_transport_error_succeeds_on_the_second_attempt(error_type):
    harness = Harness()
    harness.client.script(OP_GENERATE, error_type("transient"))

    generated = harness.runtime().create_data_key(context=make_context())

    assert len(generated.plaintext_key) == 32
    assert operation_names(harness.client) == [OP_GENERATE, OP_GENERATE]


def test_two_retryable_failures_stop_after_two_calls_with_one_error():
    harness = Harness()
    harness.client.script(
        OP_GENERATE,
        service_error("ThrottlingException"),
        service_error("ThrottlingException"),
    )

    with pytest.raises(KeyUnavailableError) as info:
        harness.runtime().create_data_key(context=make_context())

    assert str(info.value) == KMS_UNAVAILABLE
    assert operation_names(harness.client) == [OP_GENERATE, OP_GENERATE]
    assert harness.sleep.requested == [0.1]


def test_max_attempts_one_gives_one_call_even_for_a_retryable_error():
    harness = Harness(limits=kms.KmsCallLimits(max_attempts=1))
    harness.client.script(OP_GENERATE, service_error("ThrottlingException"))

    with pytest.raises(KeyUnavailableError):
        harness.runtime().create_data_key(context=make_context())

    assert operation_names(harness.client) == [OP_GENERATE]
    assert harness.sleep.requested == []


def test_retry_of_a_decrypt_succeeds_on_the_second_attempt():
    harness = Harness()
    generated = harness.runtime().create_data_key(context=make_context())
    harness.client.calls.clear()
    harness.client.script(OP_DECRYPT, FakeTimeout("read timed out"))

    plaintext = harness.runtime().unwrap_data_key(
        generated.wrapped, context=make_context()
    )

    assert plaintext == generated.plaintext_key
    assert operation_names(harness.client) == [OP_DECRYPT, OP_DECRYPT]


# Limits and client settings


LIMIT_CASES = [
    ("connect_timeout_seconds", -1.0, ValueError),
    ("connect_timeout_seconds", math.nan, ValueError),
    ("connect_timeout_seconds", math.inf, ValueError),
    ("connect_timeout_seconds", True, TypeError),
    ("read_timeout_seconds", 0, ValueError),
    ("read_timeout_seconds", math.inf, ValueError),
    ("deadline_seconds", 2.9, ValueError),
    ("deadline_seconds", math.nan, ValueError),
    ("deadline_seconds", 0, ValueError),
    ("retry_delay_seconds", -0.1, ValueError),
    ("retry_delay_seconds", math.nan, ValueError),
    ("max_attempts", 0, ValueError),
    ("max_attempts", 3, ValueError),
    ("max_attempts", True, TypeError),
    ("max_attempts", 1.0, TypeError),
    ("connect_timeout_seconds", 5.5, ValueError),
    ("read_timeout_seconds", 10.5, ValueError),
    ("deadline_seconds", 30.5, ValueError),
    ("retry_delay_seconds", 1.5, ValueError),
]


def limit_ids(cases):
    ids = []
    for case in cases:
        ids.append(case[0] + "-" + str(case[1]))
    return ids


@pytest.mark.parametrize(
    ("field_name", "value", "error_type"),
    LIMIT_CASES,
    ids=limit_ids(LIMIT_CASES),
)
def test_invalid_limits_are_rejected(field_name, value, error_type):
    with pytest.raises(error_type):
        kms.KmsCallLimits(**{field_name: value})


def test_limits_at_the_upper_bounds_are_accepted():
    limits = kms.KmsCallLimits(
        connect_timeout_seconds=5.0,
        read_timeout_seconds=10.0,
        deadline_seconds=30.0,
        retry_delay_seconds=1.0,
    )

    assert limits.connect_timeout_seconds == 5.0
    assert limits.read_timeout_seconds == 10.0
    assert limits.deadline_seconds == 30.0
    assert limits.retry_delay_seconds == 1.0
    Harness(limits=limits).runtime()


def test_default_limits_are_one_second_connect_two_seconds_read_two_attempts():
    limits = kms.KmsCallLimits()

    assert limits.connect_timeout_seconds == 1.0
    assert limits.read_timeout_seconds == 2.0
    assert limits.max_attempts == 2
    assert limits.deadline_seconds == 6.5
    assert limits.retry_delay_seconds == 0.1


def test_required_client_settings_are_the_settings_the_adapter_accepts():
    settings = kms.KmsCallLimits().required_client_settings()

    assert settings == {
        "connect_timeout": 1.0,
        "read_timeout": 2.0,
        "retries": {"total_max_attempts": 1, "mode": "standard"},
    }
    meta = FakeMeta(
        FakeConfig(
            settings["connect_timeout"],
            settings["read_timeout"],
            settings["retries"],
        )
    )
    Harness(meta=meta).runtime()


CLIENT_CONFIG_CASES = [
    (
        "sdk-retries-two",
        FakeMeta(FakeConfig(1.0, 2.0, {"total_max_attempts": 2, "mode": "standard"})),
    ),
    (
        "sdk-retries-three",
        FakeMeta(FakeConfig(1.0, 2.0, {"total_max_attempts": 3, "mode": "legacy"})),
    ),
    ("adaptive-mode", FakeMeta(FakeConfig(1.0, 2.0, {"total_max_attempts": 1, "mode": "adaptive"}))),
    ("config-missing", FakeMeta(None)),
    ("retries-missing", FakeMeta(FakeConfig(1.0, 2.0, None))),
    ("retries-not-mapping", FakeMeta(FakeConfig(1.0, 2.0, 1))),
    ("connect-too-large", FakeMeta(FakeConfig(1.5, 2.0, {"total_max_attempts": 1, "mode": "standard"}))),
    ("read-too-large", FakeMeta(FakeConfig(1.0, 2.5, {"total_max_attempts": 1, "mode": "standard"}))),
    ("connect-unset", FakeMeta(FakeConfig(None, 2.0, {"total_max_attempts": 1, "mode": "standard"}))),
    ("read-zero", FakeMeta(FakeConfig(1.0, 0, {"total_max_attempts": 1, "mode": "standard"}))),
]


@pytest.mark.parametrize(
    ("name", "meta"), CLIENT_CONFIG_CASES, ids=ids_of(CLIENT_CONFIG_CASES)
)
def test_client_that_can_multiply_retries_or_wait_too_long_is_rejected(name, meta):
    with pytest.raises(ValueError):
        Harness(meta=meta).runtime()


def test_client_without_meta_is_rejected():
    with pytest.raises(ValueError):
        kms.KmsKeyProvider(
            client=object(),
            registry=make_registry(),
            provider_id=PROVIDER_ID,
            capability=kr.CAPABILITY_BUSINESS_RUNTIME,
            error_types=ERROR_TYPES,
        )


def test_client_with_shorter_timeouts_is_accepted():
    meta = FakeMeta(FakeConfig(0.5, 1.0, {"total_max_attempts": 1, "mode": "standard"}))

    Harness(meta=meta).runtime()


# Overall deadline


def test_slow_first_attempt_leaves_no_time_for_a_second_attempt():
    harness = Harness()
    harness.client.script(
        OP_GENERATE, Delay(4.0, service_error("ThrottlingException"))
    )

    with pytest.raises(KeyUnavailableError):
        harness.runtime().create_data_key(context=make_context())

    assert operation_names(harness.client) == [OP_GENERATE]
    assert harness.sleep.requested == []


def test_sleep_that_overshoots_prevents_the_second_attempt():
    harness = Harness(extra_sleep=3.6)
    harness.client.script(OP_GENERATE, service_error("ThrottlingException"))

    with pytest.raises(KeyUnavailableError):
        harness.runtime().create_data_key(context=make_context())

    assert operation_names(harness.client) == [OP_GENERATE]
    assert harness.sleep.requested == [0.1]


def test_success_returned_after_the_deadline_is_discarded():
    harness = Harness()
    harness.client.script(OP_GENERATE, Delay(7.0))

    with pytest.raises(KeyUnavailableError) as info:
        harness.runtime().create_data_key(context=make_context())

    assert str(info.value) == KMS_UNAVAILABLE
    assert operation_names(harness.client) == [OP_GENERATE]


def test_retry_that_fits_inside_the_deadline_succeeds():
    harness = Harness()
    harness.client.script(
        OP_GENERATE, Delay(1.0, service_error("ThrottlingException"))
    )

    generated = harness.runtime().create_data_key(context=make_context())

    assert len(generated.plaintext_key) == 32
    assert operation_names(harness.client) == [OP_GENERATE, OP_GENERATE]


def test_deadline_too_short_for_a_retry_prevents_the_second_attempt():
    harness = Harness(limits=kms.KmsCallLimits(deadline_seconds=3.0))
    harness.client.script(OP_GENERATE, service_error("ThrottlingException"))

    with pytest.raises(KeyUnavailableError):
        harness.runtime().create_data_key(context=make_context())

    assert operation_names(harness.client) == [OP_GENERATE]
    assert harness.sleep.requested == []


def test_total_fake_time_stays_within_the_deadline():
    harness = Harness()
    start = harness.clock.now
    harness.client.script(
        OP_GENERATE,
        Delay(3.0, service_error("ThrottlingException")),
        Delay(3.0, service_error("ThrottlingException")),
    )

    with pytest.raises(KeyUnavailableError):
        harness.runtime().create_data_key(context=make_context())

    elapsed = harness.clock.now - start
    assert operation_names(harness.client) == [OP_GENERATE, OP_GENERATE]
    assert elapsed > 0
    assert elapsed <= harness.limits.deadline_seconds


# Registry validation


ALIAS_CASES = [
    ("alias-arn", "arn:aws:kms:eu-north-1:000000000000:alias/business-field"),
    ("plain-name", "FAKE-business-2"),
    ("short-account", "arn:aws:kms:eu-north-1:00000000000:key/FAKE-business-2"),
    ("letters-in-account", "arn:aws:kms:eu-north-1:00000000000A:key/FAKE-business-2"),
    ("empty-key-id", "arn:aws:kms:eu-north-1:000000000000:key/"),
    ("other-service", "arn:aws:s3:eu-north-1:000000000000:key/FAKE-business-2"),
]


@pytest.mark.parametrize(
    ("name", "reference"), ALIAS_CASES, ids=ids_of(ALIAS_CASES)
)
def test_registry_reference_that_is_not_a_key_arn_is_rejected(name, reference):
    harness = Harness()

    with pytest.raises(ValueError):
        harness.runtime(registry=make_registry(business_v2_reference=reference))


def test_unknown_stored_version_is_unavailable_without_a_kms_call():
    harness = Harness()
    wrapped = km.WrappedDataKey(
        provider_id=PROVIDER_ID,
        kek_id=BUSINESS_KEK,
        kek_version=9,
        wrapped_key=b"FAKE-BLOB-stored",
    )

    with pytest.raises(KeyUnavailableError) as info:
        harness.runtime().unwrap_data_key(wrapped, context=make_context())

    assert str(info.value) == REFERENCE_ERROR
    assert harness.client.calls == []


def test_unknown_stored_kek_id_is_unavailable_without_a_kms_call():
    harness = Harness()
    wrapped = km.WrappedDataKey(
        provider_id=PROVIDER_ID,
        kek_id="other-kek",
        kek_version=2,
        wrapped_key=b"FAKE-BLOB-stored",
    )

    with pytest.raises(KeyUnavailableError):
        harness.runtime().unwrap_data_key(wrapped, context=make_context())

    assert harness.client.calls == []


def test_stored_wrapped_key_of_another_provider_is_rejected_without_a_kms_call():
    harness = Harness()
    wrapped = km.WrappedDataKey(
        provider_id="other-kms",
        kek_id=BUSINESS_KEK,
        kek_version=2,
        wrapped_key=b"FAKE-BLOB-stored",
    )

    with pytest.raises(EncryptedDataError) as info:
        harness.runtime().unwrap_data_key(wrapped, context=make_context())

    assert str(info.value) == REJECTED_ERROR
    assert harness.client.calls == []


# Secrets: logs, messages and chained errors


def test_failure_log_holds_only_operation_category_and_correlation_id(caplog):
    harness = Harness()
    harness.correlation_id = "req-ABC-123"
    generated = harness.runtime().create_data_key(context=make_context())
    harness.client.script(
        OP_DECRYPT, service_error("AccessDeniedException", CANARY)
    )
    caplog.set_level(logging.WARNING, logger="carelog.security.kms_key_provider")

    with pytest.raises(KeyUnavailableError):
        harness.runtime().unwrap_data_key(generated.wrapped, context=make_context())

    messages = log_messages(caplog)
    assert messages == [
        "kms operation failed: operation=Decrypt category=refused correlation_id=req-ABC-123"
    ]
    markers = [
        CANARY,
        ARN_BUSINESS_V2,
        generated.plaintext_key.hex(),
        generated.wrapped.wrapped_key.hex(),
        generated.wrapped.wrapped_key.decode("ascii"),
        SCOPE_ID.hex(),
    ]
    for marker in markers:
        assert marker not in caplog.text


@pytest.mark.parametrize(
    "correlation_id",
    ["", "bad id", "req\nforged=1", "x" * 65],
    ids=["empty", "space", "newline", "too-long"],
)
def test_unsafe_correlation_id_is_logged_as_unknown(caplog, correlation_id):
    harness = Harness()
    harness.correlation_id = correlation_id
    harness.client.script(OP_GENERATE, service_error("AccessDeniedException"))
    caplog.set_level(logging.WARNING, logger="carelog.security.kms_key_provider")

    with pytest.raises(KeyUnavailableError):
        harness.runtime().create_data_key(context=make_context())

    messages = log_messages(caplog)
    assert messages == [
        "kms operation failed: operation=GenerateDataKey category=refused correlation_id=unknown"
    ]
    assert "forged" not in caplog.text


def test_bad_response_is_logged_with_the_bad_response_category(caplog):
    harness = Harness()
    harness.client.script(OP_GENERATE, Reply("not a mapping"))
    caplog.set_level(logging.WARNING, logger="carelog.security.kms_key_provider")

    with pytest.raises(KeyUnavailableError):
        harness.runtime().create_data_key(context=make_context())

    messages = log_messages(caplog)
    assert messages == [
        "kms operation failed: operation=GenerateDataKey category=bad-response correlation_id=req-test-0001"
    ]


def make_canary_backend():
    return FakeBackendError(CANARY)


def make_canary_refused():
    return service_error("AccessDeniedException", CANARY)


def make_canary_transient():
    return FakeTransportError(CANARY)


def make_canary_rejected():
    return service_error("IncorrectKeyException", CANARY)


CANARY_FACTORIES = [
    ("backend", make_canary_backend),
    ("refused", make_canary_refused),
    ("transient", make_canary_transient),
    ("rejected-data", make_canary_rejected),
]


@pytest.mark.parametrize(
    ("name", "make_error"), CANARY_FACTORIES, ids=ids_of(CANARY_FACTORIES)
)
def test_raised_error_has_no_chain_and_no_backend_text(name, make_error):
    harness = Harness()
    generated = harness.runtime().create_data_key(context=make_context())
    harness.client.calls.clear()
    harness.client.script(OP_DECRYPT, make_error(), make_error())

    with pytest.raises((KeyUnavailableError, EncryptedDataError)) as info:
        harness.runtime().unwrap_data_key(generated.wrapped, context=make_context())

    if name == "rejected-data":
        assert_clean_error(info.value, REJECTED_ERROR)
    else:
        assert_clean_error(info.value, KMS_UNAVAILABLE)


def test_bad_response_error_has_no_chain_and_no_backend_text():
    harness = Harness()
    harness.client.script(OP_GENERATE, Edit({"Plaintext": b"\x00" * 32}))

    with pytest.raises(KeyUnavailableError) as info:
        harness.runtime().create_data_key(context=make_context())

    assert_clean_error(info.value, RESPONSE_ERROR)


# A rejected answer that carries the plaintext canary must not keep it


def canary_plaintext():
    """Return a 32 byte data key that starts with the canary text."""
    # A data key has 32 bytes, so the padding fills the rest of the length.
    return CANARY.encode("ascii") + bytes(32 - len(CANARY))


def canary_edit(changes):
    """Return an edit that also puts the canary into the Plaintext of the answer."""
    values = {"Plaintext": canary_plaintext()}
    values.update(changes)
    return Edit(values)


def value_holds_canary(value):
    """Tell whether a local value is the canary or contains it, also in dict values."""
    if isinstance(value, bytes):
        return CANARY.encode("ascii") in value
    if isinstance(value, str):
        return CANARY in value
    if isinstance(value, dict):
        for item in value.values():
            if value_holds_canary(item):
                return True
        return False
    if isinstance(value, (list, tuple)):
        for item in value:
            if value_holds_canary(item):
                return True
    return False


def kms_frames_of(error):
    """Return the traceback frames that run code of kms_key_provider.py."""
    frames = []
    for frame, _ in traceback.walk_tb(error.__traceback__):
        if frame.f_code.co_filename.endswith("kms_key_provider.py"):
            frames.append(frame)
    return frames


CANARY_ANSWER_CASES = [
    ("generate-empty-blob", OP_GENERATE, canary_edit({"CiphertextBlob": b""})),
    ("generate-other-key", OP_GENERATE, canary_edit({"KeyId": ARN_OTHER})),
    (
        "decrypt-wrong-algorithm",
        OP_DECRYPT,
        canary_edit({"EncryptionAlgorithm": "RSAES_OAEP_SHA_256"}),
    ),
    ("decrypt-other-key", OP_DECRYPT, canary_edit({"KeyId": ARN_OTHER})),
]


@pytest.mark.parametrize(
    ("name", "operation", "outcome"),
    CANARY_ANSWER_CASES,
    ids=ids_of(CANARY_ANSWER_CASES),
)
def test_rejected_answer_with_the_canary_leaves_no_canary_in_kms_frames(
    name, operation, outcome
):
    harness = Harness()
    wrapped = None
    if operation == OP_DECRYPT:
        wrapped = harness.runtime().create_data_key(context=make_context()).wrapped
        harness.client.calls.clear()
    harness.client.script(operation, outcome)

    with pytest.raises(KeyUnavailableError) as info:
        run_runtime(harness, operation, wrapped)

    assert str(info.value) == RESPONSE_ERROR
    frames = kms_frames_of(info.value)
    # Control: the traceback really runs through the adapter.
    assert len(frames) > 0
    for frame in frames:
        for value in frame.f_locals.values():
            assert value_holds_canary(value) is False


# Maintenance: ReEncrypt only


def test_rewrap_makes_only_one_reencrypt_call_and_no_decrypt_or_generate():
    harness = Harness()
    generated = wrap_with_old_key(harness)

    harness.maintenance(approved=business_epochs(harness)).rewrap_data_key(
        generated.wrapped, context=make_context()
    )

    assert operation_names(harness.client) == [OP_REENCRYPT]


def test_rewrap_refuses_an_unapproved_source_without_a_reencrypt_call():
    harness = Harness()
    generated = wrap_with_old_key(harness)
    approved = [find_entry(harness.registry, BUSINESS, 2)]

    with pytest.raises(KeyUnavailableError) as info:
        harness.maintenance(approved=approved).rewrap_data_key(
            generated.wrapped, context=make_context()
        )

    assert str(info.value) == "key reference is not available"
    assert harness.client.calls == []


def test_rewrap_refuses_an_unapproved_destination_without_a_reencrypt_call():
    harness = Harness()
    generated = wrap_with_old_key(harness)
    approved = [find_entry(harness.registry, BUSINESS, 1)]

    with pytest.raises(KeyUnavailableError) as info:
        harness.maintenance(approved=approved).rewrap_data_key(
            generated.wrapped, context=make_context()
        )

    assert str(info.value) == NOT_APPROVED_ERROR
    assert harness.client.calls == []


def test_rewrap_with_an_empty_policy_makes_no_kms_call():
    harness = Harness()
    generated = wrap_with_old_key(harness)

    with pytest.raises(KeyUnavailableError):
        harness.maintenance(approved=[]).rewrap_data_key(
            generated.wrapped, context=make_context()
        )

    assert harness.client.calls == []


# No plaintext cache


def test_two_unwraps_make_two_decrypt_calls():
    harness = Harness()
    generated = harness.runtime().create_data_key(context=make_context())
    provider = harness.runtime()

    first = provider.unwrap_data_key(generated.wrapped, context=make_context())
    second = provider.unwrap_data_key(generated.wrapped, context=make_context())

    assert first == generated.plaintext_key
    assert second == generated.plaintext_key
    assert operation_names(harness.client) == [OP_GENERATE, OP_DECRYPT, OP_DECRYPT]


# Import boundaries


def imported_names(tree):
    names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.append(alias.name)
        if isinstance(node, ast.ImportFrom) and node.module is not None:
            names.append(node.module)
            for alias in node.names:
                names.append(node.module + "." + alias.name)
    return names


def test_kms_source_does_not_import_key_maintenance():
    tree = ast.parse(KMS_PATH.read_text(encoding="utf-8"))
    names = imported_names(tree)

    # Control: the maintenance policy import is seen, so the scan works.
    assert "carelog.security.key_maintenance_policy" in names
    for name in names:
        assert name != "carelog.security.key_maintenance"
        assert not name.startswith("carelog.security.key_maintenance.")


FORBIDDEN_LOADED_NAMES = [
    "carelog.security.key_maintenance",
    "carelog.security.key_maintenance_policy",
    "boto3",
    "botocore",
]
FORBIDDEN_LOADED_PREFIXES = ["carelog.security.dev_", "boto3.", "botocore."]
FRESH_IMPORT_CODE = (
    "import json\n"
    "import sys\n"
    "import carelog.security.kms_key_provider\n"
    "print(json.dumps(sorted(sys.modules)))\n"
)


def is_forbidden_loaded(name):
    if name in FORBIDDEN_LOADED_NAMES:
        return True
    for prefix in FORBIDDEN_LOADED_PREFIXES:
        if name.startswith(prefix):
            return True
    return False


def test_fresh_import_loads_no_maintenance_dev_or_sdk_module():
    completed = subprocess.run(
        [sys.executable, "-B", "-c", FRESH_IMPORT_CODE],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stderr == ""
    loaded = json.loads(completed.stdout)
    assert "carelog.security.kms_key_provider" in loaded
    forbidden = []
    for name in loaded:
        if is_forbidden_loaded(name):
            forbidden.append(name)
    assert forbidden == []
