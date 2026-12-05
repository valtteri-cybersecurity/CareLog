"""Provider conformance for the key management boundary (SEC-07).

A conformance check needs both capabilities of one provider pair: the runtime
side that creates and unwraps keys, and the maintenance side that rewraps them.
Only these tests hold both sides together. The application never does.

Two pairs are checked: the development pair and FakeVault, a small independent
pair that does not use AES-GCM. The checked rewrap cannot compare plaintext keys,
so the conformance check does that. Faulty maintenance providers must make the
same check fail. This keeps the removed runtime equality check as regression
protection. All keys and values are synthetic.
"""

import dataclasses
import secrets

import pytest

from carelog.security import aad
from carelog.security import aead
from carelog.security import dev_keyring
from carelog.security import key_maintenance as maint
from carelog.security import key_management as km
from carelog.security.dev_key_maintenance import DevMaintenanceKeyProvider
from carelog.security.dev_key_provider import DevKeyProvider
from carelog.security.dev_keyring import DevKey
from carelog.security.dev_keyring import DevKeyring
from carelog.security.errors import EncryptedDataError
from carelog.security.errors import KeyUnavailableError

PURPOSE = km.KEY_PURPOSE_BUSINESS_FIELD
OTHER_PURPOSE = km.KEY_PURPOSE_AUTHENTICATOR_SEED
KEK_ID = "conf-kek"
SEED_KEK_ID = "conf-seed-kek"
KEK_VERSION = 1
FAKE_PROVIDER_ID = "fake-vault"
FAKE_MISSING_KEY_MESSAGE = "fake key is not available"
DEV_KEY_BYTES = bytes(range(1, 33))
DEV_SEED_KEY_BYTES = bytes(range(33, 65))
OTHER_DATA_KEY = bytes(range(64, 96))
SCOPE_ID = bytes(range(1, 17))
OTHER_SCOPE_ID = bytes(range(17, 33))
DEK_ID = bytes(range(33, 49))
PLAINTEXT = b"synthetic field value"
CONTEXT = km.KeyContext(scope_id=SCOPE_ID, key_purpose=PURPOSE)


def field_aad():
    return aad.build_field_aad(
        scope_id=SCOPE_ID,
        purpose_id=aad.PURPOSE_BUSINESS_FIELD,
        resource_id=aad.RESOURCE_CLIENT,
        field_id=1,
        record_id=5,
        revision=1,
        dek_id=DEK_ID,
    )


class FakeVault:
    """An independent key store that keeps data keys in a private table.

    It does not use AES-GCM. Each entry binds the key to its purpose and scope,
    as the development provider does with its AAD.
    """

    def __init__(self):
        self._table = {}

    def wrap_key(self, context, plaintext_key):
        handle = secrets.token_bytes(16)
        self._table[handle] = (context.key_purpose, context.scope_id, plaintext_key)
        return km.WrappedDataKey(
            provider_id=FAKE_PROVIDER_ID,
            kek_id=KEK_ID,
            kek_version=KEK_VERSION,
            wrapped_key=handle,
        )

    def open_key(self, wrapped, context):
        if wrapped.provider_id != FAKE_PROVIDER_ID:
            raise EncryptedDataError("wrapped key data was rejected")
        if wrapped.kek_id != KEK_ID or wrapped.kek_version != KEK_VERSION:
            raise KeyUnavailableError(FAKE_MISSING_KEY_MESSAGE)
        entry = self._table.get(wrapped.wrapped_key)
        if entry is None:
            raise KeyUnavailableError(FAKE_MISSING_KEY_MESSAGE)
        purpose, scope_id, plaintext_key = entry
        if purpose != context.key_purpose or scope_id != context.scope_id:
            raise EncryptedDataError("wrapped key data was rejected")
        return plaintext_key


class FakeRuntimeProvider:
    """The runtime side of the fake pair. It has no rewrap method."""

    def __init__(self, vault):
        self._vault = vault

    @property
    def provider_id(self):
        return FAKE_PROVIDER_ID

    def create_data_key(self, *, context):
        plaintext_key = secrets.token_bytes(aead.KEY_BYTE_LENGTH)
        wrapped = self._vault.wrap_key(context, plaintext_key)
        return km.GeneratedDataKey(plaintext_key=plaintext_key, wrapped=wrapped)

    def unwrap_data_key(self, wrapped, *, context):
        return self._vault.open_key(wrapped, context)


class FakeMaintenanceProvider:
    """The maintenance side of the fake pair. It has no create or unwrap method."""

    def __init__(self, vault):
        self._vault = vault

    @property
    def provider_id(self):
        return FAKE_PROVIDER_ID

    def rewrap_data_key(self, wrapped, *, context):
        plaintext_key = self._vault.open_key(wrapped, context)
        return self._vault.wrap_key(context, plaintext_key)


@dataclasses.dataclass
class ProviderPair:
    """Both capabilities of one provider, plus a test-only way to wrap a key.

    wrap(context, plaintext_key) returns a wrapped key that the pair accepts. It
    exists only so that faulty providers can build wrong answers.
    """

    runtime: object
    maintenance: object
    wrap: object


def make_dev_pair():
    key = DevKey(
        key_purpose=PURPOSE,
        kek_id=KEK_ID,
        kek_version=KEK_VERSION,
        key_bytes=DEV_KEY_BYTES,
    )
    # A second purpose is needed, so that a wrong-purpose answer can be built.
    seed_key = DevKey(
        key_purpose=OTHER_PURPOSE,
        kek_id=SEED_KEK_ID,
        kek_version=KEK_VERSION,
        key_bytes=DEV_SEED_KEY_BYTES,
    )
    keyring = DevKeyring(environment="test", keys=(key, seed_key))

    def wrap(context, plaintext_key):
        active_key = keyring.find_active_key(context.key_purpose)
        return dev_keyring.wrap_with_key(active_key, plaintext_key, context)

    return ProviderPair(
        runtime=DevKeyProvider(keyring=keyring),
        maintenance=DevMaintenanceKeyProvider(keyring=keyring),
        wrap=wrap,
    )


def make_fake_pair():
    vault = FakeVault()
    return ProviderPair(
        runtime=FakeRuntimeProvider(vault),
        maintenance=FakeMaintenanceProvider(vault),
        wrap=vault.wrap_key,
    )


PAIR_FACTORIES = [make_dev_pair, make_fake_pair]
PAIR_IDS = ["dev", "fake"]


@pytest.fixture(params=PAIR_FACTORIES, ids=PAIR_IDS)
def pair(request):
    return request.param()


class FaultyMaintenanceProvider:
    """A maintenance provider that answers with a wrong key, scope or handle.

    It uses test-only access to the runtime side of the pair to build the wrong
    answer. The checked rewrap cannot see a fault that keeps the provider id,
    the kek id and the version. In the development pair each purpose has its own
    kek id, so the checked rewrap itself rejects a wrong-purpose answer there.
    """

    def __init__(self, pair, *, mode):
        self._pair = pair
        self._mode = mode

    @property
    def provider_id(self):
        return self._pair.runtime.provider_id

    def rewrap_data_key(self, wrapped, *, context):
        if self._mode == "unknown-handle":
            return km.WrappedDataKey(
                provider_id=self._pair.runtime.provider_id,
                kek_id=KEK_ID,
                kek_version=KEK_VERSION,
                wrapped_key=b"no-such-stored-key",
            )
        data_key = self._pair.runtime.unwrap_data_key(wrapped, context=context)
        if self._mode == "other-key":
            return self._pair.wrap(context, OTHER_DATA_KEY)
        if self._mode == "other-scope":
            other_scope = km.KeyContext(scope_id=OTHER_SCOPE_ID, key_purpose=PURPOSE)
            return self._pair.wrap(other_scope, data_key)
        if self._mode == "other-purpose":
            other_purpose = km.KeyContext(scope_id=SCOPE_ID, key_purpose=OTHER_PURPOSE)
            return self._pair.wrap(other_purpose, data_key)
        raise AssertionError("unknown fault mode")


def faulty_pair(pair, mode):
    return ProviderPair(
        runtime=pair.runtime,
        maintenance=FaultyMaintenanceProvider(pair, mode=mode),
        wrap=pair.wrap,
    )


def check_rewrap_conformance(pair):
    """Assert that a rewrap keeps the data key, the field data and the scope.

    This is the test-only check that a maintenance provider is correct. It uses
    both capabilities of one pair, which the application never has together.
    """
    generated = km.create_checked_data_key(pair.runtime, context=CONTEXT)
    payload = aead.encrypt_bytes(generated.plaintext_key, PLAINTEXT, field_aad())

    rewrapped = maint.rewrap_checked_data_key(pair.maintenance, generated.wrapped, context=CONTEXT)
    data_key = km.unwrap_checked_data_key(pair.runtime, rewrapped, context=CONTEXT)

    assert rewrapped.wrapped_key != generated.wrapped.wrapped_key
    assert data_key == generated.plaintext_key
    assert aead.decrypt_bytes(data_key, payload, field_aad()) == PLAINTEXT

    other_scope = km.KeyContext(scope_id=OTHER_SCOPE_ID, key_purpose=PURPOSE)
    with pytest.raises(EncryptedDataError):
        km.unwrap_checked_data_key(pair.runtime, rewrapped, context=other_scope)


# Conformance of the real pairs


def test_create_and_unwrap_return_the_same_data_key(pair):
    generated = km.create_checked_data_key(pair.runtime, context=CONTEXT)

    data_key = km.unwrap_checked_data_key(pair.runtime, generated.wrapped, context=CONTEXT)

    assert len(generated.plaintext_key) == aead.KEY_BYTE_LENGTH
    assert generated.wrapped.provider_id == pair.runtime.provider_id
    assert generated.wrapped.kek_id == KEK_ID
    assert generated.wrapped.kek_version == KEK_VERSION
    assert data_key == generated.plaintext_key


def test_rewrap_conformance_holds_for_the_pair(pair):
    check_rewrap_conformance(pair)


def test_field_encrypted_before_rewrap_decrypts_after_rewrap(pair):
    generated = km.create_checked_data_key(pair.runtime, context=CONTEXT)
    payload = aead.encrypt_bytes(generated.plaintext_key, PLAINTEXT, field_aad())

    rewrapped = maint.rewrap_checked_data_key(pair.maintenance, generated.wrapped, context=CONTEXT)
    rewrapped_key = km.unwrap_checked_data_key(pair.runtime, rewrapped, context=CONTEXT)

    assert aead.decrypt_bytes(rewrapped_key, payload, field_aad()) == PLAINTEXT


def test_wrong_field_context_is_rejected_after_rewrap(pair):
    generated = km.create_checked_data_key(pair.runtime, context=CONTEXT)
    payload = aead.encrypt_bytes(generated.plaintext_key, PLAINTEXT, field_aad())
    rewrapped = maint.rewrap_checked_data_key(pair.maintenance, generated.wrapped, context=CONTEXT)
    data_key = km.unwrap_checked_data_key(pair.runtime, rewrapped, context=CONTEXT)
    other_context = aad.build_field_aad(
        scope_id=SCOPE_ID,
        purpose_id=aad.PURPOSE_BUSINESS_FIELD,
        resource_id=aad.RESOURCE_CLIENT,
        field_id=1,
        record_id=6,
        revision=1,
        dek_id=DEK_ID,
    )

    with pytest.raises(EncryptedDataError) as excinfo:
        aead.decrypt_bytes(data_key, payload, other_context)

    assert str(excinfo.value) == "encrypted data was rejected"


def test_wrong_scope_prevents_unwrap_and_rewrap(pair):
    generated = km.create_checked_data_key(pair.runtime, context=CONTEXT)
    other_scope = km.KeyContext(scope_id=OTHER_SCOPE_ID, key_purpose=PURPOSE)

    with pytest.raises(EncryptedDataError):
        km.unwrap_checked_data_key(pair.runtime, generated.wrapped, context=other_scope)
    with pytest.raises(EncryptedDataError):
        maint.rewrap_checked_data_key(pair.maintenance, generated.wrapped, context=other_scope)


def test_wrong_purpose_prevents_unwrap_and_rewrap(pair):
    generated = km.create_checked_data_key(pair.runtime, context=CONTEXT)
    other_purpose = km.KeyContext(scope_id=SCOPE_ID, key_purpose=OTHER_PURPOSE)

    with pytest.raises(EncryptedDataError):
        km.unwrap_checked_data_key(pair.runtime, generated.wrapped, context=other_purpose)
    with pytest.raises(EncryptedDataError):
        maint.rewrap_checked_data_key(pair.maintenance, generated.wrapped, context=other_purpose)


UNKNOWN_KEY_CHANGES = [
    ("unknown-kek-id", "kek_id", "unknown-kek"),
    ("unknown-version", "kek_version", 9),
]


@pytest.mark.parametrize(
    ("label", "field", "value"),
    UNKNOWN_KEY_CHANGES,
    ids=[UNKNOWN_KEY_CHANGES[0][0], UNKNOWN_KEY_CHANGES[1][0]],
)
def test_unknown_kek_id_or_version_is_key_unavailable(pair, label, field, value):
    generated = km.create_checked_data_key(pair.runtime, context=CONTEXT)
    changed = dataclasses.replace(generated.wrapped, **{field: value})

    with pytest.raises(KeyUnavailableError):
        km.unwrap_checked_data_key(pair.runtime, changed, context=CONTEXT)


def test_rewrap_of_a_removed_key_is_key_unavailable(pair):
    generated = km.create_checked_data_key(pair.runtime, context=CONTEXT)
    changed = dataclasses.replace(generated.wrapped, kek_version=9)

    with pytest.raises(KeyUnavailableError):
        maint.rewrap_checked_data_key(pair.maintenance, changed, context=CONTEXT)


# Faulty maintenance providers must make the conformance check fail


FAULT_MODES = [
    ("other-key", AssertionError),
    ("other-scope", EncryptedDataError),
    ("other-purpose", (EncryptedDataError, KeyUnavailableError)),
    ("unknown-handle", (EncryptedDataError, KeyUnavailableError)),
]


@pytest.mark.parametrize(
    ("mode", "expected"),
    FAULT_MODES,
    ids=[FAULT_MODES[0][0], FAULT_MODES[1][0], FAULT_MODES[2][0], FAULT_MODES[3][0]],
)
def test_faulty_maintenance_provider_fails_the_conformance_check(pair, mode, expected):
    # Every faulty provider must fail the conformance check.
    broken = faulty_pair(pair, mode)

    with pytest.raises(expected):
        check_rewrap_conformance(broken)


def test_other_data_key_answer_is_accepted_by_the_checked_rewrap_alone(pair):
    # Shows the gap that the conformance check closes: the checked rewrap has no
    # way to see that the data key changed.
    broken = faulty_pair(pair, "other-key")
    generated = km.create_checked_data_key(pair.runtime, context=CONTEXT)

    rewrapped = maint.rewrap_checked_data_key(broken.maintenance, generated.wrapped, context=CONTEXT)

    assert rewrapped.kek_id == KEK_ID
    assert rewrapped.kek_version == KEK_VERSION


def test_dev_wrong_purpose_answer_is_rejected_by_the_checked_rewrap():
    dev_pair = make_dev_pair()
    broken = faulty_pair(dev_pair, "other-purpose")
    generated = km.create_checked_data_key(dev_pair.runtime, context=CONTEXT)

    with pytest.raises(KeyUnavailableError) as excinfo:
        maint.rewrap_checked_data_key(broken.maintenance, generated.wrapped, context=CONTEXT)

    assert str(excinfo.value) == km.PROVIDER_RESPONSE_ERROR


def test_fake_wrong_purpose_answer_is_only_rejected_by_the_later_unwrap():
    fake_pair = make_fake_pair()
    broken = faulty_pair(fake_pair, "other-purpose")
    generated = km.create_checked_data_key(fake_pair.runtime, context=CONTEXT)

    rewrapped = maint.rewrap_checked_data_key(broken.maintenance, generated.wrapped, context=CONTEXT)

    with pytest.raises(EncryptedDataError):
        km.unwrap_checked_data_key(fake_pair.runtime, rewrapped, context=CONTEXT)
