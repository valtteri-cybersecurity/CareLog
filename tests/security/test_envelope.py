"""Tests for envelope encryption (SEC-09), carelog.security.envelope.

All keys, identifiers, plaintexts and canary values are synthetic. Most tests
use no database. The storage test creates its own table in a temporary test
database; the application schema is not changed.
"""

import dataclasses
import secrets
from concurrent.futures import ThreadPoolExecutor

import pytest

from carelog.security import aad
from carelog.security import aead
from carelog.security import envelope as env
from carelog.security import key_management as km
from carelog.security.dev_key_provider import DevKeyProvider
from carelog.security.dev_keyring import DevKey
from carelog.security.dev_keyring import DevKeyring
from carelog.security.errors import EncryptedDataError
from carelog.security.errors import KeyUnavailableError


BUSINESS_KEY_BYTES = bytes(range(1, 33))
SEED_KEY_BYTES = bytes(range(33, 65))
SCOPE_ID = bytes(range(1, 17))
OTHER_SCOPE_ID = bytes(range(17, 33))
FIELD = aad.CLIENT_STREET_ADDRESS
RECORD_ID = 5
REVISION = 6
PLAINTEXT = b"CANARY-PLAINTEXT synthetic street 7"


def dev_provider():
    business_key = DevKey(
        key_purpose=km.KEY_PURPOSE_BUSINESS_FIELD,
        kek_id="envelope-kek",
        kek_version=1,
        key_bytes=BUSINESS_KEY_BYTES,
    )
    seed_key = DevKey(
        key_purpose=km.KEY_PURPOSE_AUTHENTICATOR_SEED,
        kek_id="envelope-seed-kek",
        kek_version=1,
        key_bytes=SEED_KEY_BYTES,
    )
    keyring = DevKeyring(environment="test", keys=(business_key, seed_key))
    return DevKeyProvider(keyring=keyring)


class RecordingProvider:
    """Passes calls to a development provider and records them."""

    def __init__(self):
        self.inner = dev_provider()
        self.create_contexts = []
        self.unwrap_contexts = []
        self.data_keys = []
        self.create_error = None
        self.unwrap_error = None

    @property
    def provider_id(self):
        return self.inner.provider_id

    def create_data_key(self, *, context):
        self.create_contexts.append(context)
        if self.create_error is not None:
            raise self.create_error
        generated = self.inner.create_data_key(context=context)
        self.data_keys.append(generated.plaintext_key)
        return generated

    def unwrap_data_key(self, wrapped, *, context):
        self.unwrap_contexts.append(context)
        if self.unwrap_error is not None:
            raise self.unwrap_error
        return self.inner.unwrap_data_key(wrapped, context=context)


class ContextBlindProvider(RecordingProvider):
    """A faulty provider that unwraps with the context used at creation."""

    def unwrap_data_key(self, wrapped, *, context):
        self.unwrap_contexts.append(context)
        return self.inner.unwrap_data_key(wrapped, context=self.create_contexts[0])


class CallRecorder:
    """Records the calls of a function and passes them on."""

    def __init__(self, function):
        self.function = function
        self.calls = []

    def __call__(self, *args):
        self.calls.append(args)
        return self.function(*args)


class FixedAnswer:
    """Returns the same value for every call."""

    def __init__(self, value):
        self.value = value

    def __call__(self, *args, **kwargs):
        return self.value


class Failure:
    """Raises the same error for every call."""

    def __init__(self, error):
        self.error = error

    def __call__(self, *args, **kwargs):
        raise self.error


def trusted(**overrides):
    values = {
        "scope_id": SCOPE_ID,
        "field": FIELD,
        "record_id": RECORD_ID,
        "revision": REVISION,
    }
    for name in overrides:
        values[name] = overrides[name]
    return values


def seal(provider, plaintext=PLAINTEXT, **overrides):
    return env.seal_field(provider, plaintext=plaintext, **trusted(**overrides))


def open_value(provider, sealed, **overrides):
    return env.open_field(provider, sealed, **trusted(**overrides))


def storage_values(sealed):
    return {
        "aad_version": sealed.aad_version,
        "dek_id": sealed.dek_id,
        "provider_id": sealed.wrapped.provider_id,
        "kek_id": sealed.wrapped.kek_id,
        "kek_version": sealed.wrapped.kek_version,
        "wrapped_key": sealed.wrapped.wrapped_key,
        "payload": sealed.payload,
    }


def flip_byte(value, position):
    changed = bytearray(value)
    changed[position] ^= 1
    return bytes(changed)


# Round trip


@pytest.mark.parametrize(
    "plaintext",
    [b"", PLAINTEXT, bytes(aead.MAX_PLAINTEXT_BYTE_LENGTH)],
    ids=["empty", "text", "maximum"],
)
def test_sealed_value_opens_in_the_same_context(plaintext):
    provider = RecordingProvider()

    sealed = seal(provider, plaintext=plaintext)

    assert open_value(provider, sealed) == plaintext


@pytest.mark.parametrize("field", sorted(aad.APPROVED_FIELDS))
def test_every_approved_field_uses_the_key_purpose_of_the_field(field):
    provider = RecordingProvider()

    sealed = seal(provider, field=field)

    assert open_value(provider, sealed, field=field) == PLAINTEXT
    expected = km.KeyContext(
        scope_id=SCOPE_ID, key_purpose=km.key_purpose_for_id(field[0])
    )
    assert provider.create_contexts == [expected]
    assert provider.unwrap_contexts == [expected]


def test_payload_is_bound_to_the_approved_version_1_aad():
    provider = RecordingProvider()

    sealed = seal(provider)

    expected_aad = aad.build_field_aad(
        scope_id=SCOPE_ID,
        purpose_id=FIELD[0],
        resource_id=FIELD[1],
        field_id=FIELD[2],
        record_id=RECORD_ID,
        revision=REVISION,
        dek_id=sealed.dek_id,
    )
    assert sealed.aad_version == 1
    assert len(sealed.dek_id) == 16
    assert aead.decrypt_bytes(provider.data_keys[0], sealed.payload, expected_aad) == PLAINTEXT


# One data key and one encryption for each attempt


def test_each_attempt_creates_one_data_key_and_encrypts_once(monkeypatch):
    provider = RecordingProvider()
    recorder = CallRecorder(env.encrypt_bytes)
    monkeypatch.setattr(env, "encrypt_bytes", recorder)

    seal(provider)

    assert len(provider.create_contexts) == 1
    assert len(recorder.calls) == 1
    assert recorder.calls[0][0] == provider.data_keys[0]
    assert provider.unwrap_contexts == []


def test_new_attempt_uses_a_new_data_key_dek_id_and_nonce(monkeypatch):
    provider = RecordingProvider()
    recorder = CallRecorder(env.encrypt_bytes)
    monkeypatch.setattr(env, "encrypt_bytes", recorder)

    first = seal(provider)
    second = seal(provider)

    assert len(provider.create_contexts) == 2
    assert len(recorder.calls) == 2
    assert recorder.calls[0][0] != recorder.calls[1][0]
    assert first.dek_id != second.dek_id
    assert first.wrapped.wrapped_key != second.wrapped.wrapped_key
    assert first.payload[6:18] != second.payload[6:18]


def test_retry_after_a_failed_encryption_uses_a_new_data_key(monkeypatch):
    provider = RecordingProvider()
    with monkeypatch.context() as patch:
        patch.setattr(env, "encrypt_bytes", Failure(OSError("synthetic failure")))
        with pytest.raises(OSError):
            seal(provider)

    sealed = seal(provider)

    assert len(provider.data_keys) == 2
    assert provider.data_keys[0] != provider.data_keys[1]
    assert open_value(provider, sealed) == PLAINTEXT


# The envelope object


def test_envelope_has_exactly_the_stored_parts_and_no_plaintext_key():
    provider = RecordingProvider()

    sealed = seal(provider)

    names = []
    for item in dataclasses.fields(sealed):
        names.append(item.name)
    assert names == ["aad_version", "dek_id", "wrapped", "payload"]
    assert provider.data_keys[0] not in sealed.wrapped.wrapped_key
    assert provider.data_keys[0] not in sealed.payload
    assert PLAINTEXT not in sealed.payload


@pytest.mark.parametrize("name", ["aad_version", "dek_id", "wrapped", "payload"])
def test_envelope_cannot_be_changed(name):
    sealed = seal(RecordingProvider())

    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(sealed, name, getattr(sealed, name))


def test_envelope_repr_hides_payload_and_wrapped_key():
    sealed = seal(RecordingProvider())

    text = repr(sealed)

    assert repr(sealed.payload) not in text
    assert repr(sealed.wrapped.wrapped_key) not in text


@pytest.mark.parametrize(
    ("name", "value", "error"),
    [
        ("aad_version", True, TypeError),
        ("aad_version", 2, ValueError),
        ("dek_id", bytearray(16), TypeError),
        ("dek_id", bytes(16), ValueError),
        ("dek_id", bytes(range(1, 16)), ValueError),
        ("wrapped", None, TypeError),
        ("payload", "text", TypeError),
        ("payload", b"CLAE", EncryptedDataError),
    ],
)
def test_constructor_rejects_unacceptable_values(name, value, error):
    sealed = seal(RecordingProvider())
    changes = {name: value}

    with pytest.raises(error):
        dataclasses.replace(sealed, **changes)


# Values read from storage


def test_envelope_from_storage_opens():
    provider = RecordingProvider()
    sealed = seal(provider)

    restored = env.encrypted_envelope_from_storage(**storage_values(sealed))

    assert restored == sealed
    assert open_value(provider, restored) == PLAINTEXT


DAMAGED_STORAGE_VALUES = [
    ("aad_version", None),
    ("aad_version", "1"),
    ("aad_version", True),
    ("aad_version", 0),
    ("aad_version", 2),
    ("dek_id", None),
    ("dek_id", bytes(16)),
    ("dek_id", bytes(range(1, 18))),
    ("provider_id", None),
    ("provider_id", "Not Valid"),
    ("kek_id", ""),
    ("kek_version", 0),
    ("wrapped_key", b""),
    ("wrapped_key", None),
    ("payload", None),
    ("payload", "text"),
    ("payload", b""),
    ("payload", b"XXXX" + bytes(30)),
    ("payload", b"CLAE\x02\x01" + bytes(28)),
    ("payload", b"CLAE\x01\x02" + bytes(28)),
    ("payload", b"CLAE\x01\x01" + bytes(aead.MAX_PAYLOAD_BYTE_LENGTH)),
]


@pytest.mark.parametrize(("name", "value"), DAMAGED_STORAGE_VALUES)
def test_damaged_storage_value_is_rejected_as_encrypted_data(name, value):
    values = storage_values(seal(RecordingProvider()))
    values[name] = value

    with pytest.raises(EncryptedDataError) as caught:
        env.encrypted_envelope_from_storage(**values)

    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("aad_version", 2),
        ("aad_version", True),
        ("dek_id", bytes(16)),
        ("wrapped", None),
        ("payload", b"CLAE"),
        ("payload", b"CLAE\x02\x01" + bytes(28)),
        ("payload", None),
    ],
)
def test_bypassed_constructor_is_rejected_before_unwrap(name, value):
    provider = RecordingProvider()
    sealed = seal(provider)
    object.__setattr__(sealed, name, value)

    with pytest.raises(EncryptedDataError):
        open_value(provider, sealed)

    assert provider.unwrap_contexts == []


def test_envelope_without_values_is_rejected_before_unwrap():
    provider = RecordingProvider()
    empty = object.__new__(env.EncryptedEnvelope)

    with pytest.raises(EncryptedDataError):
        open_value(provider, empty)

    assert provider.unwrap_contexts == []


def test_open_rejects_a_value_that_is_not_an_envelope():
    provider = RecordingProvider()

    with pytest.raises(TypeError):
        open_value(provider, storage_values(seal(provider)))

    assert provider.unwrap_contexts == []


# Input checks before key operations


INVALID_CONTEXT_INPUT = [
    ("scope_id", "scope", TypeError),
    ("scope_id", bytes(16), ValueError),
    ("scope_id", bytes(range(1, 16)), ValueError),
    ("field", list(FIELD), TypeError),
    ("field", (1, 2), ValueError),
    ("field", (1, 2, 99), ValueError),
    ("field", (2, 2, 1), ValueError),
    ("field", (True, 2, 1), TypeError),
    ("record_id", 0, ValueError),
    ("record_id", True, TypeError),
    ("record_id", 2**63, ValueError),
    ("revision", 0, ValueError),
    ("revision", "6", TypeError),
]


@pytest.mark.parametrize(("name", "value", "error"), INVALID_CONTEXT_INPUT)
def test_invalid_context_is_rejected_before_a_data_key_is_created(name, value, error):
    provider = RecordingProvider()
    changes = {name: value}

    with pytest.raises(error):
        seal(provider, **changes)

    assert provider.create_contexts == []


@pytest.mark.parametrize(("name", "value", "error"), INVALID_CONTEXT_INPUT)
def test_invalid_context_is_rejected_before_unwrap(name, value, error):
    provider = RecordingProvider()
    sealed = seal(provider)
    changes = {name: value}

    with pytest.raises(error):
        open_value(provider, sealed, **changes)

    assert provider.unwrap_contexts == []


@pytest.mark.parametrize(
    ("plaintext", "error"),
    [
        ("text", TypeError),
        (bytearray(b"text"), TypeError),
        (None, TypeError),
        (bytes(aead.MAX_PLAINTEXT_BYTE_LENGTH + 1), ValueError),
    ],
    ids=["str", "bytearray", "none", "too-long"],
)
def test_invalid_plaintext_is_rejected_before_a_data_key_is_created(plaintext, error):
    provider = RecordingProvider()

    with pytest.raises(error):
        seal(provider, plaintext=plaintext)

    assert provider.create_contexts == []


# Manipulation


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("scope_id", OTHER_SCOPE_ID),
        ("field", aad.CLIENT_CITY),
        ("field", aad.VISIT_DESCRIPTION),
        ("field", aad.AUTHENTICATOR_TOTP_SEED),
        ("record_id", RECORD_ID + 1),
        ("revision", REVISION + 1),
    ],
    ids=["scope", "field", "resource", "purpose", "record", "revision"],
)
def test_other_trusted_context_is_rejected(name, value):
    provider = RecordingProvider()
    sealed = seal(provider)
    changes = {name: value}

    with pytest.raises(EncryptedDataError):
        open_value(provider, sealed, **changes)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("scope_id", OTHER_SCOPE_ID),
        ("field", aad.CLIENT_CITY),
        ("record_id", RECORD_ID + 1),
        ("revision", REVISION + 1),
    ],
    ids=["scope", "field", "record", "revision"],
)
def test_aad_rejects_other_context_even_if_the_provider_does_not(name, value):
    provider = ContextBlindProvider()
    sealed = seal(provider)
    changes = {name: value}

    with pytest.raises(EncryptedDataError):
        open_value(provider, sealed, **changes)


def test_changed_dek_id_is_rejected_with_a_single_decryption(monkeypatch):
    provider = RecordingProvider()
    sealed = seal(provider)
    changed = dataclasses.replace(sealed, dek_id=flip_byte(sealed.dek_id, 0))
    recorder = CallRecorder(env.decrypt_bytes)
    monkeypatch.setattr(env, "decrypt_bytes", recorder)

    with pytest.raises(EncryptedDataError):
        open_value(provider, changed)

    # No other AAD version or context is tried after the failure.
    assert len(recorder.calls) == 1
    assert len(provider.unwrap_contexts) == 1


@pytest.mark.parametrize(
    ("name", "value", "error"),
    [
        ("provider_id", "dev-other", EncryptedDataError),
        ("kek_id", "missing-kek", KeyUnavailableError),
        ("kek_id", "envelope-seed-kek", EncryptedDataError),
        ("kek_version", 2, KeyUnavailableError),
    ],
)
def test_changed_wrapper_metadata_is_rejected(name, value, error):
    provider = RecordingProvider()
    sealed = seal(provider)
    values = storage_values(sealed)
    values[name] = value

    changed = env.encrypted_envelope_from_storage(**values)

    with pytest.raises(error):
        open_value(provider, changed)


@pytest.mark.parametrize("position", [0, 12, -1], ids=["nonce", "key", "tag"])
def test_changed_wrapped_key_is_rejected(position):
    provider = RecordingProvider()
    values = storage_values(seal(provider))
    values["wrapped_key"] = flip_byte(values["wrapped_key"], position)

    changed = env.encrypted_envelope_from_storage(**values)

    with pytest.raises(EncryptedDataError):
        open_value(provider, changed)


@pytest.mark.parametrize("position", [6, 18, -1], ids=["nonce", "ciphertext", "tag"])
def test_changed_payload_is_rejected(position):
    provider = RecordingProvider()
    sealed = seal(provider)
    changed = dataclasses.replace(sealed, payload=flip_byte(sealed.payload, position))

    with pytest.raises(EncryptedDataError):
        open_value(provider, changed)


@pytest.mark.parametrize("name", ["dek_id", "wrapped", "payload"])
def test_part_of_another_envelope_is_rejected(name):
    provider = RecordingProvider()
    first = seal(provider)
    second = seal(provider)
    changes = {name: getattr(second, name)}

    mixed = dataclasses.replace(first, **changes)

    with pytest.raises(EncryptedDataError):
        open_value(provider, mixed)


def test_rejection_message_holds_no_input_values():
    provider = RecordingProvider()
    sealed = seal(provider)

    with pytest.raises(EncryptedDataError) as caught:
        open_value(provider, sealed, record_id=RECORD_ID + 1)

    assert str(caught.value) == "encrypted data was rejected"
    assert caught.value.__context__ is None


# Failures of the provider and the random source


@pytest.mark.parametrize(
    "error",
    [KeyUnavailableError("synthetic outage"), EncryptedDataError("synthetic")],
    ids=["unavailable", "rejected"],
)
def test_provider_error_on_create_produces_no_envelope(monkeypatch, error):
    provider = RecordingProvider()
    provider.create_error = error
    recorder = CallRecorder(env.encrypt_bytes)
    monkeypatch.setattr(env, "encrypt_bytes", recorder)
    result = None

    with pytest.raises(type(error)):
        result = seal(provider)

    assert result is None
    assert len(provider.create_contexts) == 1
    assert recorder.calls == []


@pytest.mark.parametrize("answer", [None, b"key"], ids=["none", "bytes"])
def test_unusable_create_answer_produces_no_envelope(monkeypatch, answer):
    provider = RecordingProvider()
    provider.create_data_key = FixedAnswer(answer)
    recorder = CallRecorder(env.encrypt_bytes)
    monkeypatch.setattr(env, "encrypt_bytes", recorder)

    with pytest.raises(KeyUnavailableError):
        seal(provider)

    assert recorder.calls == []


def test_failing_random_source_creates_no_data_key(monkeypatch):
    provider = RecordingProvider()
    monkeypatch.setattr(secrets, "token_bytes", Failure(OSError("no entropy")))

    with pytest.raises(OSError):
        seal(provider)

    assert provider.create_contexts == []


def test_all_zero_dek_id_creates_no_data_key(monkeypatch):
    provider = RecordingProvider()
    monkeypatch.setattr(secrets, "token_bytes", FixedAnswer(bytes(16)))

    with pytest.raises(KeyUnavailableError):
        seal(provider)

    assert provider.create_contexts == []


def test_provider_error_on_unwrap_is_passed_on_without_decryption(monkeypatch):
    provider = RecordingProvider()
    sealed = seal(provider)
    provider.unwrap_error = KeyUnavailableError("synthetic outage")
    recorder = CallRecorder(env.decrypt_bytes)
    monkeypatch.setattr(env, "decrypt_bytes", recorder)

    with pytest.raises(KeyUnavailableError):
        open_value(provider, sealed)

    assert recorder.calls == []


@pytest.mark.parametrize(
    ("answer", "error"),
    [
        (None, KeyUnavailableError),
        (bytes(32), KeyUnavailableError),
        (bytes(range(1, 17)), KeyUnavailableError),
        (bytes(range(100, 132)), EncryptedDataError),
    ],
    ids=["none", "zero", "short", "wrong-key"],
)
def test_bad_unwrap_answer_releases_no_plaintext(answer, error):
    provider = RecordingProvider()
    sealed = seal(provider)
    provider.unwrap_data_key = FixedAnswer(answer)

    with pytest.raises(error):
        open_value(provider, sealed)


# No key cache and concurrent use


def test_every_read_unwraps_the_data_key_again():
    provider = RecordingProvider()
    sealed = seal(provider)

    for _ in range(3):
        assert open_value(provider, sealed) == PLAINTEXT

    assert len(provider.unwrap_contexts) == 3


def test_read_fails_when_the_provider_stops_after_an_earlier_read():
    provider = RecordingProvider()
    sealed = seal(provider)
    assert open_value(provider, sealed) == PLAINTEXT
    provider.unwrap_error = KeyUnavailableError("synthetic revocation")

    with pytest.raises(KeyUnavailableError):
        open_value(provider, sealed)


def seal_and_open(provider, record_id):
    plaintext = b"synthetic value " + str(record_id).encode("ascii")
    sealed = seal(provider, plaintext=plaintext, record_id=record_id)
    opened = open_value(provider, sealed, record_id=record_id)
    return sealed, plaintext, opened


def test_concurrent_operations_stay_independent():
    provider = RecordingProvider()
    futures = []

    with ThreadPoolExecutor(max_workers=8) as executor:
        for record_id in range(1, 201):
            futures.append(executor.submit(seal_and_open, provider, record_id))

    dek_ids = set()
    for future in futures:
        sealed, plaintext, opened = future.result()
        assert opened == plaintext
        dek_ids.add(sealed.dek_id)

    assert len(dek_ids) == 200
    assert len(set(provider.data_keys)) == 200
    assert len(provider.unwrap_contexts) == 200


# Storage in an isolated test database


def test_stored_envelope_holds_no_plaintext_or_key_canary(migrated_cursor):
    provider = RecordingProvider()
    sealed = seal(provider)
    migrated_cursor.execute(
        """
        CREATE TABLE synthetic_envelopes (
            aad_version integer NOT NULL,
            dek_id bytea NOT NULL,
            provider_id text NOT NULL,
            kek_id text NOT NULL,
            kek_version integer NOT NULL,
            wrapped_key bytea NOT NULL,
            payload bytea NOT NULL
        )
        """
    )
    values = storage_values(sealed)
    migrated_cursor.execute(
        """
        INSERT INTO synthetic_envelopes (
            aad_version, dek_id, provider_id, kek_id, kek_version,
            wrapped_key, payload
        )
        VALUES (
            %(aad_version)s, %(dek_id)s, %(provider_id)s, %(kek_id)s,
            %(kek_version)s, %(wrapped_key)s, %(payload)s
        )
        """,
        values,
    )

    migrated_cursor.execute(
        """
        SELECT aad_version, dek_id, provider_id, kek_id, kek_version,
               wrapped_key, payload, synthetic_envelopes::text
        FROM synthetic_envelopes
        """
    )
    row = migrated_cursor.fetchone()

    canaries = [PLAINTEXT, provider.data_keys[0], BUSINESS_KEY_BYTES, SEED_KEY_BYTES]
    row_text = row[7]
    for canary in canaries:
        for column in (row[1], row[5], row[6]):
            assert canary not in column
        # PostgreSQL writes bytea as hexadecimal text.
        assert canary.hex() not in row_text
        assert canary.decode("latin-1") not in row_text

    restored = env.encrypted_envelope_from_storage(
        aad_version=row[0],
        dek_id=row[1],
        provider_id=row[2],
        kek_id=row[3],
        kek_version=row[4],
        wrapped_key=row[5],
        payload=row[6],
    )
    assert open_value(provider, restored) == PLAINTEXT
