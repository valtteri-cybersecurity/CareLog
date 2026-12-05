"""Tests for the key management boundary (SEC-07), carelog.security.key_management.

The provider conformance tests run the same checks against DevKeyProvider and
against FakeProvider, a small independent provider defined in this file. All
keys, identifiers and canary values are synthetic. The tests do not use the
database, the network or the file system.
"""

import base64
import copy
import dataclasses
import logging
import pickle
import secrets
import traceback
from unittest import mock

import pytest
from fastapi.encoders import jsonable_encoder

from carelog.security import aad
from carelog.security import aead
from carelog.security import key_management as km
from carelog.security.dev_key_provider import DevKey
from carelog.security.dev_key_provider import DevKeyProvider
from carelog.security.errors import EncryptedDataError
from carelog.security.errors import KeyUnavailableError

PURPOSE = km.KEY_PURPOSE_BUSINESS_FIELD
OTHER_PURPOSE = km.KEY_PURPOSE_AUTHENTICATOR_SEED
KEK_ID = "conf-kek"
KEK_VERSION = 1
FAKE_PROVIDER_ID = "fake-vault"
FAKE_HANDLE_BYTE_LENGTH = 16
FAKE_MISSING_KEY_MESSAGE = "fake key is not available"

DEV_KEY_BYTES = bytes(range(1, 33))
OTHER_DATA_KEY = bytes(range(64, 96))
SCOPE_ID = bytes(range(1, 17))
DEK_ID = bytes(range(17, 33))
PLAINTEXT = b"synthetic field value"

REJECTED_MESSAGE = "wrapped key data was rejected"
RESPONSE_MESSAGE = "key provider returned an unusable response"
PROVIDER_UNUSABLE_MESSAGE = "key provider is not usable"
NOT_APPROVED_MESSAGE = "key provider is not approved for production"

# The canary is a synthetic key whose text and bytes are easy to search for.
CANARY_MARKER = "keycanary-7a3c9e"
CANARY_KEY = CANARY_MARKER.encode("ascii").ljust(32, b"z")
CANARY_LEAK_TEXTS = [
    CANARY_MARKER,
    CANARY_KEY.hex(),
    base64.b64encode(CANARY_KEY).decode("ascii"),
]


class ByteSubclass(bytes):
    pass


class TextSubclass(str):
    pass


class IntSubclass(int):
    pass


class SubclassWrappedDataKey(km.WrappedDataKey):
    pass


class SubclassGeneratedDataKey(km.GeneratedDataKey):
    __slots__ = ()




# Helpers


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


def make_wrapped(
    provider_id=FAKE_PROVIDER_ID,
    kek_id=KEK_ID,
    kek_version=KEK_VERSION,
    wrapped_key=b"wrapped-test-bytes",
):
    return km.WrappedDataKey(
        provider_id=provider_id,
        kek_id=kek_id,
        kek_version=kek_version,
        wrapped_key=wrapped_key,
    )


def bypass_wrapped(
    *,
    provider_id=FAKE_PROVIDER_ID,
    kek_id=KEK_ID,
    kek_version=KEK_VERSION,
    wrapped_key=b"wrapped-test-bytes",
):
    """Build a WrappedDataKey without running its checks."""
    wrapped = object.__new__(km.WrappedDataKey)
    object.__setattr__(wrapped, "provider_id", provider_id)
    object.__setattr__(wrapped, "kek_id", kek_id)
    object.__setattr__(wrapped, "kek_version", kek_version)
    object.__setattr__(wrapped, "wrapped_key", wrapped_key)
    return wrapped


def bypass_generated(plaintext_key, wrapped):
    """Build a GeneratedDataKey without running its checks."""
    generated = object.__new__(km.GeneratedDataKey)
    object.__setattr__(generated, "_plaintext_key", plaintext_key)
    object.__setattr__(generated, "_wrapped", wrapped)
    return generated


def make_dev_provider():
    key = DevKey(
        key_purpose=PURPOSE,
        kek_id=KEK_ID,
        kek_version=KEK_VERSION,
        key_bytes=DEV_KEY_BYTES,
    )
    return DevKeyProvider(environment="test", keys=(key,))


def values_of(cases):
    values = []
    for case in cases:
        values.append(case[1])
    return values


def tails_of(cases):
    """Return every case without its first item."""
    tails = []
    for case in cases:
        tails.append(case[1:])
    return tails


def ids_of(cases):
    names = []
    for case in cases:
        names.append(case[0])
    return names


def find_leaks(text):
    leaks = []
    for forbidden in CANARY_LEAK_TEXTS:
        if forbidden in text:
            leaks.append(forbidden)
    return leaks


def render_error(error):
    parts = [
        str(error),
        repr(error),
        repr(error.args),
        repr(error.__cause__),
        repr(error.__context__),
    ]
    # The formatted traceback includes the exception chain, but no locals.
    parts.append("".join(traceback.format_exception(error)))
    return "\n".join(parts)


# Fake provider: an independent implementation of the KeyProvider contract.


class FakeProvider:
    """An independent key provider that keeps its data keys in a private table.

    It does not use AES-GCM. It only follows the KeyProvider contract, so the
    conformance tests show that the checked functions do not depend on the
    development provider.
    """

    def __init__(self, *, kek_version=KEK_VERSION):
        self._kek_version = kek_version
        self._table = {}

    @property
    def provider_id(self):
        return FAKE_PROVIDER_ID

    def create_data_key(self, *, key_purpose):
        plaintext_key = secrets.token_bytes(aead.KEY_BYTE_LENGTH)
        wrapped = self.wrap_key(plaintext_key, key_purpose)
        return km.GeneratedDataKey(plaintext_key=plaintext_key, wrapped=wrapped)

    def unwrap_data_key(self, wrapped, *, key_purpose):
        if wrapped.provider_id != FAKE_PROVIDER_ID:
            raise EncryptedDataError(REJECTED_MESSAGE)
        if wrapped.kek_id != KEK_ID:
            raise KeyUnavailableError(FAKE_MISSING_KEY_MESSAGE)
        if wrapped.kek_version != self._kek_version:
            raise KeyUnavailableError(FAKE_MISSING_KEY_MESSAGE)
        entry = self._table.get(wrapped.wrapped_key)
        if entry is None:
            raise KeyUnavailableError(FAKE_MISSING_KEY_MESSAGE)
        stored_purpose, plaintext_key = entry
        if stored_purpose != key_purpose:
            raise EncryptedDataError(REJECTED_MESSAGE)
        return plaintext_key

    def rewrap_data_key(self, wrapped, *, key_purpose):
        plaintext_key = self.unwrap_data_key(wrapped, key_purpose=key_purpose)
        return self.wrap_key(plaintext_key, key_purpose)

    def wrap_key(self, plaintext_key, key_purpose):
        handle = secrets.token_bytes(FAKE_HANDLE_BYTE_LENGTH)
        self._table[handle] = (key_purpose, plaintext_key)
        return km.WrappedDataKey(
            provider_id=FAKE_PROVIDER_ID,
            kek_id=KEK_ID,
            kek_version=self._kek_version,
            wrapped_key=handle,
        )


class ScriptedProvider(FakeProvider):
    """A FakeProvider whose answer for one method is chosen by the test.

    An answer that is an exception is raised. Methods that are not scripted
    behave like FakeProvider.
    """

    def __init__(
        self,
        *,
        method=None,
        result=None,
        provider_id=FAKE_PROVIDER_ID,
        kek_version=KEK_VERSION,
    ):
        super().__init__(kek_version=kek_version)
        self._method = method
        self._result = result
        self._provider_id = provider_id

    @property
    def provider_id(self):
        return self._provider_id

    def scripted_answer(self):
        if isinstance(self._result, BaseException):
            raise self._result
        return self._result

    def create_data_key(self, *, key_purpose):
        if self._method == "create":
            return self.scripted_answer()
        return super().create_data_key(key_purpose=key_purpose)

    def unwrap_data_key(self, wrapped, *, key_purpose):
        if self._method == "unwrap":
            return self.scripted_answer()
        return super().unwrap_data_key(wrapped, key_purpose=key_purpose)

    def rewrap_data_key(self, wrapped, *, key_purpose):
        if self._method == "rewrap":
            return self.scripted_answer()
        return super().rewrap_data_key(wrapped, key_purpose=key_purpose)


class OtherDataKeyProvider(FakeProvider):
    """Rewraps a different data key under the same purpose."""

    def rewrap_data_key(self, wrapped, *, key_purpose):
        self.unwrap_data_key(wrapped, key_purpose=key_purpose)
        return self.wrap_key(OTHER_DATA_KEY, key_purpose)


class WrongPurposeRewrapProvider(FakeProvider):
    """Rewraps the key under another purpose, so the new key cannot be opened."""

    def rewrap_data_key(self, wrapped, *, key_purpose):
        self.unwrap_data_key(wrapped, key_purpose=key_purpose)
        return self.wrap_key(OTHER_DATA_KEY, OTHER_PURPOSE)


class SubclassFakeProvider(FakeProvider):
    pass


# Provider conformance: the same checks for every provider


PROVIDER_FACTORIES = [make_dev_provider, FakeProvider]
PROVIDER_FACTORY_IDS = ["dev", "fake"]


@pytest.fixture(params=PROVIDER_FACTORIES, ids=PROVIDER_FACTORY_IDS)
def provider(request):
    return request.param()


def test_create_wraps_data_key_with_the_provider_identity(provider):
    generated = km.create_checked_data_key(provider, key_purpose=PURPOSE)

    assert type(generated) is km.GeneratedDataKey
    assert len(generated.plaintext_key) == aead.KEY_BYTE_LENGTH
    assert generated.wrapped.provider_id == provider.provider_id
    assert generated.wrapped.kek_id == KEK_ID
    assert generated.wrapped.kek_version == KEK_VERSION


def test_unwrap_returns_the_same_data_key(provider):
    generated = km.create_checked_data_key(provider, key_purpose=PURPOSE)

    data_key = km.unwrap_checked_data_key(
        provider, generated.wrapped, key_purpose=PURPOSE
    )

    assert data_key == generated.plaintext_key


def test_rewrap_keeps_data_key_and_changes_wrapped_bytes(provider):
    generated = km.create_checked_data_key(provider, key_purpose=PURPOSE)

    rewrapped = km.rewrap_checked_data_key(
        provider, generated.wrapped, key_purpose=PURPOSE
    )

    assert rewrapped.provider_id == generated.wrapped.provider_id
    assert rewrapped.kek_id == generated.wrapped.kek_id
    assert rewrapped.kek_version >= generated.wrapped.kek_version
    assert rewrapped.wrapped_key != generated.wrapped.wrapped_key
    assert (
        km.unwrap_checked_data_key(provider, rewrapped, key_purpose=PURPOSE)
        == generated.plaintext_key
    )


def test_field_encryption_round_trips_before_and_after_rewrap(provider):
    generated = km.create_checked_data_key(provider, key_purpose=PURPOSE)
    payload = aead.encrypt_bytes(generated.plaintext_key, PLAINTEXT, field_aad())

    data_key = km.unwrap_checked_data_key(
        provider, generated.wrapped, key_purpose=PURPOSE
    )
    rewrapped = km.rewrap_checked_data_key(
        provider, generated.wrapped, key_purpose=PURPOSE
    )
    rewrapped_key = km.unwrap_checked_data_key(
        provider, rewrapped, key_purpose=PURPOSE
    )

    assert aead.decrypt_bytes(data_key, payload, field_aad()) == PLAINTEXT
    assert aead.decrypt_bytes(rewrapped_key, payload, field_aad()) == PLAINTEXT


def test_wrong_field_context_is_rejected_with_fixed_error(provider):
    generated = km.create_checked_data_key(provider, key_purpose=PURPOSE)
    payload = aead.encrypt_bytes(generated.plaintext_key, PLAINTEXT, field_aad())
    data_key = km.unwrap_checked_data_key(
        provider, generated.wrapped, key_purpose=PURPOSE
    )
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


def test_stored_other_provider_id_is_rejected(provider):
    generated = km.create_checked_data_key(provider, key_purpose=PURPOSE)
    stored = km.wrapped_data_key_from_storage(
        provider_id="other-vault",
        kek_id=KEK_ID,
        kek_version=KEK_VERSION,
        wrapped_key=generated.wrapped.wrapped_key,
    )

    with pytest.raises(EncryptedDataError) as unwrap_excinfo:
        km.unwrap_checked_data_key(provider, stored, key_purpose=PURPOSE)
    with pytest.raises(EncryptedDataError) as rewrap_excinfo:
        km.rewrap_checked_data_key(provider, stored, key_purpose=PURPOSE)

    assert str(unwrap_excinfo.value) == REJECTED_MESSAGE
    assert str(rewrap_excinfo.value) == REJECTED_MESSAGE


def test_stored_wrong_purpose_is_rejected(provider):
    generated = km.create_checked_data_key(provider, key_purpose=PURPOSE)

    with pytest.raises(EncryptedDataError) as excinfo:
        km.unwrap_checked_data_key(
            provider, generated.wrapped, key_purpose=OTHER_PURPOSE
        )

    assert str(excinfo.value) == REJECTED_MESSAGE


UNKNOWN_KEY_CHANGES = [
    ("kek_id", "unknown-kek"),
    ("kek_version", 9),
]


@pytest.mark.parametrize(
    ("field", "value"),
    UNKNOWN_KEY_CHANGES,
    ids=["unknown-kek-id", "unknown-version"],
)
def test_unknown_kek_id_or_version_is_key_unavailable(provider, field, value):
    generated = km.create_checked_data_key(provider, key_purpose=PURPOSE)
    values = {
        "provider_id": provider.provider_id,
        "kek_id": KEK_ID,
        "kek_version": KEK_VERSION,
        "wrapped_key": generated.wrapped.wrapped_key,
    }
    values[field] = value
    stored = km.wrapped_data_key_from_storage(**values)

    with pytest.raises(KeyUnavailableError) as excinfo:
        km.unwrap_checked_data_key(provider, stored, key_purpose=PURPOSE)

    expected_message = "key is not available"
    if provider.provider_id == FAKE_PROVIDER_ID:
        expected_message = FAKE_MISSING_KEY_MESSAGE
    assert str(excinfo.value) == expected_message


@pytest.mark.parametrize(
    "key_purpose",
    ["", "business", "Business-Field", None, 1],
    ids=["empty", "unknown-text", "wrong-case", "none", "number"],
)
def test_invalid_key_purpose_is_rejected_before_any_provider_work(
    provider, key_purpose
):
    generated = km.create_checked_data_key(provider, key_purpose=PURPOSE)
    expected = ValueError
    if type(key_purpose) is not str:
        expected = TypeError

    with pytest.raises(expected):
        km.create_checked_data_key(provider, key_purpose=key_purpose)
    with pytest.raises(expected):
        km.unwrap_checked_data_key(
            provider, generated.wrapped, key_purpose=key_purpose
        )
    with pytest.raises(expected):
        km.rewrap_checked_data_key(
            provider, generated.wrapped, key_purpose=key_purpose
        )


# Value object grammar and limits


VALID_ALIASES = ["a", "x1", "dev-in-memory", "a-b-c", "kek-9", "a" * 64]
INVALID_ALIASES = [
    "",
    "A",
    "1abc",
    "-abc",
    "abc_def",
    "abc def",
    "abc.def",
    "abc/def",
    "äbc",
    "abcä",
    "a" * 65,
]
NON_STRING_ALIASES = [None, 5, b"abc", bytearray(b"abc"), ("abc",), TextSubclass("abc")]


@pytest.mark.parametrize("alias", VALID_ALIASES)
def test_valid_provider_and_key_ids_are_accepted(alias):
    km.check_provider_id(alias)
    km.check_kek_id(alias)


@pytest.mark.parametrize("alias", INVALID_ALIASES)
def test_invalid_ids_are_rejected_with_value_error(alias):
    with pytest.raises(ValueError):
        km.check_provider_id(alias)
    with pytest.raises(ValueError):
        km.check_kek_id(alias)


@pytest.mark.parametrize("alias", NON_STRING_ALIASES)
def test_non_exact_string_ids_are_rejected_with_type_error(alias):
    with pytest.raises(TypeError):
        km.check_provider_id(alias)
    with pytest.raises(TypeError):
        km.check_kek_id(alias)


@pytest.mark.parametrize("version", [1, 2, 2**31 - 1])
def test_valid_kek_versions_are_accepted(version):
    km.check_kek_version(version)


@pytest.mark.parametrize("version", [0, -1, 2**31, 2**63])
def test_out_of_range_kek_versions_are_rejected(version):
    with pytest.raises(ValueError) as excinfo:
        km.check_kek_version(version)

    assert str(excinfo.value) == "invalid kek_version"


@pytest.mark.parametrize("version", [True, False, 1.0, "1", None, IntSubclass(1)])
def test_non_exact_kek_versions_are_rejected_with_type_error(version):
    with pytest.raises(TypeError) as excinfo:
        km.check_kek_version(version)

    assert str(excinfo.value) == "kek_version must be int"


@pytest.mark.parametrize("length", [1, 60, 4096])
def test_wrapped_key_length_within_limits_is_accepted(length):
    wrapped = make_wrapped(wrapped_key=bytes(length))

    assert len(wrapped.wrapped_key) == length


@pytest.mark.parametrize("length", [0, 4097])
def test_wrapped_key_length_outside_limits_is_rejected(length):
    with pytest.raises(ValueError) as excinfo:
        make_wrapped(wrapped_key=bytes(length))

    assert str(excinfo.value) == "invalid wrapped_key length"


@pytest.mark.parametrize(
    "value",
    [bytearray(b"x"), "text", None, memoryview(b"x"), ByteSubclass(b"x")],
    ids=["bytearray", "text", "none", "memoryview", "bytes-subclass"],
)
def test_wrapped_key_must_be_exact_bytes(value):
    with pytest.raises(TypeError) as excinfo:
        make_wrapped(wrapped_key=value)

    assert str(excinfo.value) == "wrapped_key must be bytes"


def test_wrapped_data_key_is_keyword_only():
    with pytest.raises(TypeError):
        km.WrappedDataKey(FAKE_PROVIDER_ID, KEK_ID, KEK_VERSION, b"x")


def test_wrapped_data_key_cannot_be_changed():
    wrapped = make_wrapped()

    with pytest.raises(dataclasses.FrozenInstanceError):
        wrapped.kek_id = "other-kek"


def test_wrapped_data_key_repr_hides_the_wrapped_bytes():
    wrapped = make_wrapped(wrapped_key=b"wrapped-marker-bytes")

    assert "wrapped-marker" not in repr(wrapped)


def test_subclass_values_of_wrapped_data_key_are_rejected():
    with pytest.raises(TypeError):
        make_wrapped(provider_id=TextSubclass(FAKE_PROVIDER_ID))
    with pytest.raises(TypeError):
        make_wrapped(kek_version=IntSubclass(1))
    with pytest.raises(TypeError):
        make_wrapped(wrapped_key=ByteSubclass(b"x"))


def test_generated_data_key_requires_keyword_arguments():
    with pytest.raises(TypeError):
        km.GeneratedDataKey(DEV_KEY_BYTES, make_wrapped())


@pytest.mark.parametrize(
    ("plaintext_key", "error_type", "message"),
    [
        (DEV_KEY_BYTES[:31], ValueError, "invalid plaintext_key length"),
        (DEV_KEY_BYTES + b"x", ValueError, "invalid plaintext_key length"),
        (bytearray(DEV_KEY_BYTES), TypeError, "plaintext_key must be bytes"),
        ("x" * 32, TypeError, "plaintext_key must be bytes"),
    ],
    ids=["short", "long", "bytearray", "text"],
)
def test_generated_data_key_rejects_bad_plaintext(plaintext_key, error_type, message):
    with pytest.raises(error_type) as excinfo:
        km.GeneratedDataKey(plaintext_key=plaintext_key, wrapped=make_wrapped())

    assert str(excinfo.value) == message


def test_generated_data_key_rejects_wrapped_that_is_not_a_wrapped_data_key():
    with pytest.raises(TypeError) as excinfo:
        km.GeneratedDataKey(plaintext_key=DEV_KEY_BYTES, wrapped=b"raw")

    assert str(excinfo.value) == "wrapped must be WrappedDataKey"


# Storage values


MALFORMED_STORAGE_VALUES = [
    ("provider_id", None),
    ("provider_id", 5),
    ("provider_id", b"fake-vault"),
    ("provider_id", ""),
    ("provider_id", "Fake-Vault"),
    ("provider_id", "1fake"),
    ("provider_id", "a" * 65),
    ("kek_id", None),
    ("kek_id", ""),
    ("kek_id", "Conf"),
    ("kek_id", "conf kek"),
    ("kek_id", "a" * 65),
    ("kek_version", "1"),
    ("kek_version", 1.0),
    ("kek_version", None),
    ("kek_version", True),
    ("kek_version", 0),
    ("kek_version", -1),
    ("kek_version", 2**31),
    ("wrapped_key", "text"),
    ("wrapped_key", None),
    ("wrapped_key", bytearray(b"x")),
    ("wrapped_key", b""),
    ("wrapped_key", bytes(4097)),
]


def malformed_storage_ids():
    names = []
    for index in range(len(MALFORMED_STORAGE_VALUES)):
        names.append("case-" + str(index))
    return names


@pytest.mark.parametrize(
    ("field", "value"),
    MALFORMED_STORAGE_VALUES,
    ids=malformed_storage_ids(),
)
def test_malformed_stored_value_gives_fixed_data_error_without_chain(field, value):
    values = {
        "provider_id": FAKE_PROVIDER_ID,
        "kek_id": KEK_ID,
        "kek_version": KEK_VERSION,
        "wrapped_key": b"wrapped-test-bytes",
    }
    values[field] = value

    with pytest.raises(EncryptedDataError) as excinfo:
        km.wrapped_data_key_from_storage(**values)

    assert type(excinfo.value) is EncryptedDataError
    assert str(excinfo.value) == REJECTED_MESSAGE
    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None


def test_valid_stored_values_build_the_wrapped_key():
    stored = km.wrapped_data_key_from_storage(
        provider_id=FAKE_PROVIDER_ID,
        kek_id=KEK_ID,
        kek_version=KEK_VERSION,
        wrapped_key=b"wrapped-test-bytes",
    )

    assert type(stored) is km.WrappedDataKey
    assert stored.wrapped_key == b"wrapped-test-bytes"


# Faulty provider answers


CREATE_FAULTS = [
    ("bytes-result", b"x" * 32),
    ("none-result", None),
    (
        "subclass-result",
        SubclassGeneratedDataKey(plaintext_key=DEV_KEY_BYTES, wrapped=make_wrapped()),
    ),
    (
        "other-provider-wrapped",
        km.GeneratedDataKey(
            plaintext_key=DEV_KEY_BYTES,
            wrapped=make_wrapped(provider_id="other-vault"),
        ),
    ),
    ("bytearray-key", bypass_generated(bytearray(DEV_KEY_BYTES), make_wrapped())),
    ("zero-key", km.GeneratedDataKey(plaintext_key=bytes(32), wrapped=make_wrapped())),
    ("short-key", bypass_generated(DEV_KEY_BYTES[:31], make_wrapped())),
    ("long-key", bypass_generated(DEV_KEY_BYTES + b"x", make_wrapped())),
    ("text-key", bypass_generated("x" * 32, make_wrapped())),
    ("raw-wrapped", bypass_generated(DEV_KEY_BYTES, b"raw")),
    (
        "bad-version-wrapped",
        bypass_generated(DEV_KEY_BYTES, bypass_wrapped(kek_version=0)),
    ),
    (
        "empty-wrapped",
        bypass_generated(DEV_KEY_BYTES, object.__new__(km.WrappedDataKey)),
    ),
]


@pytest.mark.parametrize(
    "result",
    values_of(CREATE_FAULTS),
    ids=ids_of(CREATE_FAULTS),
)
def test_create_answer_that_fails_the_checks_is_unavailable(result):
    provider = ScriptedProvider(method="create", result=result)

    with pytest.raises(KeyUnavailableError) as excinfo:
        km.create_checked_data_key(provider, key_purpose=PURPOSE)

    assert str(excinfo.value) == RESPONSE_MESSAGE


def test_empty_generated_key_object_from_provider_is_unavailable():
    provider = ScriptedProvider(
        method="create", result=object.__new__(km.GeneratedDataKey)
    )

    with pytest.raises(KeyUnavailableError) as excinfo:
        km.create_checked_data_key(provider, key_purpose=PURPOSE)

    assert str(excinfo.value) == RESPONSE_MESSAGE


UNWRAP_FAULTS = [
    ("bytearray", bytearray(DEV_KEY_BYTES)),
    ("bytes-zero", bytes(32)),
    ("short", DEV_KEY_BYTES[:31]),
    ("long", DEV_KEY_BYTES + b"x"),
    ("text", "x" * 32),
    ("none", None),
    ("number", 12345),
    ("bytes-subclass", ByteSubclass(DEV_KEY_BYTES)),
]


@pytest.mark.parametrize(
    "result",
    values_of(UNWRAP_FAULTS),
    ids=ids_of(UNWRAP_FAULTS),
)
def test_unwrap_answer_that_is_not_a_usable_key_is_unavailable(result):
    provider = ScriptedProvider(method="unwrap", result=result)

    with pytest.raises(KeyUnavailableError) as excinfo:
        km.unwrap_checked_data_key(provider, make_wrapped(), key_purpose=PURPOSE)

    assert str(excinfo.value) == RESPONSE_MESSAGE


REWRAP_FAULTS = [
    ("bytes-result", b"x" * 40),
    ("none-result", None),
    ("other-kek", make_wrapped(kek_id="other-kek", kek_version=2)),
    ("lower-version", make_wrapped(kek_version=1)),
    ("other-provider", make_wrapped(provider_id="other-vault", kek_version=2)),
    ("bad-version", bypass_wrapped(kek_version=0)),
]


@pytest.mark.parametrize(
    "result",
    values_of(REWRAP_FAULTS),
    ids=ids_of(REWRAP_FAULTS),
)
def test_rewrap_answer_that_fails_the_checks_is_unavailable(result):
    provider = ScriptedProvider(method="rewrap", result=result, kek_version=2)
    generated = km.create_checked_data_key(provider, key_purpose=PURPOSE)

    with pytest.raises(KeyUnavailableError) as excinfo:
        km.rewrap_checked_data_key(
            provider, generated.wrapped, key_purpose=PURPOSE
        )

    assert str(excinfo.value) == RESPONSE_MESSAGE


def test_rewrap_to_a_new_key_that_cannot_be_opened_is_unavailable():
    # The provider's new wrapped key is readable but holds another purpose.
    provider = WrongPurposeRewrapProvider()
    generated = km.create_checked_data_key(provider, key_purpose=PURPOSE)

    with pytest.raises(KeyUnavailableError) as excinfo:
        km.rewrap_checked_data_key(
            provider, generated.wrapped, key_purpose=PURPOSE
        )

    assert str(excinfo.value) == RESPONSE_MESSAGE


def test_rewrap_to_a_missing_new_key_keeps_the_provider_error():
    provider = ScriptedProvider(
        method="rewrap",
        result=make_wrapped(kek_version=2, wrapped_key=b"no-such-handle"),
        kek_version=2,
    )
    generated = km.create_checked_data_key(provider, key_purpose=PURPOSE)

    with pytest.raises(KeyUnavailableError) as excinfo:
        km.rewrap_checked_data_key(
            provider, generated.wrapped, key_purpose=PURPOSE
        )

    assert type(excinfo.value) is KeyUnavailableError


def test_rewrap_that_changes_the_data_key_is_unavailable():
    provider = OtherDataKeyProvider()
    generated = km.create_checked_data_key(provider, key_purpose=PURPOSE)

    with pytest.raises(KeyUnavailableError) as excinfo:
        km.rewrap_checked_data_key(
            provider, generated.wrapped, key_purpose=PURPOSE
        )

    assert str(excinfo.value) == RESPONSE_MESSAGE


@pytest.mark.parametrize(
    "error",
    [
        RuntimeError("synthetic"),
        OSError("synthetic"),
        KeyUnavailableError("synthetic"),
        EncryptedDataError("synthetic"),
    ],
    ids=["runtime", "os", "unavailable", "data"],
)
def test_provider_exceptions_propagate_unchanged(error):
    create_provider = ScriptedProvider(method="create", result=error)
    unwrap_provider = ScriptedProvider(method="unwrap", result=error)
    rewrap_provider = ScriptedProvider(method="rewrap", result=error)
    # The same provider must create the key, so that its table can open it.
    generated = km.create_checked_data_key(rewrap_provider, key_purpose=PURPOSE)

    with pytest.raises(type(error)) as create_excinfo:
        km.create_checked_data_key(create_provider, key_purpose=PURPOSE)
    with pytest.raises(type(error)) as unwrap_excinfo:
        km.unwrap_checked_data_key(
            unwrap_provider, make_wrapped(), key_purpose=PURPOSE
        )
    with pytest.raises(type(error)) as rewrap_excinfo:
        km.rewrap_checked_data_key(
            rewrap_provider, generated.wrapped, key_purpose=PURPOSE
        )

    assert create_excinfo.value is error
    assert unwrap_excinfo.value is error
    assert rewrap_excinfo.value is error


BAD_PROVIDER_IDS = ["", "Fake", "1fake", "fake_vault", "fake vault", "a" * 65, None, 5]


@pytest.mark.parametrize("provider_id", BAD_PROVIDER_IDS)
def test_invalid_provider_id_is_a_provider_problem(provider_id):
    provider = ScriptedProvider(provider_id=provider_id)
    generated = km.create_checked_data_key(
        FakeProvider(), key_purpose=PURPOSE
    )

    with pytest.raises(KeyUnavailableError) as create_excinfo:
        km.create_checked_data_key(provider, key_purpose=PURPOSE)
    with pytest.raises(KeyUnavailableError) as unwrap_excinfo:
        km.unwrap_checked_data_key(provider, make_wrapped(), key_purpose=PURPOSE)
    with pytest.raises(KeyUnavailableError) as rewrap_excinfo:
        km.rewrap_checked_data_key(
            provider, generated.wrapped, key_purpose=PURPOSE
        )

    assert str(create_excinfo.value) == PROVIDER_UNUSABLE_MESSAGE
    assert str(unwrap_excinfo.value) == PROVIDER_UNUSABLE_MESSAGE
    assert str(rewrap_excinfo.value) == PROVIDER_UNUSABLE_MESSAGE


BYPASS_INPUTS = [
    ("provider-id-number", bypass_wrapped(provider_id=5)),
    ("kek-id-empty", bypass_wrapped(kek_id="")),
    ("version-bool", bypass_wrapped(kek_version=True)),
    ("version-zero", bypass_wrapped(kek_version=0)),
    ("key-bytearray", bypass_wrapped(wrapped_key=bytearray(b"x"))),
    ("key-empty", bypass_wrapped(wrapped_key=b"")),
    ("key-too-long", bypass_wrapped(wrapped_key=bytes(4097))),
    ("key-text", bypass_wrapped(wrapped_key="text")),
    ("empty-object", object.__new__(km.WrappedDataKey)),
]


@pytest.mark.parametrize(
    "wrapped",
    values_of(BYPASS_INPUTS),
    ids=ids_of(BYPASS_INPUTS),
)
def test_bypass_built_wrapped_key_is_rejected_before_provider(wrapped):
    provider = ScriptedProvider(method="unwrap", result=DEV_KEY_BYTES)

    with pytest.raises(EncryptedDataError) as unwrap_excinfo:
        km.unwrap_checked_data_key(provider, wrapped, key_purpose=PURPOSE)
    with pytest.raises(EncryptedDataError) as rewrap_excinfo:
        km.rewrap_checked_data_key(provider, wrapped, key_purpose=PURPOSE)

    assert str(unwrap_excinfo.value) == REJECTED_MESSAGE
    assert str(rewrap_excinfo.value) == REJECTED_MESSAGE


def test_subclass_of_wrapped_data_key_is_a_caller_error():
    subclass_value = SubclassWrappedDataKey(
        provider_id=FAKE_PROVIDER_ID,
        kek_id=KEK_ID,
        kek_version=KEK_VERSION,
        wrapped_key=b"wrapped-test-bytes",
    )
    provider = FakeProvider()

    with pytest.raises(TypeError) as unwrap_excinfo:
        km.unwrap_checked_data_key(provider, subclass_value, key_purpose=PURPOSE)
    with pytest.raises(TypeError) as rewrap_excinfo:
        km.rewrap_checked_data_key(provider, subclass_value, key_purpose=PURPOSE)

    assert str(unwrap_excinfo.value) == "wrapped must be WrappedDataKey"
    assert str(rewrap_excinfo.value) == "wrapped must be WrappedDataKey"


def test_bypass_built_wrapped_key_in_generated_key_is_unavailable():
    provider = ScriptedProvider(
        method="create",
        result=bypass_generated(DEV_KEY_BYTES, bypass_wrapped(kek_version=0)),
    )

    with pytest.raises(KeyUnavailableError) as excinfo:
        km.create_checked_data_key(provider, key_purpose=PURPOSE)

    assert str(excinfo.value) == RESPONSE_MESSAGE


# Secret exposure with a canary key


CANARY_OBJECT_NAMES = ["generated-key", "dev-key", "dev-provider"]


def canary_object(name):
    if name == "generated-key":
        return km.GeneratedDataKey(plaintext_key=CANARY_KEY, wrapped=make_wrapped())
    dev_key = DevKey(
        key_purpose=PURPOSE,
        kek_id=KEK_ID,
        kek_version=KEK_VERSION,
        key_bytes=CANARY_KEY,
    )
    if name == "dev-key":
        return dev_key
    if name == "dev-provider":
        return DevKeyProvider(environment="test", keys=(dev_key,))
    raise AssertionError("unknown canary object")


@dataclasses.dataclass
class Holder:
    value: object


@pytest.mark.parametrize("name", CANARY_OBJECT_NAMES)
def test_text_forms_do_not_show_key_bytes(name):
    obj = canary_object(name)
    texts = [repr(obj), str(obj), "{}".format(obj), f"{obj}"]

    for text in texts:
        assert find_leaks(text) == []


@pytest.mark.parametrize("name", CANARY_OBJECT_NAMES)
def test_logs_and_printed_output_do_not_show_key_bytes(name, caplog, capfd):
    caplog.set_level(logging.DEBUG)
    obj = canary_object(name)
    logger = logging.getLogger("carelog.tests.keys")

    logger.warning("value: %s and %r", obj, obj)
    print(obj)
    captured = capfd.readouterr()

    assert find_leaks(caplog.text) == []
    assert find_leaks(captured.out) == []
    assert find_leaks(captured.err) == []


def build_short_key_generated():
    km.GeneratedDataKey(plaintext_key=CANARY_KEY[:31], wrapped=make_wrapped())


def build_bytearray_key_generated():
    km.GeneratedDataKey(plaintext_key=bytearray(CANARY_KEY), wrapped=make_wrapped())


def build_short_dev_key():
    DevKey(
        key_purpose=PURPOSE,
        kek_id=KEK_ID,
        kek_version=KEK_VERSION,
        key_bytes=CANARY_KEY[:31],
    )


def build_bytearray_dev_key():
    DevKey(
        key_purpose=PURPOSE,
        kek_id=KEK_ID,
        kek_version=KEK_VERSION,
        key_bytes=bytearray(CANARY_KEY),
    )


def build_canary_environment():
    DevKeyProvider(environment=CANARY_KEY, keys=())


EXCEPTION_CASES = [
    (build_short_key_generated, ValueError),
    (build_bytearray_key_generated, TypeError),
    (build_short_dev_key, ValueError),
    (build_bytearray_dev_key, TypeError),
    (build_canary_environment, TypeError),
]


@pytest.mark.parametrize(
    ("build", "error_type"),
    EXCEPTION_CASES,
    ids=["short-generated", "bytearray-generated", "short-dev-key",
         "bytearray-dev-key", "canary-environment"],
)
def test_exception_text_does_not_show_key_bytes(build, error_type):
    with pytest.raises(error_type) as excinfo:
        build()

    assert find_leaks(render_error(excinfo.value)) == []


@pytest.mark.parametrize("name", CANARY_OBJECT_NAMES)
def test_vars_and_dataclass_helpers_refuse_key_objects(name):
    obj = canary_object(name)

    assert hasattr(obj, "__dict__") is False
    with pytest.raises(TypeError) as vars_excinfo:
        vars(obj)
    with pytest.raises(TypeError) as asdict_excinfo:
        dataclasses.asdict(obj)
    with pytest.raises(TypeError) as astuple_excinfo:
        dataclasses.astuple(obj)

    assert find_leaks(render_error(vars_excinfo.value)) == []
    assert find_leaks(render_error(asdict_excinfo.value)) == []
    assert find_leaks(render_error(astuple_excinfo.value)) == []


@pytest.mark.parametrize("name", CANARY_OBJECT_NAMES)
def test_nested_dataclass_copy_is_refused(name):
    holder = Holder(value=canary_object(name))

    with pytest.raises(TypeError) as excinfo:
        dataclasses.asdict(holder)

    assert str(excinfo.value) == km.SECRET_COPY_ERROR
    assert find_leaks(render_error(excinfo.value)) == []


@pytest.mark.parametrize("name", CANARY_OBJECT_NAMES)
def test_pickle_and_copy_are_refused(name):
    obj = canary_object(name)
    operations = [pickle.dumps, copy.copy, copy.deepcopy, pickle_in_list]

    for operation in operations:
        with pytest.raises(TypeError) as excinfo:
            operation(obj)
        assert str(excinfo.value) == km.SECRET_COPY_ERROR
        assert find_leaks(render_error(excinfo.value)) == []


def pickle_in_list(obj):
    return pickle.dumps([obj])


@pytest.mark.parametrize("name", CANARY_OBJECT_NAMES)
def test_json_encoder_does_not_reveal_key_bytes(name):
    obj = canary_object(name)

    with pytest.raises(ValueError) as excinfo:
        jsonable_encoder(obj)
    with pytest.raises(ValueError) as nested_excinfo:
        jsonable_encoder({"value": obj})

    assert find_leaks(render_error(excinfo.value)) == []
    assert find_leaks(render_error(nested_excinfo.value)) == []


def test_leak_detector_finds_a_planted_key():
    # Without this check, a broken detector would make the tests above useless.
    planted = ValueError("leaked " + CANARY_KEY.hex())

    assert find_leaks(render_error(planted)) != []
    assert find_leaks(repr(CANARY_KEY)) != []


# Production approval


def approval_cases():
    cases = []
    cases.append(
        (
            "dev-id",
            make_dev_provider(),
            {"dev-in-memory": DevKeyProvider},
            KeyUnavailableError,
            NOT_APPROVED_MESSAGE,
        )
    )
    cases.append(
        (
            "test-id",
            ScriptedProvider(provider_id="test-vault"),
            {"test-vault": ScriptedProvider},
            KeyUnavailableError,
            NOT_APPROVED_MESSAGE,
        )
    )
    cases.append(
        ("empty-mapping", FakeProvider(), {}, KeyUnavailableError, NOT_APPROVED_MESSAGE)
    )
    cases.append(
        (
            "unknown-id",
            FakeProvider(),
            {"other-vault": FakeProvider},
            KeyUnavailableError,
            NOT_APPROVED_MESSAGE,
        )
    )
    cases.append(
        (
            "wrong-class",
            FakeProvider(),
            {FAKE_PROVIDER_ID: DevKeyProvider},
            KeyUnavailableError,
            NOT_APPROVED_MESSAGE,
        )
    )
    cases.append(
        (
            "mock-with-approved-name",
            mock.Mock(provider_id=FAKE_PROVIDER_ID),
            {FAKE_PROVIDER_ID: FakeProvider},
            KeyUnavailableError,
            NOT_APPROVED_MESSAGE,
        )
    )
    cases.append(
        (
            "magic-mock-with-approved-name",
            mock.MagicMock(provider_id=FAKE_PROVIDER_ID),
            {FAKE_PROVIDER_ID: FakeProvider},
            KeyUnavailableError,
            NOT_APPROVED_MESSAGE,
        )
    )
    cases.append(
        (
            "subclass",
            SubclassFakeProvider(),
            {FAKE_PROVIDER_ID: FakeProvider},
            KeyUnavailableError,
            NOT_APPROVED_MESSAGE,
        )
    )
    cases.append(
        (
            "invalid-provider-id",
            ScriptedProvider(provider_id="Bad_Id"),
            {FAKE_PROVIDER_ID: FakeProvider},
            KeyUnavailableError,
            PROVIDER_UNUSABLE_MESSAGE,
        )
    )
    return cases


@pytest.mark.parametrize(
    ("provider_under_test", "mapping", "error_type", "message"),
    tails_of(approval_cases()),
    ids=ids_of(approval_cases()),
)
def test_unapproved_provider_is_refused(provider_under_test, mapping, error_type, message):
    with pytest.raises(error_type) as excinfo:
        km.require_production_provider(provider_under_test, approved_providers=mapping)

    assert str(excinfo.value) == message


MALFORMED_MAPPINGS = [
    ("list", [(FAKE_PROVIDER_ID, FakeProvider)], TypeError, "approved_providers must be a mapping"),
    ("none", None, TypeError, "approved_providers must be a mapping"),
    ("bad-id", {"Bad_Id": FakeProvider}, ValueError, "invalid provider_id"),
    ("empty-id", {"": FakeProvider}, ValueError, "invalid provider_id"),
    ("number-id", {5: FakeProvider}, TypeError, "provider_id must be str"),
    ("instance-value", {FAKE_PROVIDER_ID: FakeProvider()}, TypeError, "approved adapter must be a class"),
]


@pytest.mark.parametrize(
    ("mapping", "error_type", "message"),
    tails_of(MALFORMED_MAPPINGS),
    ids=ids_of(MALFORMED_MAPPINGS),
)
def test_malformed_approval_mapping_is_a_caller_error(mapping, error_type, message):
    with pytest.raises(error_type) as excinfo:
        km.require_production_provider(FakeProvider(), approved_providers=mapping)

    assert str(excinfo.value) == message


def test_exact_approved_class_is_accepted():
    result = km.require_production_provider(
        FakeProvider(), approved_providers={FAKE_PROVIDER_ID: FakeProvider}
    )

    assert result is None


def test_dev_provider_id_is_always_refused_even_if_mapped():
    with pytest.raises(KeyUnavailableError) as excinfo:
        km.require_production_provider(
            make_dev_provider(),
            approved_providers={"dev-in-memory": DevKeyProvider},
        )

    assert str(excinfo.value) == NOT_APPROVED_MESSAGE
