"""Tests for the key management boundary (SEC-07), carelog.security.key_management.

These tests use synthetic test doubles that only record calls and return scripted
answers. The development provider is tested in test_dev_key_provider.py, the
maintenance boundary in test_key_maintenance.py and the provider conformance
checks in test_key_conformance.py. All keys, identifiers and canary values are
synthetic. The tests do not use the database, the network or the file system.
"""

import base64
import copy
import dataclasses
import logging
import pickle
import traceback
from unittest import mock

import pytest
from fastapi.encoders import jsonable_encoder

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
KEK_VERSION = 1
FAKE_PROVIDER_ID = "fake-vault"
DEV_KEY_BYTES = bytes(range(1, 33))
SCOPE_ID = bytes(range(1, 17))
OTHER_SCOPE_ID = bytes(range(17, 33))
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


class SubclassKeyContext(km.KeyContext):
    pass


# Helpers


def make_context(*, scope_id=SCOPE_ID, key_purpose=PURPOSE):
    return km.KeyContext(scope_id=scope_id, key_purpose=key_purpose)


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


def bypass_context(values):
    """Build a KeyContext from only the given attribute values, without checks."""
    context = object.__new__(km.KeyContext)
    for name in values:
        object.__setattr__(context, name, values[name])
    return context


def bypass_generated(plaintext_key, wrapped):
    """Build a GeneratedDataKey without running its checks."""
    generated = object.__new__(km.GeneratedDataKey)
    object.__setattr__(generated, "_plaintext_key", plaintext_key)
    object.__setattr__(generated, "_wrapped", wrapped)
    return generated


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


def scripted_answer(result):
    if isinstance(result, BaseException):
        raise result
    return result


class ScriptedRuntime:
    """A runtime key provider whose answer is chosen by the test.

    An answer that is an exception is raised. Every call is recorded, so a test
    can show which provider methods were used. It has no rewrap method.
    """

    def __init__(self, *, result=None, provider_id=FAKE_PROVIDER_ID):
        self._result = result
        self._provider_id = provider_id
        self.calls = []

    @property
    def provider_id(self):
        return self._provider_id

    def create_data_key(self, *, context):
        self.calls.append("create")
        return scripted_answer(self._result)

    def unwrap_data_key(self, wrapped, *, context):
        self.calls.append("unwrap")
        return scripted_answer(self._result)


# KeyContext: the scope and purpose of every provider call


def test_key_context_is_keyword_only():
    with pytest.raises(TypeError):
        km.KeyContext(SCOPE_ID, PURPOSE)


def test_key_context_cannot_be_changed():
    context = make_context()

    with pytest.raises(dataclasses.FrozenInstanceError):
        context.scope_id = OTHER_SCOPE_ID
    with pytest.raises(dataclasses.FrozenInstanceError):
        context.key_purpose = OTHER_PURPOSE
    with pytest.raises(dataclasses.FrozenInstanceError):
        context.extra_field = 1

    assert context.scope_id == SCOPE_ID
    assert context.key_purpose == PURPOSE


@pytest.mark.parametrize("key_purpose", sorted(km.APPROVED_KEY_PURPOSES))
def test_approved_key_purposes_are_accepted(key_purpose):
    context = make_context(key_purpose=key_purpose)

    km.check_key_context(context)

    assert context.key_purpose == key_purpose


SCOPE_TYPE_CASES = [
    ("bytearray", bytearray(SCOPE_ID)),
    ("text", "x" * 16),
    ("none", None),
    ("memoryview", memoryview(SCOPE_ID)),
    ("bytes-subclass", ByteSubclass(SCOPE_ID)),
    ("bool", True),
]


@pytest.mark.parametrize(
    "scope_id",
    values_of(SCOPE_TYPE_CASES),
    ids=ids_of(SCOPE_TYPE_CASES),
)
def test_scope_id_must_be_exact_bytes(scope_id):
    with pytest.raises(TypeError) as excinfo:
        make_context(scope_id=scope_id)

    assert str(excinfo.value) == "scope_id must be bytes"


@pytest.mark.parametrize("length", [0, 15, 17, 32])
def test_scope_id_must_be_exactly_16_bytes(length):
    with pytest.raises(ValueError) as excinfo:
        make_context(scope_id=SCOPE_ID[:1] * length)

    assert str(excinfo.value) == "invalid scope_id"


def test_all_zero_scope_id_is_refused():
    with pytest.raises(ValueError) as excinfo:
        make_context(scope_id=bytes(16))

    assert str(excinfo.value) == "invalid scope_id"


@pytest.mark.parametrize(
    "key_purpose",
    ["", "business", "Business-Field", "authenticator-seed "],
    ids=["empty", "unknown-text", "wrong-case", "trailing-space"],
)
def test_unapproved_key_purpose_text_is_refused(key_purpose):
    with pytest.raises(ValueError) as excinfo:
        make_context(key_purpose=key_purpose)

    assert str(excinfo.value) == "unsupported key_purpose"


@pytest.mark.parametrize(
    "key_purpose",
    [None, 1, True, TextSubclass(PURPOSE)],
    ids=["none", "number", "bool", "text-subclass"],
)
def test_key_purpose_of_wrong_type_is_refused(key_purpose):
    with pytest.raises(TypeError) as excinfo:
        make_context(key_purpose=key_purpose)

    assert str(excinfo.value) == "key_purpose must be str"


def test_key_context_subclass_is_refused():
    subclass_context = SubclassKeyContext(scope_id=SCOPE_ID, key_purpose=PURPOSE)

    with pytest.raises(TypeError) as excinfo:
        km.check_key_context(subclass_context)

    assert str(excinfo.value) == "context must be KeyContext"


def test_key_context_argument_must_be_a_key_context():
    with pytest.raises(TypeError):
        km.check_key_context(None)
    with pytest.raises(TypeError):
        km.check_key_context({"scope_id": SCOPE_ID, "key_purpose": PURPOSE})


BYPASS_CONTEXT_CASES = [
    ("empty", {}, ValueError),
    ("scope-only", {"scope_id": SCOPE_ID}, ValueError),
    ("purpose-only", {"key_purpose": PURPOSE}, ValueError),
    (
        "bytearray-scope",
        {"scope_id": bytearray(SCOPE_ID), "key_purpose": PURPOSE},
        TypeError,
    ),
    ("zero-scope", {"scope_id": bytes(16), "key_purpose": PURPOSE}, ValueError),
    ("short-scope", {"scope_id": SCOPE_ID[:15], "key_purpose": PURPOSE}, ValueError),
    (
        "unknown-purpose",
        {"scope_id": SCOPE_ID, "key_purpose": "business"},
        ValueError,
    ),
    ("number-purpose", {"scope_id": SCOPE_ID, "key_purpose": 1}, TypeError),
]


@pytest.mark.parametrize(
    ("values", "error_type"),
    tails_of(BYPASS_CONTEXT_CASES),
    ids=ids_of(BYPASS_CONTEXT_CASES),
)
def test_half_built_or_bypass_built_context_is_refused(values, error_type):
    context = bypass_context(values)

    with pytest.raises(error_type):
        km.check_key_context(context)


@pytest.mark.parametrize(
    ("values", "error_type"),
    tails_of(BYPASS_CONTEXT_CASES),
    ids=ids_of(BYPASS_CONTEXT_CASES),
)
def test_invalid_context_is_refused_before_the_provider_is_called(values, error_type):
    context = bypass_context(values)
    runtime = ScriptedRuntime(result=DEV_KEY_BYTES)

    with pytest.raises(error_type):
        km.create_checked_data_key(runtime, context=context)
    with pytest.raises(error_type):
        km.unwrap_checked_data_key(runtime, make_wrapped(), context=context)

    assert runtime.calls == []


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


# Runtime calls: create and unwrap with faulty provider answers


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
    provider = ScriptedRuntime(result=result)

    with pytest.raises(KeyUnavailableError) as excinfo:
        km.create_checked_data_key(provider, context=make_context())

    assert str(excinfo.value) == RESPONSE_MESSAGE


def test_empty_generated_key_object_from_provider_is_unavailable():
    provider = ScriptedRuntime(result=object.__new__(km.GeneratedDataKey))

    with pytest.raises(KeyUnavailableError) as excinfo:
        km.create_checked_data_key(provider, context=make_context())

    assert str(excinfo.value) == RESPONSE_MESSAGE


def test_generated_key_with_other_provider_id_is_unavailable_even_if_valid():
    other_provider = ScriptedRuntime(
        result=km.GeneratedDataKey(
            plaintext_key=DEV_KEY_BYTES,
            wrapped=make_wrapped(provider_id="other-vault"),
        ),
    )

    with pytest.raises(KeyUnavailableError) as excinfo:
        km.create_checked_data_key(other_provider, context=make_context())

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
    provider = ScriptedRuntime(result=result)

    with pytest.raises(KeyUnavailableError) as excinfo:
        km.unwrap_checked_data_key(provider, make_wrapped(), context=make_context())

    assert str(excinfo.value) == RESPONSE_MESSAGE


BAD_PROVIDER_IDS = ["", "Fake", "1fake", "fake_vault", "fake vault", "a" * 65, None, 5]


@pytest.mark.parametrize("provider_id", BAD_PROVIDER_IDS)
def test_invalid_provider_id_is_a_provider_problem(provider_id):
    provider = ScriptedRuntime(provider_id=provider_id)

    with pytest.raises(KeyUnavailableError) as create_excinfo:
        km.create_checked_data_key(provider, context=make_context())
    with pytest.raises(KeyUnavailableError) as unwrap_excinfo:
        km.unwrap_checked_data_key(provider, make_wrapped(), context=make_context())

    assert str(create_excinfo.value) == PROVIDER_UNUSABLE_MESSAGE
    assert str(unwrap_excinfo.value) == PROVIDER_UNUSABLE_MESSAGE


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
def test_runtime_provider_exceptions_propagate_unchanged(error):
    create_provider = ScriptedRuntime(result=error)
    unwrap_provider = ScriptedRuntime(result=error)

    with pytest.raises(type(error)) as create_excinfo:
        km.create_checked_data_key(create_provider, context=make_context())
    with pytest.raises(type(error)) as unwrap_excinfo:
        km.unwrap_checked_data_key(unwrap_provider, make_wrapped(), context=make_context())

    assert create_excinfo.value is error
    assert unwrap_excinfo.value is error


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
    provider = ScriptedRuntime(result=DEV_KEY_BYTES)

    with pytest.raises(EncryptedDataError) as excinfo:
        km.unwrap_checked_data_key(provider, wrapped, context=make_context())

    assert str(excinfo.value) == REJECTED_MESSAGE
    assert provider.calls == []


def test_stored_other_provider_id_is_rejected_before_provider_call():
    provider = ScriptedRuntime(result=DEV_KEY_BYTES)
    stored = km.wrapped_data_key_from_storage(
        provider_id="other-vault",
        kek_id=KEK_ID,
        kek_version=KEK_VERSION,
        wrapped_key=b"wrapped-test-bytes",
    )

    with pytest.raises(EncryptedDataError) as excinfo:
        km.unwrap_checked_data_key(provider, stored, context=make_context())

    assert str(excinfo.value) == REJECTED_MESSAGE
    assert provider.calls == []


def test_subclass_of_wrapped_data_key_is_a_caller_error():
    subclass_value = SubclassWrappedDataKey(
        provider_id=FAKE_PROVIDER_ID,
        kek_id=KEK_ID,
        kek_version=KEK_VERSION,
        wrapped_key=b"wrapped-test-bytes",
    )
    provider = ScriptedRuntime(result=DEV_KEY_BYTES)

    with pytest.raises(TypeError) as excinfo:
        km.unwrap_checked_data_key(provider, subclass_value, context=make_context())

    assert str(excinfo.value) == "wrapped must be WrappedDataKey"
    assert provider.calls == []


def test_bypass_built_wrapped_key_in_generated_key_is_unavailable():
    provider = ScriptedRuntime(
        result=bypass_generated(DEV_KEY_BYTES, bypass_wrapped(kek_version=0)),
    )

    with pytest.raises(KeyUnavailableError) as excinfo:
        km.create_checked_data_key(provider, context=make_context())

    assert str(excinfo.value) == RESPONSE_MESSAGE


# Secret exposure with a canary key


CANARY_OBJECT_NAMES = [
    "generated-key",
    "dev-key",
    "dev-keyring",
    "dev-provider",
    "dev-maintenance",
]


def canary_key():
    return DevKey(
        key_purpose=PURPOSE,
        kek_id=KEK_ID,
        kek_version=KEK_VERSION,
        key_bytes=CANARY_KEY,
    )


def canary_keyring():
    return DevKeyring(environment="test", keys=(canary_key(),))


def canary_object(name):
    if name == "generated-key":
        return km.GeneratedDataKey(plaintext_key=CANARY_KEY, wrapped=make_wrapped())
    if name == "dev-key":
        return canary_key()
    if name == "dev-keyring":
        return canary_keyring()
    if name == "dev-provider":
        return DevKeyProvider(keyring=canary_keyring())
    if name == "dev-maintenance":
        return DevMaintenanceKeyProvider(keyring=canary_keyring())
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
    DevKeyring(environment=CANARY_KEY, keys=())


def build_canary_runtime_provider():
    DevKeyProvider(keyring=CANARY_KEY)


def build_canary_maintenance_provider():
    DevMaintenanceKeyProvider(keyring=CANARY_KEY)


EXCEPTION_CASES = [
    (build_short_key_generated, ValueError),
    (build_bytearray_key_generated, TypeError),
    (build_short_dev_key, ValueError),
    (build_bytearray_dev_key, TypeError),
    (build_canary_environment, TypeError),
    (build_canary_runtime_provider, TypeError),
    (build_canary_maintenance_provider, TypeError),
]


@pytest.mark.parametrize(
    ("build", "error_type"),
    EXCEPTION_CASES,
    ids=[
        "short-generated",
        "bytearray-generated",
        "short-dev-key",
        "bytearray-dev-key",
        "canary-environment",
        "canary-runtime-provider",
        "canary-maintenance-provider",
    ],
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


def pickle_in_list(obj):
    return pickle.dumps([obj])


@pytest.mark.parametrize("name", CANARY_OBJECT_NAMES)
def test_pickle_and_copy_are_refused(name):
    obj = canary_object(name)
    operations = [pickle.dumps, copy.copy, copy.deepcopy, pickle_in_list]

    for operation in operations:
        with pytest.raises(TypeError) as excinfo:
            operation(obj)
        assert str(excinfo.value) == km.SECRET_COPY_ERROR
        assert find_leaks(render_error(excinfo.value)) == []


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


# Production approval of runtime providers


class ApprovedRuntime(ScriptedRuntime):
    pass


class SubclassApprovedRuntime(ApprovedRuntime):
    pass


def approval_cases():
    cases = []
    cases.append(
        (
            "dev-id",
            ScriptedRuntime(provider_id="dev-in-memory"),
            {"dev-in-memory": ScriptedRuntime},
            KeyUnavailableError,
            NOT_APPROVED_MESSAGE,
        )
    )
    cases.append(
        (
            "test-id",
            ScriptedRuntime(provider_id="test-vault"),
            {"test-vault": ScriptedRuntime},
            KeyUnavailableError,
            NOT_APPROVED_MESSAGE,
        )
    )
    cases.append(
        (
            "empty-mapping",
            ScriptedRuntime(),
            {},
            KeyUnavailableError,
            NOT_APPROVED_MESSAGE,
        )
    )
    cases.append(
        (
            "unknown-id",
            ScriptedRuntime(),
            {"other-vault": ScriptedRuntime},
            KeyUnavailableError,
            NOT_APPROVED_MESSAGE,
        )
    )
    cases.append(
        (
            "wrong-class",
            ScriptedRuntime(),
            {FAKE_PROVIDER_ID: DevKeyProvider},
            KeyUnavailableError,
            NOT_APPROVED_MESSAGE,
        )
    )
    cases.append(
        (
            "mock-with-approved-name",
            mock.Mock(provider_id=FAKE_PROVIDER_ID),
            {FAKE_PROVIDER_ID: ScriptedRuntime},
            KeyUnavailableError,
            NOT_APPROVED_MESSAGE,
        )
    )
    cases.append(
        (
            "magic-mock-with-approved-name",
            mock.MagicMock(provider_id=FAKE_PROVIDER_ID),
            {FAKE_PROVIDER_ID: ScriptedRuntime},
            KeyUnavailableError,
            NOT_APPROVED_MESSAGE,
        )
    )
    cases.append(
        (
            "subclass",
            SubclassApprovedRuntime(),
            {FAKE_PROVIDER_ID: ApprovedRuntime},
            KeyUnavailableError,
            NOT_APPROVED_MESSAGE,
        )
    )
    cases.append(
        (
            "invalid-provider-id",
            ScriptedRuntime(provider_id="Bad_Id"),
            {FAKE_PROVIDER_ID: ScriptedRuntime},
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
def test_unapproved_runtime_provider_is_refused(
    provider_under_test, mapping, error_type, message
):
    with pytest.raises(error_type) as excinfo:
        km.require_production_provider(provider_under_test, approved_providers=mapping)

    assert str(excinfo.value) == message


MALFORMED_MAPPINGS = [
    ("list", [(FAKE_PROVIDER_ID, ScriptedRuntime)], TypeError, "approved_providers must be a mapping"),
    ("none", None, TypeError, "approved_providers must be a mapping"),
    ("bad-id", {"Bad_Id": ScriptedRuntime}, ValueError, "invalid provider_id"),
    ("empty-id", {"": ScriptedRuntime}, ValueError, "invalid provider_id"),
    ("number-id", {5: ScriptedRuntime}, TypeError, "provider_id must be str"),
    ("instance-value", {FAKE_PROVIDER_ID: ScriptedRuntime()}, TypeError, "approved adapter must be a class"),
]


@pytest.mark.parametrize(
    ("mapping", "error_type", "message"),
    tails_of(MALFORMED_MAPPINGS),
    ids=ids_of(MALFORMED_MAPPINGS),
)
def test_malformed_approval_mapping_is_a_caller_error(mapping, error_type, message):
    with pytest.raises(error_type) as excinfo:
        km.require_production_provider(ScriptedRuntime(), approved_providers=mapping)

    assert str(excinfo.value) == message


def test_exact_approved_runtime_class_is_accepted():
    result = km.require_production_provider(
        ScriptedRuntime(), approved_providers={FAKE_PROVIDER_ID: ScriptedRuntime}
    )

    assert result is None


def test_key_purpose_for_id_maps_only_approved_purposes():
    assert km.key_purpose_for_id(1) == PURPOSE
    assert km.key_purpose_for_id(2) == OTHER_PURPOSE
    with pytest.raises(ValueError):
        km.key_purpose_for_id(3)
    with pytest.raises(TypeError):
        km.key_purpose_for_id(True)


def test_scripted_runtime_has_no_rewrap_method():
    assert hasattr(ScriptedRuntime(), "rewrap_data_key") is False
