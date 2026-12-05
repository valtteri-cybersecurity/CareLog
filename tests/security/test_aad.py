"""Tests for carelog.security.aad (SEC-05).

All keys, scopes, DEK IDs and plaintexts are synthetic fixtures. The golden
AAD comes from docs/security/cryptographic-testing-strategy.md. The tests do
not touch the database.
"""

import ast
import inspect
import struct
from enum import IntEnum

import pytest

from carelog.security import aad
from carelog.security import aead
from carelog.security.errors import EncryptedDataError


SCOPE_LENGTH = 16
DEK_LENGTH = 16
AAD_LENGTH = 61

SCOPE_ERROR_TYPE = "scope_id must be bytes"
DEK_ERROR_TYPE = "dek_id must be bytes"
PURPOSE_ERROR_TYPE = "purpose_id must be int"
RESOURCE_ERROR_TYPE = "resource_id must be int"
FIELD_ERROR_TYPE = "field_id must be int"
RECORD_ERROR_TYPE = "record_id must be int"
REVISION_ERROR_TYPE = "revision must be int"

SCOPE_ERROR_VALUE = "invalid scope_id"
DEK_ERROR_VALUE = "invalid dek_id"
FIELD_ERROR_VALUE = "unsupported field context"
RECORD_ERROR_VALUE = "invalid record_id"
REVISION_ERROR_VALUE = "invalid revision"

REJECTED_MESSAGE = "encrypted data was rejected"
AAD_LENGTH_MESSAGE = "invalid aad length"

# Synthetic identifiers. They are not nil and not all-zero.
SCOPE_A = bytes.fromhex("00112233445566778899aabbccddeeff")
SCOPE_B = bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0")
DEK_A = bytes.fromhex("ffeeddccbbaa99887766554433221100")
DEK_B = bytes.fromhex("1032547698badcfe1032547698badcfe")

AEAD_KEY = bytes(range(32))
PLAINTEXT_A = b"synthetic note text"
PLAINTEXT_B = b"synthetic other text"

# Golden AAD v1 fixture from docs/security/cryptographic-testing-strategy.md:
# "CLAD", versions 1/1/1, scope, purpose/resource/field 1/1/1, record ID 1,
# revision 2 and DEK ID.
GOLDEN_AAD_HEX = (
    "434c4144 01 01 01 "
    "00112233445566778899aabbccddeeff "
    "0001 0001 0001 "
    "0000000000000001 0000000000000002 "
    "ffeeddccbbaa99887766554433221100"
)

# Byte offsets of the AAD v1 layout, counted from the start.
PURPOSE_OFFSET = 23

# Canary values must never appear in errors.
CANARY_SCOPE_TEXT = "canary-scope-7f3a9c"
CANARY_DEK_TEXT = "canary-dek-7f3a9c"
CANARY_SCOPE = CANARY_SCOPE_TEXT.encode("ascii")


class CodeEnum(IntEnum):
    """An IntEnum with the value 1, which must be rejected as a number."""

    ONE = 1


class SmallInt(int):
    """An int subclass, which must be rejected as a number."""


class BytesSubclass(bytes):
    """A bytes subclass, which must be rejected as an identifier."""


def default_kwargs():
    # Approved visit note context: purpose/resource/field 1/1/1.
    return {
        "scope_id": SCOPE_A,
        "purpose_id": 1,
        "resource_id": 1,
        "field_id": 1,
        "record_id": 1,
        "revision": 2,
        "dek_id": DEK_A,
    }


def build_with(overrides):
    kwargs = default_kwargs()
    for name in overrides:
        kwargs[name] = overrides[name]
    return aad.build_field_aad(**kwargs)


def assert_fixed_rejection(excinfo):
    assert str(excinfo.value) == REJECTED_MESSAGE
    assert excinfo.value.args == (REJECTED_MESSAGE,)
    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None


def assert_fixed_error(excinfo, message):
    assert str(excinfo.value) == message
    assert excinfo.value.args == (message,)
    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None


def assert_decrypt_rejected(payload, context_aad):
    with pytest.raises(EncryptedDataError) as excinfo:
        aead.decrypt_bytes(AEAD_KEY, payload, context_aad)
    assert_fixed_rejection(excinfo)


# Golden fixture and layout

def test_golden_aad_matches_documented_hex():
    expected = bytes.fromhex(GOLDEN_AAD_HEX)

    actual = build_with({})

    assert len(expected) == 61
    assert type(actual) is bytes
    assert actual == expected


def test_golden_aad_bytes_4_to_7_are_version_format_and_suite():
    actual = build_with({})

    assert actual[0:4] == b"CLAD"
    assert actual[4:7] == b"\x01\x01\x01"


def test_aad_v1_constants_match_aead_constants_today():
    assert aad.AAD_V1_PAYLOAD_FORMAT == aead.PAYLOAD_FORMAT
    assert aad.AAD_V1_ALGORITHM_SUITE == aead.ALGORITHM_SUITE


def test_layout_size_matches_aad_byte_length():
    assert struct.calcsize(aad.AAD_LAYOUT) == aead.AAD_BYTE_LENGTH
    assert struct.calcsize(aad.AAD_LAYOUT) == 61


def test_aad_module_does_not_import_aead():
    tree = ast.parse(inspect.getsource(aad))
    imported_names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_names.append(alias.name)
        if isinstance(node, ast.ImportFrom):
            if node.module is not None:
                imported_names.append(node.module)
            for alias in node.names:
                imported_names.append(alias.name)

    for name in imported_names:
        assert name != "aead"
        assert not name.endswith(".aead")


# Approved fields

EXPECTED_APPROVED_FIELDS = {
    (1, 1, 1),
    (1, 2, 1),
    (1, 2, 2),
    (1, 2, 3),
    (1, 2, 4),
    (1, 2, 5),
    (1, 2, 6),
    (1, 2, 7),
    (1, 3, 1),
    (1, 4, 1),
    (1, 5, 1),
    (1, 5, 2),
    (1, 6, 1),
    (1, 6, 2),
    (1, 7, 1),
    (1, 7, 2),
    (2, 8, 1),
}


def test_approved_fields_equal_contract_table():
    assert len(EXPECTED_APPROVED_FIELDS) == 17
    assert aad.APPROVED_FIELDS == EXPECTED_APPROVED_FIELDS


@pytest.mark.parametrize(
    ("purpose_id", "resource_id", "field_id"),
    sorted(EXPECTED_APPROVED_FIELDS),
)
def test_each_approved_field_builds_61_bytes(purpose_id, resource_id, field_id):
    actual = build_with(
        {
            "purpose_id": purpose_id,
            "resource_id": resource_id,
            "field_id": field_id,
        }
    )

    assert type(actual) is bytes
    assert len(actual) == 61


@pytest.mark.parametrize(
    ("purpose_id", "resource_id", "field_id"),
    [
        (2, 2, 1),
        (1, 8, 1),
        (1, 2, 0),
        (1, 2, 8),
        (1, 1, 65536),
        (1, 1, 65537),
    ],
    ids=[
        "purpose-2-client-field-1",
        "authenticator-resource-business-purpose",
        "field-0",
        "field-8-unassigned",
        "field-65536",
        "field-65537",
    ],
)
def test_unapproved_tuple_is_rejected(purpose_id, resource_id, field_id):
    with pytest.raises(ValueError) as excinfo:
        build_with(
            {
                "purpose_id": purpose_id,
                "resource_id": resource_id,
                "field_id": field_id,
            }
        )

    assert_fixed_error(excinfo, FIELD_ERROR_VALUE)


# Exact integer types

INT_TYPE_VALUES = [
    ("true", True),
    ("false", False),
    ("float-one", 1.0),
    ("int-enum", CodeEnum.ONE),
    ("int-subclass", SmallInt(1)),
    ("str", "1"),
    ("none", None),
]

NUMBER_PARAMETERS = [
    ("purpose_id", PURPOSE_ERROR_TYPE),
    ("resource_id", RESOURCE_ERROR_TYPE),
    ("field_id", FIELD_ERROR_TYPE),
    ("record_id", RECORD_ERROR_TYPE),
    ("revision", REVISION_ERROR_TYPE),
]

NUMBER_TYPE_CASES = []
NUMBER_TYPE_IDS = []
for parameter in NUMBER_PARAMETERS:
    for value_case in INT_TYPE_VALUES:
        NUMBER_TYPE_CASES.append(
            (parameter[0], parameter[1], value_case[0], value_case[1])
        )
        NUMBER_TYPE_IDS.append(parameter[0] + "-" + value_case[0])


@pytest.mark.parametrize(
    ("name", "message", "label", "value"),
    NUMBER_TYPE_CASES,
    ids=NUMBER_TYPE_IDS,
)
def test_number_argument_rejects_wrong_type(name, message, label, value):
    with pytest.raises(TypeError) as excinfo:
        build_with({name: value})

    assert_fixed_error(excinfo, message)


# Identifier types and lengths

ID_TYPE_CASES = []
for id_name, id_message in [("scope_id", SCOPE_ERROR_TYPE), ("dek_id", DEK_ERROR_TYPE)]:
    ID_TYPE_CASES.append((id_name, id_message, "bytearray", bytearray(SCOPE_A)))
    ID_TYPE_CASES.append((id_name, id_message, "memoryview", memoryview(SCOPE_A)))
    ID_TYPE_CASES.append((id_name, id_message, "bytes-subclass", BytesSubclass(SCOPE_A)))
    ID_TYPE_CASES.append((id_name, id_message, "str", "x" * 16))
    ID_TYPE_CASES.append((id_name, id_message, "none", None))


@pytest.mark.parametrize(
    ("name", "message", "label", "value"),
    ID_TYPE_CASES,
    ids=[
        "scope-bytearray",
        "scope-memoryview",
        "scope-bytes-subclass",
        "scope-str",
        "scope-none",
        "dek-bytearray",
        "dek-memoryview",
        "dek-bytes-subclass",
        "dek-str",
        "dek-none",
    ],
)
def test_identifier_rejects_wrong_type(name, message, label, value):
    with pytest.raises(TypeError) as excinfo:
        build_with({name: value})

    assert_fixed_error(excinfo, message)


ID_LENGTH_CASES = [
    ("scope_id", bytes(16), SCOPE_ERROR_VALUE, "scope-nil"),
    ("scope_id", bytes(15), SCOPE_ERROR_VALUE, "scope-15-bytes"),
    ("scope_id", bytes(17), SCOPE_ERROR_VALUE, "scope-17-bytes"),
    ("dek_id", bytes(16), DEK_ERROR_VALUE, "dek-nil"),
    ("dek_id", bytes(15), DEK_ERROR_VALUE, "dek-15-bytes"),
    ("dek_id", bytes(17), DEK_ERROR_VALUE, "dek-17-bytes"),
]


@pytest.mark.parametrize(
    ("name", "value", "message", "label"),
    ID_LENGTH_CASES,
    ids=[
        "scope-nil",
        "scope-15-bytes",
        "scope-17-bytes",
        "dek-nil",
        "dek-15-bytes",
        "dek-17-bytes",
    ],
)
def test_identifier_rejects_wrong_length_or_nil(name, value, message, label):
    with pytest.raises(ValueError) as excinfo:
        build_with({name: value})

    assert_fixed_error(excinfo, message)


@pytest.mark.parametrize(
    "name",
    ["scope_id", "dek_id"],
    ids=["scope-all-ff", "dek-all-ff"],
)
def test_all_ff_identifier_is_accepted(name):
    actual = build_with({name: bytes([255]) * 16})

    assert len(actual) == 61


# Number bounds

NUMBER_BOUND_CASES = []
for bound_name in ["record_id", "revision"]:
    NUMBER_BOUND_CASES.append((bound_name, -1))
    NUMBER_BOUND_CASES.append((bound_name, 0))
    NUMBER_BOUND_CASES.append((bound_name, 2**63))
    NUMBER_BOUND_CASES.append((bound_name, 2**64))


@pytest.mark.parametrize(
    ("name", "value"),
    NUMBER_BOUND_CASES,
    ids=[
        "record-minus-one",
        "record-zero",
        "record-2-pow-63",
        "record-2-pow-64",
        "revision-minus-one",
        "revision-zero",
        "revision-2-pow-63",
        "revision-2-pow-64",
    ],
)
def test_number_outside_bigint_range_is_rejected(name, value):
    with pytest.raises(ValueError) as excinfo:
        build_with({name: value})

    if name == "record_id":
        assert_fixed_error(excinfo, RECORD_ERROR_VALUE)
    if name == "revision":
        assert_fixed_error(excinfo, REVISION_ERROR_VALUE)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("record_id", 1),
        ("record_id", 2**63 - 1),
        ("revision", 1),
        ("revision", 2**63 - 1),
    ],
    ids=["record-1", "record-max", "revision-1", "revision-max"],
)
def test_number_bounds_are_accepted(name, value):
    actual = build_with({name: value})

    assert len(actual) == 61


# Keyword-only arguments

def test_positional_arguments_are_rejected():
    with pytest.raises(TypeError):
        aad.build_field_aad(SCOPE_A, 1, 1, 1, 1, 2, DEK_A)


@pytest.mark.parametrize(
    "missing_name",
    [
        "scope_id",
        "purpose_id",
        "resource_id",
        "field_id",
        "record_id",
        "revision",
        "dek_id",
    ],
)
def test_missing_argument_is_rejected(missing_name):
    kwargs = default_kwargs()
    del kwargs[missing_name]

    with pytest.raises(TypeError):
        aad.build_field_aad(**kwargs)


# Determinism and value order

def test_same_context_gives_same_bytes():
    first = build_with({})
    second = build_with({})

    assert first == second
    assert type(first) is bytes


def test_swapping_record_id_and_revision_changes_output():
    original = build_with({"record_id": 1, "revision": 2})
    swapped = build_with({"record_id": 2, "revision": 1})

    assert original != swapped


# Error messages and canaries

def test_error_messages_are_fixed_and_contain_no_canary():
    with pytest.raises(ValueError) as scope_excinfo:
        build_with({"scope_id": CANARY_SCOPE})
    assert_fixed_error(scope_excinfo, SCOPE_ERROR_VALUE)

    with pytest.raises(TypeError) as dek_excinfo:
        build_with({"dek_id": CANARY_DEK_TEXT})
    assert_fixed_error(dek_excinfo, DEK_ERROR_TYPE)

    for excinfo in [scope_excinfo, dek_excinfo]:
        assert CANARY_SCOPE_TEXT not in str(excinfo.value)
        assert CANARY_SCOPE_TEXT not in repr(excinfo.value)
        assert CANARY_DEK_TEXT not in str(excinfo.value)
        assert CANARY_DEK_TEXT not in repr(excinfo.value)


# AEAD integration

CONTEXT_CHANGE_CASES = [
    ("scope", {}, {"scope_id": SCOPE_B}),
    ("resource", {}, {"resource_id": 2}),
    ("field", {"resource_id": 2}, {"resource_id": 2, "field_id": 3}),
    ("record", {}, {"record_id": 2}),
    ("revision", {}, {"revision": 3}),
    ("dek", {}, {"dek_id": DEK_B}),
]


@pytest.mark.parametrize(
    ("label", "base_overrides", "changed_overrides"),
    CONTEXT_CHANGE_CASES,
    ids=["scope", "resource", "field", "record", "revision", "dek"],
)
def test_changing_one_context_part_rejects_ciphertext(
    label, base_overrides, changed_overrides
):
    base_aad = build_with(base_overrides)
    changed_aad = build_with(changed_overrides)
    payload = aead.encrypt_bytes(AEAD_KEY, PLAINTEXT_A, base_aad)

    assert changed_aad != base_aad
    assert aead.decrypt_bytes(AEAD_KEY, payload, base_aad) == PLAINTEXT_A
    assert_decrypt_rejected(payload, changed_aad)


@pytest.mark.parametrize(
    ("label", "base_overrides", "new_purpose"),
    [
        ("business-to-seed", {}, 2),
        ("seed-to-business", {"purpose_id": 2, "resource_id": 8}, 1),
    ],
    ids=["business-to-seed", "seed-to-business"],
)
def test_changing_purpose_byte_rejects_ciphertext(label, base_overrides, new_purpose):
    # Changing only the purpose code gives an unapproved tuple, so the
    # changed AAD is made at byte level and checked by the AEAD layer.
    base_aad = build_with(base_overrides)
    payload = aead.encrypt_bytes(AEAD_KEY, PLAINTEXT_A, base_aad)
    changed = bytearray(base_aad)
    changed[PURPOSE_OFFSET] = new_purpose

    assert aead.decrypt_bytes(AEAD_KEY, payload, base_aad) == PLAINTEXT_A
    assert_decrypt_rejected(payload, bytes(changed))


def test_flipping_any_single_aad_byte_rejects_ciphertext():
    base_aad = build_with({})
    payload = aead.encrypt_bytes(AEAD_KEY, PLAINTEXT_A, base_aad)

    for index in range(len(base_aad)):
        changed = bytearray(base_aad)
        changed[index] ^= 0x01
        assert_decrypt_rejected(payload, bytes(changed))


@pytest.mark.parametrize(
    ("aad_length", "label"),
    [(0, "empty"), (60, "short-60")],
    ids=["empty", "short-60"],
)
def test_empty_or_short_aad_is_rejected_on_decrypt(aad_length, label):
    payload = aead.encrypt_bytes(AEAD_KEY, PLAINTEXT_A, build_with({}))

    with pytest.raises(ValueError) as excinfo:
        aead.decrypt_bytes(AEAD_KEY, payload, bytes(aad_length))

    assert_fixed_error(excinfo, AAD_LENGTH_MESSAGE)


def test_ciphertext_moved_between_records_is_rejected():
    record_one_aad = build_with({"record_id": 1})
    record_two_aad = build_with({"record_id": 2})
    payload_one = aead.encrypt_bytes(AEAD_KEY, PLAINTEXT_A, record_one_aad)
    payload_two = aead.encrypt_bytes(AEAD_KEY, PLAINTEXT_B, record_two_aad)

    assert aead.decrypt_bytes(AEAD_KEY, payload_one, record_one_aad) == PLAINTEXT_A
    assert aead.decrypt_bytes(AEAD_KEY, payload_two, record_two_aad) == PLAINTEXT_B
    assert_decrypt_rejected(payload_one, record_two_aad)
    assert_decrypt_rejected(payload_two, record_one_aad)


def test_ciphertext_moved_between_fields_is_rejected():
    city_aad = build_with({"resource_id": 2, "field_id": 3})
    phone_aad = build_with({"resource_id": 2, "field_id": 4})
    city_payload = aead.encrypt_bytes(AEAD_KEY, PLAINTEXT_A, city_aad)
    phone_payload = aead.encrypt_bytes(AEAD_KEY, PLAINTEXT_B, phone_aad)

    assert aead.decrypt_bytes(AEAD_KEY, city_payload, city_aad) == PLAINTEXT_A
    assert aead.decrypt_bytes(AEAD_KEY, phone_payload, phone_aad) == PLAINTEXT_B
    assert_decrypt_rejected(city_payload, phone_aad)
    assert_decrypt_rejected(phone_payload, city_aad)


def test_replayed_old_envelope_authenticates_only_with_old_context():
    # The old revision was encrypted with its own expected context. The
    # current revision must reject the same envelope.
    old_aad = build_with({"revision": 1})
    current_aad = build_with({"revision": 2})
    old_payload = aead.encrypt_bytes(AEAD_KEY, PLAINTEXT_A, old_aad)

    assert aead.decrypt_bytes(AEAD_KEY, old_payload, old_aad) == PLAINTEXT_A
    assert_decrypt_rejected(old_payload, current_aad)
