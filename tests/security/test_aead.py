"""Tests for carelog.security.aead (SEC-04).

All keys, nonces and plaintexts are synthetic fixtures. The NIST CAVP vectors
come from the official gcmtestvectors.zip (AES-256-GCM, 96-bit IV, 128-bit
tag). The tests do not touch the database.
"""

import inspect
import logging
import os
import random
import secrets

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from carelog.security import aead
from carelog.security.errors import EncryptedDataError


REJECTED_MESSAGE = "encrypted data was rejected"
KEY_TYPE_MESSAGE = "key must be bytes"
PLAINTEXT_TYPE_MESSAGE = "plaintext must be bytes"
AAD_TYPE_MESSAGE = "aad must be bytes"
PAYLOAD_TYPE_MESSAGE = "payload must be bytes"
KEY_LENGTH_MESSAGE = "invalid key length"
PLAINTEXT_LENGTH_MESSAGE = "invalid plaintext length"
AAD_LENGTH_MESSAGE = "invalid aad length"

TYPE_MESSAGES = {
    "key": KEY_TYPE_MESSAGE,
    "plaintext": PLAINTEXT_TYPE_MESSAGE,
    "aad": AAD_TYPE_MESSAGE,
    "payload": PAYLOAD_TYPE_MESSAGE,
}

ZERO_KEY = bytes(32)
ZERO_NONCE = bytes(12)
ZERO_AAD = bytes(61)
OTHER_KEY = bytes([1]) * 32

# Fixture key and AAD for round trips, not the golden fixture.
ROUND_TRIP_KEY = bytes(range(32))
ROUND_TRIP_AAD = bytes(range(61))

# Golden fixture from docs/security/cryptographic-testing-strategy.md.
# The AAD is the 61-byte AAD v1 fixture: "CLAD", versions 1/1/1, scope,
# purpose/resource/field 1/1/1, record ID 1, revision 2, DEK ID.
GOLDEN_PLAINTEXT = b"CareLog test"
GOLDEN_AAD = bytes.fromhex(
    "434c4144 01 01 01 "
    "00112233445566778899aabbccddeeff "
    "0001 0001 0001 "
    "0000000000000001 0000000000000002 "
    "ffeeddccbbaa99887766554433221100"
)
GOLDEN_FRAME_HEX = (
    "434c414501010000000000000000000000008dc63258010f0c4e732bb6a73b07a51a963e6115bcb6a73adcd73b2c"
)
GOLDEN_FRAME = bytes.fromhex(GOLDEN_FRAME_HEX)

# Plaintext fixtures for round trips.
SMALL_BINARY = bytes([0, 1, 2, 127, 128, 254, 255])
UTF8_TEXT = "Hoitokirjaus äöå ÄÖÅ €".encode("utf-8")
PATTERN = bytes(range(256)) * 256
MAX_PLAINTEXT = PATTERN[:65535]

# Canary values must never appear in errors, logs or output.
CANARY_KEY = b"canary-key-7f3a9c".ljust(32, b"-")
CANARY_AAD = b"canary-aad-7f3a9c".ljust(61, b"-")
CANARY_PLAINTEXT = b"canary-plaintext-7f3a9c"
CANARY_TEXTS = (
    "canary-key-7f3a9c",
    "canary-aad-7f3a9c",
    "canary-plaintext-7f3a9c",
)

# NIST CAVP AES-256-GCM vectors from the official gcmtestvectors.zip.

# File gcmEncryptExtIV256.rsp, group [Keylen = 256] [IVlen = 96] [PTlen = 128]
# [AADlen = 128] [Taglen = 128], Count = 0.
CAVP_ENC_NONEMPTY_KEY = bytes.fromhex(
    "92e11dcdaa866f5ce790fd24501f92509aacf4cb8b1339d50c9c1240935dd08b"
)
CAVP_ENC_NONEMPTY_IV = bytes.fromhex("ac93a1a6145299bde902f21a")
CAVP_ENC_NONEMPTY_PT = bytes.fromhex("2d71bcfa914e4ac045b2aa60955fad24")
CAVP_ENC_NONEMPTY_AAD = bytes.fromhex("1e0889016f67601c8ebea4943bc23ad6")
CAVP_ENC_NONEMPTY_CT = bytes.fromhex("8995ae2e6df3dbf96fac7b7137bae67f")
CAVP_ENC_NONEMPTY_TAG = bytes.fromhex("eca5aa77d51d4a0a14d9c51e1da474ab")

# File gcmEncryptExtIV256.rsp, group [Keylen = 256] [IVlen = 96] [PTlen = 0]
# [AADlen = 0] [Taglen = 128], Count = 0. Plaintext and AAD are empty.
CAVP_ENC_EMPTY_KEY = bytes.fromhex(
    "b52c505a37d78eda5dd34f20c22540ea1b58963cf8e5bf8ffa85f9f2492505b4"
)
CAVP_ENC_EMPTY_IV = bytes.fromhex("516c33929df5a3284ff463d7")
CAVP_ENC_EMPTY_TAG = bytes.fromhex("bdc1ac884d332457a1d2664f168c76f0")

# File gcmDecrypt256.rsp, group [Keylen = 256] [IVlen = 96] [PTlen = 128]
# [AADlen = 128] [Taglen = 128], Count = 2, result FAIL.
CAVP_DEC_FAIL_KEY = bytes.fromhex(
    "9a0343f850a6427120f764789ffec6d237447b898fbf51d2182f065d3861497d"
)
CAVP_DEC_FAIL_IV = bytes.fromhex("3deef6f453dd70d92143adcd")
CAVP_DEC_FAIL_CT = bytes.fromhex("e93165935ac18e3a2845d15fe31a9286")
CAVP_DEC_FAIL_AAD = bytes.fromhex("dbb8226a624520863db6897017b2a4f8")
CAVP_DEC_FAIL_TAG = bytes.fromhex("f5fc50d18766bc3d9e16dd136d45816b")


class BytesSubclass(bytes):
    """A bytes subclass, which must be rejected as a key, plaintext or aad."""


class FakeTokenBytes:
    """Replaces secrets.token_bytes and records every call."""

    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error
        self.calls = []

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if self.error is not None:
            raise self.error
        return self.result


class AESGCMSpy:
    """Replaces aead.AESGCM and records every construction."""

    def __init__(self):
        self.created = []

    def __call__(self, *args, **kwargs):
        self.created.append(args)
        raise AssertionError("AESGCM must not be used")


def fail_if_called(*args, **kwargs):
    raise AssertionError("an unexpected entropy source was used")


def install_aesgcm_spy(monkeypatch):
    spy = AESGCMSpy()
    monkeypatch.setattr(aead, "AESGCM", spy)
    return spy


def install_fixed_nonce(monkeypatch, nonce):
    fake = FakeTokenBytes(result=nonce)
    monkeypatch.setattr(secrets, "token_bytes", fake)
    return fake


def build_payload(magic=b"CLAE", payload_format=1, suite=1, body_length=28):
    # Structural test input: a zero nonce followed by zero body bytes.
    return magic + bytes([payload_format, suite]) + ZERO_NONCE + bytes(body_length)


def assert_fixed_rejection(excinfo):
    assert str(excinfo.value) == REJECTED_MESSAGE
    assert excinfo.value.args == (REJECTED_MESSAGE,)
    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None


def assert_no_canary(excinfo):
    text = str(excinfo.value)
    representation = repr(excinfo.value)
    for canary in CANARY_TEXTS:
        assert canary not in text
        assert canary not in representation


def get_case_labels(cases):
    labels = []
    for case in cases:
        labels.append(case[0])
    return labels


def get_argument_ids(cases):
    ids = []
    for case in cases:
        ids.append(case[0] + "-" + case[1])
    return ids


def build_wrong_type_cases(argument_name, raw):
    # Each value has the same content as raw, but a type that is not exactly bytes.
    cases = []
    cases.append((argument_name, "bytearray", bytearray(raw)))
    cases.append((argument_name, "memoryview", memoryview(raw)))
    cases.append((argument_name, "bytes-subclass", BytesSubclass(raw)))
    cases.append((argument_name, "str", "x" * len(raw)))
    cases.append((argument_name, "none", None))
    cases.append((argument_name, "true", True))
    cases.append((argument_name, "int", 7))
    return cases


ENCRYPT_TYPE_CASES = (
    build_wrong_type_cases("key", ZERO_KEY)
    + build_wrong_type_cases("plaintext", GOLDEN_PLAINTEXT)
    + build_wrong_type_cases("aad", GOLDEN_AAD)
)
DECRYPT_TYPE_CASES = (
    build_wrong_type_cases("key", ZERO_KEY)
    + build_wrong_type_cases("payload", GOLDEN_FRAME)
    + build_wrong_type_cases("aad", GOLDEN_AAD)
)

ROUND_TRIP_CASES = (
    ("empty", b""),
    ("small-binary", SMALL_BINARY),
    ("utf8", UTF8_TEXT),
    ("max-65535", MAX_PLAINTEXT),
)

# Payloads with a broken structure. Each must fail before any AES operation.
STRUCTURE_CASES = (
    ("empty", b""),
    ("length-33", build_payload(body_length=15)),
    ("length-65570", build_payload(body_length=65552)),
    ("magic-clad", build_payload(magic=b"CLAD")),
    ("magic-lowercase", build_payload(magic=b"clae")),
    ("magic-zeros", build_payload(magic=bytes(4))),
    ("format-0", build_payload(payload_format=0)),
    ("format-2", build_payload(payload_format=2)),
    ("format-255", build_payload(payload_format=255)),
    ("suite-0", build_payload(suite=0)),
    ("suite-2", build_payload(suite=2)),
)

TAMPER_CASES = (
    ("nonce-bit", 6),
    ("ciphertext-bit", 18),
    ("tag-bit", 45),
)


# Golden frame

def test_golden_frame_matches_documented_hex(monkeypatch):
    install_fixed_nonce(monkeypatch, ZERO_NONCE)

    payload = aead.encrypt_bytes(ZERO_KEY, GOLDEN_PLAINTEXT, GOLDEN_AAD)

    assert type(payload) is bytes
    assert len(GOLDEN_FRAME) == 46
    assert payload.hex() == GOLDEN_FRAME_HEX


def test_golden_frame_matches_independent_library_build(monkeypatch):
    install_fixed_nonce(monkeypatch, ZERO_NONCE)

    payload = aead.encrypt_bytes(ZERO_KEY, GOLDEN_PLAINTEXT, GOLDEN_AAD)

    # Built without CareLog code: literal header, fixed nonce and the library result.
    library_part = AESGCM(ZERO_KEY).encrypt(ZERO_NONCE, GOLDEN_PLAINTEXT, GOLDEN_AAD)
    expected = b"CLAE" + bytes([0x01, 0x01]) + ZERO_NONCE + library_part
    assert payload == expected


def test_golden_entropy_is_requested_once_with_12_bytes(monkeypatch):
    fake = install_fixed_nonce(monkeypatch, ZERO_NONCE)

    aead.encrypt_bytes(ZERO_KEY, GOLDEN_PLAINTEXT, GOLDEN_AAD)

    assert fake.calls == [((12,), {})]


def test_golden_frame_decrypts_to_fixture_plaintext():
    plaintext = aead.decrypt_bytes(ZERO_KEY, GOLDEN_FRAME, GOLDEN_AAD)

    assert type(plaintext) is bytes
    assert plaintext == GOLDEN_PLAINTEXT


def test_golden_aad_fixture_is_61_bytes():
    assert len(GOLDEN_AAD) == 61


# Round trips and overhead

@pytest.mark.parametrize(
    ("label", "plaintext"),
    ROUND_TRIP_CASES,
    ids=get_case_labels(ROUND_TRIP_CASES),
)
def test_round_trip_returns_original_plaintext(label, plaintext):
    payload = aead.encrypt_bytes(ROUND_TRIP_KEY, plaintext, ROUND_TRIP_AAD)

    recovered = aead.decrypt_bytes(ROUND_TRIP_KEY, payload, ROUND_TRIP_AAD)

    assert type(recovered) is bytes
    assert recovered == plaintext


@pytest.mark.parametrize(
    "plaintext_length",
    [0, 1, 100],
    ids=["empty", "one-byte", "100-bytes"],
)
def test_payload_overhead_is_exactly_34_bytes(plaintext_length):
    plaintext = bytes(plaintext_length)

    payload = aead.encrypt_bytes(ROUND_TRIP_KEY, plaintext, ROUND_TRIP_AAD)

    assert len(payload) - len(plaintext) == 34


def test_max_plaintext_payload_is_65569_bytes():
    payload = aead.encrypt_bytes(ROUND_TRIP_KEY, MAX_PLAINTEXT, ROUND_TRIP_AAD)

    assert len(payload) == 65569


def test_encrypt_rejects_plaintext_one_byte_over_limit(monkeypatch):
    spy = install_aesgcm_spy(monkeypatch)
    fake = install_fixed_nonce(monkeypatch, ZERO_NONCE)

    with pytest.raises(ValueError) as excinfo:
        aead.encrypt_bytes(ZERO_KEY, bytes(65536), ZERO_AAD)

    assert str(excinfo.value) == PLAINTEXT_LENGTH_MESSAGE
    assert spy.created == []
    assert fake.calls == []


# Payload lengths

def test_payload_below_minimum_length_is_rejected(monkeypatch):
    spy = install_aesgcm_spy(monkeypatch)
    payload = build_payload(body_length=15)
    assert len(payload) == 33

    with pytest.raises(EncryptedDataError) as validate_excinfo:
        aead.validate_payload(payload)
    with pytest.raises(EncryptedDataError) as decrypt_excinfo:
        aead.decrypt_bytes(ZERO_KEY, payload, ZERO_AAD)

    assert_fixed_rejection(validate_excinfo)
    assert_fixed_rejection(decrypt_excinfo)
    assert spy.created == []


def test_payload_at_minimum_length_is_structurally_valid():
    payload = build_payload(body_length=16)
    assert len(payload) == 34

    assert aead.validate_payload(payload) is None


def test_payload_at_maximum_length_is_structurally_valid():
    payload = build_payload(body_length=65551)
    assert len(payload) == 65569

    assert aead.validate_payload(payload) is None


def test_payload_above_maximum_length_is_rejected(monkeypatch):
    spy = install_aesgcm_spy(monkeypatch)
    payload = build_payload(body_length=65552)
    assert len(payload) == 65570

    with pytest.raises(EncryptedDataError) as validate_excinfo:
        aead.validate_payload(payload)
    with pytest.raises(EncryptedDataError) as decrypt_excinfo:
        aead.decrypt_bytes(ZERO_KEY, payload, ZERO_AAD)

    assert_fixed_rejection(validate_excinfo)
    assert_fixed_rejection(decrypt_excinfo)
    assert spy.created == []


@pytest.mark.parametrize(
    ("label", "payload"),
    STRUCTURE_CASES,
    ids=get_case_labels(STRUCTURE_CASES),
)
def test_structural_rejection_happens_before_aes(monkeypatch, label, payload):
    spy = install_aesgcm_spy(monkeypatch)

    with pytest.raises(EncryptedDataError) as validate_excinfo:
        aead.validate_payload(payload)
    with pytest.raises(EncryptedDataError) as decrypt_excinfo:
        aead.decrypt_bytes(ZERO_KEY, payload, ZERO_AAD)

    assert_fixed_rejection(validate_excinfo)
    assert_fixed_rejection(decrypt_excinfo)
    assert spy.created == []


@pytest.mark.parametrize(
    "body_length",
    [16, 65551],
    ids=["minimum-34-bytes", "maximum-65569-bytes"],
)
def test_structurally_valid_payload_with_zero_tag_fails_authentication(body_length):
    payload = build_payload(body_length=body_length)

    with pytest.raises(EncryptedDataError) as excinfo:
        aead.decrypt_bytes(ZERO_KEY, payload, ZERO_AAD)

    assert_fixed_rejection(excinfo)


def test_validate_payload_accepts_well_formed_frame_with_garbage_tag(monkeypatch):
    spy = install_aesgcm_spy(monkeypatch)
    payload = GOLDEN_FRAME[:18] + bytes([0xAB]) * 28
    assert len(payload) == 46

    assert aead.validate_payload(payload) is None
    assert spy.created == []


# Authentication failures

@pytest.mark.parametrize(
    ("label", "offset"),
    TAMPER_CASES,
    ids=get_case_labels(TAMPER_CASES),
)
def test_flipped_bit_is_rejected(label, offset):
    tampered = bytearray(GOLDEN_FRAME)
    tampered[offset] ^= 0x01

    with pytest.raises(EncryptedDataError) as excinfo:
        aead.decrypt_bytes(ZERO_KEY, bytes(tampered), GOLDEN_AAD)

    assert_fixed_rejection(excinfo)


def test_truncated_tag_is_rejected():
    truncated = GOLDEN_FRAME[:-1]

    with pytest.raises(EncryptedDataError) as excinfo:
        aead.decrypt_bytes(ZERO_KEY, truncated, GOLDEN_AAD)

    assert_fixed_rejection(excinfo)


@pytest.mark.parametrize(
    "aad_index",
    [0, 60],
    ids=["first-byte", "last-byte"],
)
def test_changed_aad_byte_is_rejected(aad_index):
    changed_aad = bytearray(GOLDEN_AAD)
    changed_aad[aad_index] ^= 0x01

    with pytest.raises(EncryptedDataError) as excinfo:
        aead.decrypt_bytes(ZERO_KEY, GOLDEN_FRAME, bytes(changed_aad))

    assert_fixed_rejection(excinfo)


def test_wrong_key_is_rejected():
    with pytest.raises(EncryptedDataError) as excinfo:
        aead.decrypt_bytes(OTHER_KEY, GOLDEN_FRAME, GOLDEN_AAD)

    assert_fixed_rejection(excinfo)


# Exact argument types

@pytest.mark.parametrize(
    ("argument", "label", "value"),
    ENCRYPT_TYPE_CASES,
    ids=get_argument_ids(ENCRYPT_TYPE_CASES),
)
def test_encrypt_rejects_wrong_argument_type(monkeypatch, argument, label, value):
    spy = install_aesgcm_spy(monkeypatch)
    fake = install_fixed_nonce(monkeypatch, ZERO_NONCE)
    arguments = {
        "key": ZERO_KEY,
        "plaintext": GOLDEN_PLAINTEXT,
        "aad": GOLDEN_AAD,
    }
    arguments[argument] = value

    with pytest.raises(TypeError) as excinfo:
        aead.encrypt_bytes(arguments["key"], arguments["plaintext"], arguments["aad"])

    assert str(excinfo.value) == TYPE_MESSAGES[argument]
    assert spy.created == []
    assert fake.calls == []


@pytest.mark.parametrize(
    ("argument", "label", "value"),
    DECRYPT_TYPE_CASES,
    ids=get_argument_ids(DECRYPT_TYPE_CASES),
)
def test_decrypt_rejects_wrong_argument_type(monkeypatch, argument, label, value):
    spy = install_aesgcm_spy(monkeypatch)
    arguments = {
        "key": ZERO_KEY,
        "payload": GOLDEN_FRAME,
        "aad": GOLDEN_AAD,
    }
    arguments[argument] = value

    with pytest.raises(TypeError) as excinfo:
        aead.decrypt_bytes(arguments["key"], arguments["payload"], arguments["aad"])

    assert str(excinfo.value) == TYPE_MESSAGES[argument]
    assert spy.created == []


# Exact argument lengths

@pytest.mark.parametrize(
    "key_length",
    [0, 16, 24, 31, 33],
    ids=["length-0", "length-16", "length-24", "length-31", "length-33"],
)
def test_encrypt_rejects_invalid_key_length(monkeypatch, key_length):
    spy = install_aesgcm_spy(monkeypatch)
    fake = install_fixed_nonce(monkeypatch, ZERO_NONCE)

    with pytest.raises(ValueError) as excinfo:
        aead.encrypt_bytes(bytes(key_length), GOLDEN_PLAINTEXT, GOLDEN_AAD)

    assert str(excinfo.value) == KEY_LENGTH_MESSAGE
    assert spy.created == []
    assert fake.calls == []


@pytest.mark.parametrize(
    "key_length",
    [0, 16, 24, 31, 33],
    ids=["length-0", "length-16", "length-24", "length-31", "length-33"],
)
def test_decrypt_rejects_invalid_key_length(monkeypatch, key_length):
    spy = install_aesgcm_spy(monkeypatch)

    with pytest.raises(ValueError) as excinfo:
        aead.decrypt_bytes(bytes(key_length), GOLDEN_FRAME, GOLDEN_AAD)

    assert str(excinfo.value) == KEY_LENGTH_MESSAGE
    assert spy.created == []


@pytest.mark.parametrize(
    "aad_length",
    [0, 60, 62],
    ids=["length-0", "length-60", "length-62"],
)
def test_encrypt_rejects_invalid_aad_length(monkeypatch, aad_length):
    spy = install_aesgcm_spy(monkeypatch)
    fake = install_fixed_nonce(monkeypatch, ZERO_NONCE)

    with pytest.raises(ValueError) as excinfo:
        aead.encrypt_bytes(ZERO_KEY, GOLDEN_PLAINTEXT, bytes(aad_length))

    assert str(excinfo.value) == AAD_LENGTH_MESSAGE
    assert spy.created == []
    assert fake.calls == []


@pytest.mark.parametrize(
    "aad_length",
    [0, 60, 62],
    ids=["length-0", "length-60", "length-62"],
)
def test_decrypt_rejects_invalid_aad_length(monkeypatch, aad_length):
    spy = install_aesgcm_spy(monkeypatch)

    with pytest.raises(ValueError) as excinfo:
        aead.decrypt_bytes(ZERO_KEY, GOLDEN_FRAME, bytes(aad_length))

    assert str(excinfo.value) == AAD_LENGTH_MESSAGE
    assert spy.created == []


# Randomness and interface

@pytest.mark.parametrize(
    "error_class",
    [OSError, NotImplementedError],
    ids=["os-error", "not-implemented"],
)
def test_rng_failure_propagates_without_substitute_entropy(monkeypatch, error_class):
    error = error_class("simulated randomness failure")
    fake = FakeTokenBytes(error=error)
    monkeypatch.setattr(secrets, "token_bytes", fake)
    monkeypatch.setattr(os, "urandom", fail_if_called)
    monkeypatch.setattr(random, "getrandbits", fail_if_called)
    spy = install_aesgcm_spy(monkeypatch)

    with pytest.raises(error_class) as excinfo:
        aead.encrypt_bytes(ZERO_KEY, GOLDEN_PLAINTEXT, GOLDEN_AAD)

    assert excinfo.value is error
    assert fake.calls == [((12,), {})]
    assert spy.created == []


def test_two_encryptions_use_different_nonces():
    first = aead.encrypt_bytes(ROUND_TRIP_KEY, GOLDEN_PLAINTEXT, ROUND_TRIP_AAD)
    second = aead.encrypt_bytes(ROUND_TRIP_KEY, GOLDEN_PLAINTEXT, ROUND_TRIP_AAD)

    # One comparison cannot prove uniqueness. It only checks that the nonce is
    # not a constant.
    assert first[6:18] != second[6:18]


def test_encrypt_has_no_nonce_parameter():
    parameter_names = list(inspect.signature(aead.encrypt_bytes).parameters)

    assert parameter_names == ["key", "plaintext", "aad"]


# CAVP vectors checked directly against the library

def test_cavp_encrypt_nonempty_plaintext_and_aad():
    # gcmEncryptExtIV256.rsp, Count = 0, PTlen = 128, AADlen = 128.
    result = AESGCM(CAVP_ENC_NONEMPTY_KEY).encrypt(
        CAVP_ENC_NONEMPTY_IV,
        CAVP_ENC_NONEMPTY_PT,
        CAVP_ENC_NONEMPTY_AAD,
    )

    assert result == CAVP_ENC_NONEMPTY_CT + CAVP_ENC_NONEMPTY_TAG


def test_cavp_encrypt_empty_plaintext_and_empty_aad():
    # gcmEncryptExtIV256.rsp, Count = 0, PTlen = 0, AADlen = 0.
    result = AESGCM(CAVP_ENC_EMPTY_KEY).encrypt(CAVP_ENC_EMPTY_IV, b"", b"")

    assert result == CAVP_ENC_EMPTY_TAG


def test_cavp_decrypt_fail_case_is_rejected():
    # gcmDecrypt256.rsp, Count = 2, PTlen = 128, AADlen = 128, result FAIL.
    ciphertext_and_tag = CAVP_DEC_FAIL_CT + CAVP_DEC_FAIL_TAG

    with pytest.raises(InvalidTag):
        AESGCM(CAVP_DEC_FAIL_KEY).decrypt(
            CAVP_DEC_FAIL_IV,
            ciphertext_and_tag,
            CAVP_DEC_FAIL_AAD,
        )


# Leak checks

def test_error_messages_do_not_contain_canary_values():
    payload = aead.encrypt_bytes(CANARY_KEY, CANARY_PLAINTEXT, CANARY_AAD)

    with pytest.raises(EncryptedDataError) as wrong_key_excinfo:
        aead.decrypt_bytes(OTHER_KEY, payload, CANARY_AAD)
    assert_fixed_rejection(wrong_key_excinfo)
    assert_no_canary(wrong_key_excinfo)

    with pytest.raises(ValueError) as aad_length_excinfo:
        aead.decrypt_bytes(CANARY_KEY, payload, CANARY_AAD[:60])
    assert str(aad_length_excinfo.value) == AAD_LENGTH_MESSAGE
    assert_no_canary(aad_length_excinfo)

    with pytest.raises(ValueError) as key_length_excinfo:
        aead.encrypt_bytes(CANARY_KEY[:31], CANARY_PLAINTEXT, CANARY_AAD)
    assert str(key_length_excinfo.value) == KEY_LENGTH_MESSAGE
    assert_no_canary(key_length_excinfo)

    with pytest.raises(TypeError) as key_type_excinfo:
        aead.encrypt_bytes("canary-key-7f3a9c", CANARY_PLAINTEXT, CANARY_AAD)
    assert str(key_type_excinfo.value) == KEY_TYPE_MESSAGE
    assert_no_canary(key_type_excinfo)

    with pytest.raises(TypeError) as payload_type_excinfo:
        aead.decrypt_bytes(CANARY_KEY, "canary-plaintext-7f3a9c", CANARY_AAD)
    assert str(payload_type_excinfo.value) == PAYLOAD_TYPE_MESSAGE
    assert_no_canary(payload_type_excinfo)

    with pytest.raises(EncryptedDataError) as short_excinfo:
        aead.validate_payload(CANARY_PLAINTEXT)
    assert_fixed_rejection(short_excinfo)
    assert_no_canary(short_excinfo)


def test_nothing_is_logged_or_printed(caplog, capsys):
    caplog.set_level(logging.DEBUG)

    payload = aead.encrypt_bytes(CANARY_KEY, CANARY_PLAINTEXT, CANARY_AAD)
    aead.decrypt_bytes(CANARY_KEY, payload, CANARY_AAD)

    with pytest.raises(EncryptedDataError):
        aead.decrypt_bytes(OTHER_KEY, payload, CANARY_AAD)
    with pytest.raises(ValueError):
        aead.encrypt_bytes(CANARY_KEY[:31], CANARY_PLAINTEXT, CANARY_AAD)
    with pytest.raises(TypeError):
        aead.encrypt_bytes("canary-key-7f3a9c", CANARY_PLAINTEXT, CANARY_AAD)

    assert len(caplog.records) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
