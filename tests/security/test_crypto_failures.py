"""Adversarial failure tests for the CareLog encryption primitives (SEC-06).

These tests try to break the contracts of carelog.security.aead (SEC-04) and
carelog.security.aad (SEC-05). All keys, nonces, identifiers, plaintexts and
canary values are synthetic. Nonces are fixed where the exact bytes matter.
The tests do not touch the database or the network.

What this suite does NOT prove:

- Replay of valid older state. If a privileged writer restores an old payload
  together with its old key, DEK ID and expected revision, decryption succeeds.
  Detecting that needs transaction consistency, compare-and-swap and external
  audit evidence. Rollback of the whole database is outside the AAD design.
- Key reuse. The primitive cannot detect that a caller encrypts twice with one
  key. Some tests below do that on purpose with synthetic keys. The future
  production writer must create a new random data key for every encryption.
- Nonce uniqueness and randomness quality. A short sample cannot prove them,
  and a faulty random source that repeats values breaks AES-GCM security.
- Memory wiping. Python bytes cannot be erased reliably. Keys and plaintexts
  can remain in process memory, core dumps or swap.
- Traceback locals. Only tracebacks without local variables are checked. A
  debugger or error reporting tool that captures locals would see secrets.
- Timing and other side channels. Structural rejections are faster than
  authentication failures.
- Correctness of AES-GCM itself beyond the published vectors in test_aead.py.
- Production behavior that does not exist yet: provider adapters,
  KeyUnavailableError, HTTP error mapping, log allowlists and startup checks.
  The production profile integration tests remain mandatory release evidence.
"""

import ast
import base64
import json
import logging
import secrets
import subprocess
import sys
import traceback
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from carelog.security import aad
from carelog.security import aead
from carelog.security import dev_key_maintenance
from carelog.security import dev_key_provider
from carelog.security import dev_keyring
from carelog.security import envelope
from carelog.security import envelope_reseal
from carelog.security import envelope_verifier
from carelog.security import errors
from carelog.security import key_lifecycle
from carelog.security import key_maintenance
from carelog.security import key_management
from carelog.security import key_retirement
from carelog.security import key_rotation
from carelog.security import kms_key_provider
from carelog.security.errors import EncryptedDataError


PROJECT_ROOT = Path(__file__).resolve().parents[2]
PACKAGE_ROOT = PROJECT_ROOT / "carelog"
SECURITY_ROOT = PACKAGE_ROOT / "security"

REJECTED_MESSAGE = "encrypted data was rejected"
KEY_LENGTH_MESSAGE = "invalid key length"
AAD_LENGTH_MESSAGE = "invalid aad length"

# Positions in the payload, written out here independently of the module.
FORMAT_POSITION = 4
SUITE_POSITION = 5
NONCE_START = 6
CIPHERTEXT_START = 18
TAG_LENGTH = 16
MIN_FRAME_LENGTH = 34
MAX_FRAME_LENGTH = 65569

KEY_A = bytes(range(32))
KEY_B = bytes(range(100, 132))
NONCE_A = bytes(range(1, 13))
NONCE_B = bytes(range(201, 213))

SCOPE_A = bytes.fromhex("8a1f4c2e9b7d4e61a3c50f2d6b9e8471")
SCOPE_B = bytes.fromhex("3d7b9a105ce24f88b1a6c4d2e9f07358")
DEK_A = bytes.fromhex("c4e19f3a72b84d05968e1fa0d3b5c762")
DEK_B = bytes.fromhex("51f0a8d36c9e4b27af1d83e5920cb4a9")

# Two plaintexts of the same length, so that their frames can be spliced.
PLAINTEXT_A = b"synthetic note for record five.."
PLAINTEXT_B = b"another synthetic value, row six"

MAX_PLAINTEXT = (bytes(range(256)) * 256)[:65535]


# Context and frame helpers

def context(**overrides):
    # Default context: client street address, record 5, revision 6.
    values = {
        "scope_id": SCOPE_A,
        "purpose_id": 1,
        "resource_id": 2,
        "field_id": 1,
        "record_id": 5,
        "revision": 6,
        "dek_id": DEK_A,
    }
    for name in overrides:
        values[name] = overrides[name]
    return values


def build_aad(**overrides):
    return aad.build_field_aad(**context(**overrides))


class FixedRandom:
    """Replaces secrets.token_bytes with one fixed synthetic nonce."""

    def __init__(self, nonce):
        self.nonce = nonce

    def __call__(self, length):
        assert length == len(self.nonce)
        return self.nonce


def encrypt_with_nonce(key, plaintext, context_aad, nonce):
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(secrets, "token_bytes", FixedRandom(nonce))
        return aead.encrypt_bytes(key, plaintext, context_aad)


def make_frame_a():
    return encrypt_with_nonce(KEY_A, PLAINTEXT_A, build_aad(), NONCE_A)


def flip_bit(data, index, bit):
    changed = bytearray(data)
    changed[index] ^= 1 << bit
    return bytes(changed)


def replace_byte(data, index, value):
    changed = bytearray(data)
    changed[index] = value
    return bytes(changed)


# Error helpers

def assert_fixed_data_error(error):
    assert type(error) is EncryptedDataError
    assert str(error) == REJECTED_MESSAGE
    assert repr(error) == "EncryptedDataError('encrypted data was rejected')"
    assert error.args == (REJECTED_MESSAGE,)
    assert error.__cause__ is None
    assert error.__context__ is None
    assert vars(error) == {}


def catch_data_error(key, payload, context_aad):
    with pytest.raises(EncryptedDataError) as excinfo:
        aead.decrypt_bytes(key, payload, context_aad)
    return excinfo.value


def is_rejected(key, payload, context_aad):
    # Any other exception type is not caught and fails the test.
    try:
        aead.decrypt_bytes(key, payload, context_aad)
    except EncryptedDataError as error:
        assert_fixed_data_error(error)
        return True
    return False


# Backend doubles

class ForbiddenAESGCM:
    """Replaces aead.AESGCM where the library must never be reached."""

    def __init__(self):
        self.calls = 0

    def __call__(self, key):
        self.calls += 1
        raise AssertionError("AESGCM must not be used")


class ForbiddenRandom:
    """Replaces secrets.token_bytes where no entropy may be requested."""

    def __init__(self):
        self.calls = 0

    def __call__(self, length):
        self.calls += 1
        raise AssertionError("the random source must not be used")


class RecordingCipher:
    """Wraps a real AESGCM object and records its calls."""

    def __init__(self, recorder, cipher):
        self.recorder = recorder
        self.cipher = cipher

    def encrypt(self, nonce, data, associated_data):
        self.recorder.encrypt_calls.append((nonce, data, associated_data))
        return self.cipher.encrypt(nonce, data, associated_data)

    def decrypt(self, nonce, data, associated_data):
        self.recorder.decrypt_calls.append((nonce, data, associated_data))
        return self.cipher.decrypt(nonce, data, associated_data)


class RecordingAESGCM:
    """Replaces aead.AESGCM with the real cipher plus a call record."""

    def __init__(self):
        self.keys = []
        self.encrypt_calls = []
        self.decrypt_calls = []

    def __call__(self, key):
        self.keys.append(key)
        return RecordingCipher(self, AESGCM(key))


class BackendFailure(Exception):
    """An unexpected error type that the primitives do not know."""


class FailingConstructor:
    """An AESGCM replacement whose construction fails."""

    def __init__(self, error):
        self.error = error
        self.calls = 0

    def __call__(self, key):
        self.calls += 1
        raise self.error


class FailingCipher:
    """An AESGCM replacement whose operations fail."""

    def __init__(self, error):
        self.error = error
        self.calls = 0

    def __call__(self, key):
        return self

    def encrypt(self, nonce, data, associated_data):
        self.calls += 1
        raise self.error

    def decrypt(self, nonce, data, associated_data):
        self.calls += 1
        raise self.error


class FailingRandom:
    """A random source that fails."""

    def __init__(self, error):
        self.error = error
        self.calls = 0

    def __call__(self, length):
        self.calls += 1
        raise self.error


def forbid_backend(monkeypatch):
    spy = ForbiddenAESGCM()
    monkeypatch.setattr(aead, "AESGCM", spy)
    return spy


def record_backend(monkeypatch):
    recorder = RecordingAESGCM()
    monkeypatch.setattr(aead, "AESGCM", recorder)
    return recorder


# Successful use through the real AAD builder

@pytest.mark.parametrize(
    ("purpose_id", "resource_id", "field_id"),
    sorted(aad.APPROVED_FIELDS),
)
def test_every_approved_field_round_trips(purpose_id, resource_id, field_id):
    context_aad = build_aad(
        purpose_id=purpose_id, resource_id=resource_id, field_id=field_id
    )

    payload = aead.encrypt_bytes(KEY_A, PLAINTEXT_A, context_aad)

    assert aead.decrypt_bytes(KEY_A, payload, context_aad) == PLAINTEXT_A


@pytest.mark.parametrize(
    "plaintext",
    [b"", b"\x00", bytes(32), "Hoitokirjaus äöå €".encode("utf-8"), MAX_PLAINTEXT],
    ids=["empty", "one-zero-byte", "32-zero-bytes", "utf8", "maximum"],
)
def test_round_trip_with_rebuilt_context(plaintext):
    # The reader builds the AAD again from the same trusted values.
    payload = aead.encrypt_bytes(KEY_A, plaintext, build_aad())

    first = aead.decrypt_bytes(KEY_A, payload, build_aad())
    second = aead.decrypt_bytes(KEY_A, payload, build_aad())

    assert type(first) is bytes
    assert first == plaintext
    assert second == plaintext


def test_context_identifiers_and_key_are_not_stored_in_payload():
    context_aad = build_aad()

    payload = make_frame_a()

    assert len(payload) == MIN_FRAME_LENGTH + len(PLAINTEXT_A)
    assert context_aad not in payload
    assert SCOPE_A not in payload
    assert DEK_A not in payload
    assert KEY_A not in payload
    assert PLAINTEXT_A not in payload


# Wrong keys

def test_every_single_bit_change_of_the_key_is_rejected():
    payload = make_frame_a()
    accepted = []

    for index in range(len(KEY_A)):
        for bit in range(8):
            if not is_rejected(flip_bit(KEY_A, index, bit), payload, build_aad()):
                accepted.append((index, bit))

    assert accepted == []


@pytest.mark.parametrize(
    "wrong_key",
    [
        bytes(32),
        bytes([255]) * 32,
        KEY_B,
        KEY_A[::-1],
        KEY_A[16:] + KEY_A[:16],
        KEY_A[:16] + bytes(16),
    ],
    ids=["zeros", "ones", "other", "reversed", "halves-swapped", "half-zeroed"],
)
def test_related_wrong_key_is_rejected(wrong_key):
    payload = make_frame_a()

    assert_fixed_data_error(catch_data_error(wrong_key, payload, build_aad()))


def test_every_other_key_length_is_refused_before_any_work(monkeypatch):
    payload = make_frame_a()
    context_aad = build_aad()
    backend = forbid_backend(monkeypatch)
    random_source = ForbiddenRandom()
    monkeypatch.setattr(secrets, "token_bytes", random_source)
    long_material = KEY_A * 5

    for length in range(129):
        if length == 32:
            continue
        # Prefixes and extensions of the real key: no truncation or padding.
        wrong_key = long_material[:length]
        with pytest.raises(ValueError) as encrypt_excinfo:
            aead.encrypt_bytes(wrong_key, PLAINTEXT_A, context_aad)
        with pytest.raises(ValueError) as decrypt_excinfo:
            aead.decrypt_bytes(wrong_key, payload, context_aad)
        assert encrypt_excinfo.value.args == (KEY_LENGTH_MESSAGE,)
        assert decrypt_excinfo.value.args == (KEY_LENGTH_MESSAGE,)

    assert backend.calls == 0
    assert random_source.calls == 0


# Nonce generation and manipulation

def test_nonce_given_to_the_library_is_the_nonce_in_the_frame(monkeypatch):
    recorder = record_backend(monkeypatch)

    payload = aead.encrypt_bytes(KEY_A, PLAINTEXT_A, build_aad())

    assert len(recorder.encrypt_calls) == 1
    nonce, data, associated_data = recorder.encrypt_calls[0]
    assert len(nonce) == 12
    assert payload[NONCE_START:CIPHERTEXT_START] == nonce
    assert data == PLAINTEXT_A
    assert associated_data == build_aad()


def test_repeated_encryption_draws_a_new_nonce_each_time():
    # A sanity check against a constant nonce, not a proof of uniqueness.
    nonces = set()
    ciphertexts = set()

    for _ in range(200):
        payload = aead.encrypt_bytes(KEY_A, PLAINTEXT_A, build_aad())
        nonces.add(payload[NONCE_START:CIPHERTEXT_START])
        ciphertexts.add(payload[CIPHERTEXT_START:])
        assert aead.decrypt_bytes(KEY_A, payload, build_aad()) == PLAINTEXT_A

    assert len(nonces) == 200
    assert len(ciphertexts) == 200


@pytest.mark.parametrize(
    "new_nonce",
    [bytes(12), bytes([255]) * 12, NONCE_B, NONCE_A[::-1], NONCE_A[1:] + NONCE_A[:1]],
    ids=["zeros", "ones", "other", "reversed", "rotated"],
)
def test_replaced_nonce_is_rejected(new_nonce):
    payload = make_frame_a()
    changed = payload[:NONCE_START] + new_nonce + payload[CIPHERTEXT_START:]

    assert len(changed) == len(payload)
    assert_fixed_data_error(catch_data_error(KEY_A, changed, build_aad()))


# Frame manipulation

@pytest.mark.parametrize(
    "plaintext",
    [b"", PLAINTEXT_A],
    ids=["empty-plaintext", "32-byte-plaintext"],
)
def test_every_single_bit_flip_of_a_whole_frame_is_rejected(plaintext):
    payload = encrypt_with_nonce(KEY_A, plaintext, build_aad(), NONCE_A)
    accepted = []

    for index in range(len(payload)):
        for bit in range(8):
            if not is_rejected(KEY_A, flip_bit(payload, index, bit), build_aad()):
                accepted.append((index, bit))

    assert aead.decrypt_bytes(KEY_A, payload, build_aad()) == plaintext
    assert accepted == []


def test_every_other_value_of_the_last_tag_byte_is_rejected():
    payload = make_frame_a()
    last = len(payload) - 1
    accepted = []

    for value in range(256):
        if value == payload[last]:
            continue
        if not is_rejected(KEY_A, replace_byte(payload, last, value), build_aad()):
            accepted.append(value)

    assert accepted == []


def test_every_truncation_from_either_end_is_rejected():
    payload = make_frame_a()
    accepted = []

    for length in range(len(payload)):
        if not is_rejected(KEY_A, payload[:length], build_aad()):
            accepted.append(("prefix", length))
        if not is_rejected(KEY_A, payload[len(payload) - length:], build_aad()):
            accepted.append(("suffix", length))

    assert accepted == []


def test_inserting_or_deleting_one_byte_anywhere_is_rejected():
    payload = make_frame_a()
    accepted = []

    for position in range(len(payload) + 1):
        for value in [0, 255]:
            longer = payload[:position] + bytes([value]) + payload[position:]
            if not is_rejected(KEY_A, longer, build_aad()):
                accepted.append(("insert", position, value))

    for position in range(len(payload)):
        shorter = payload[:position] + payload[position + 1:]
        if not is_rejected(KEY_A, shorter, build_aad()):
            accepted.append(("delete", position))

    assert accepted == []


def test_appended_and_prepended_bytes_are_rejected():
    payload = make_frame_a()
    accepted = []

    for value in range(256):
        if not is_rejected(KEY_A, payload + bytes([value]), build_aad()):
            accepted.append(("append", value))
        if not is_rejected(KEY_A, bytes([value]) + payload, build_aad()):
            accepted.append(("prepend", value))

    for length in range(2, 49):
        if not is_rejected(KEY_A, payload + bytes(length), build_aad()):
            accepted.append(("append-zeros", length))

    if not is_rejected(KEY_A, payload + payload, build_aad()):
        accepted.append("doubled")
    if not is_rejected(KEY_A, payload + payload[-TAG_LENGTH:], build_aad()):
        accepted.append("tag-repeated")

    assert accepted == []


@pytest.mark.parametrize(
    "second_key",
    [KEY_A, KEY_B],
    ids=["same-key-and-context", "different-keys"],
)
def test_splicing_two_authentic_frames_at_any_position_is_rejected(second_key):
    # Reusing KEY_A is forbidden in production. It is done here to isolate the
    # tag check, which must also reject mixed parts under one key.
    first = make_frame_a()
    second = encrypt_with_nonce(second_key, PLAINTEXT_B, build_aad(), NONCE_B)
    assert len(first) == len(second)
    tested = 0
    accepted = []

    for cut in range(1, len(first)):
        for spliced in [first[:cut] + second[cut:], second[:cut] + first[cut:]]:
            # A splice inside the identical header gives an original frame.
            if spliced == first or spliced == second:
                continue
            tested += 1
            if not is_rejected(KEY_A, spliced, build_aad()):
                accepted.append(("key-a", cut))
            if not is_rejected(second_key, spliced, build_aad()):
                accepted.append(("second-key", cut))

    assert tested > 100
    assert accepted == []


def test_exchanging_whole_parts_between_frames_is_rejected():
    first = make_frame_a()
    second = encrypt_with_nonce(KEY_A, PLAINTEXT_B, build_aad(), NONCE_B)
    header = first[:NONCE_START]
    first_nonce = first[NONCE_START:CIPHERTEXT_START]
    second_nonce = second[NONCE_START:CIPHERTEXT_START]
    first_body = first[CIPHERTEXT_START:-TAG_LENGTH]
    second_body = second[CIPHERTEXT_START:-TAG_LENGTH]
    first_tag = first[-TAG_LENGTH:]
    second_tag = second[-TAG_LENGTH:]
    mixed_frames = [
        header + second_nonce + first_body + first_tag,
        header + first_nonce + second_body + first_tag,
        header + first_nonce + first_body + second_tag,
        header + second_nonce + second_body + first_tag,
        header + second_nonce + first_body + second_tag,
        header + first_nonce + second_body + second_tag,
        header + first_nonce + first_tag + first_body,
    ]

    for mixed in mixed_frames:
        assert_fixed_data_error(catch_data_error(KEY_A, mixed, build_aad()))


# Additional authenticated data

def test_every_single_bit_flip_of_the_aad_is_rejected():
    payload = make_frame_a()
    context_aad = build_aad()
    accepted = []

    for index in range(len(context_aad)):
        for bit in range(8):
            if not is_rejected(KEY_A, payload, flip_bit(context_aad, index, bit)):
                accepted.append((index, bit))

    assert accepted == []


@pytest.mark.parametrize(
    "wrong_aad",
    [
        bytes(61),
        bytes([255]) * 61,
        build_aad()[::-1],
        build_aad()[1:] + build_aad()[:1],
        build_aad()[:45] + DEK_B,
        build_aad()[:7] + DEK_A + build_aad()[23:45] + SCOPE_A,
    ],
    ids=["zeros", "ones", "reversed", "rotated", "other-tail", "ids-exchanged"],
)
def test_manipulated_aad_is_rejected(wrong_aad):
    payload = make_frame_a()

    assert len(wrong_aad) == 61
    assert_fixed_data_error(catch_data_error(KEY_A, payload, wrong_aad))


def test_aad_cannot_be_left_out():
    payload = make_frame_a()

    with pytest.raises(TypeError):
        aead.encrypt_bytes(KEY_A, PLAINTEXT_A)
    with pytest.raises(TypeError):
        aead.decrypt_bytes(KEY_A, payload)
    with pytest.raises(TypeError):
        aead.encrypt_bytes(KEY_A, PLAINTEXT_A, None)
    with pytest.raises(TypeError):
        aead.decrypt_bytes(KEY_A, payload, None)


def test_every_other_aad_length_is_refused_before_any_work(monkeypatch):
    payload = make_frame_a()
    long_material = build_aad() * 3
    backend = forbid_backend(monkeypatch)
    random_source = ForbiddenRandom()
    monkeypatch.setattr(secrets, "token_bytes", random_source)

    for length in range(123):
        if length == 61:
            continue
        wrong_aad = long_material[:length]
        with pytest.raises(ValueError) as encrypt_excinfo:
            aead.encrypt_bytes(KEY_A, PLAINTEXT_A, wrong_aad)
        with pytest.raises(ValueError) as decrypt_excinfo:
            aead.decrypt_bytes(KEY_A, payload, wrong_aad)
        assert encrypt_excinfo.value.args == (AAD_LENGTH_MESSAGE,)
        assert decrypt_excinfo.value.args == (AAD_LENGTH_MESSAGE,)

    assert backend.calls == 0
    assert random_source.calls == 0


# Swap attacks

# Each entry differs from "base" in the way an attacker could try to move data.
SWAP_CONTEXTS = [
    ("base", {}),
    ("other-record", {"record_id": 7}),
    ("record-above-32-bits", {"record_id": 2**32 + 5}),
    ("other-field", {"field_id": 2}),
    ("visit-resource", {"resource_id": 3}),
    ("expense-resource", {"resource_id": 4}),
    ("authenticator-seed", {"purpose_id": 2, "resource_id": 8}),
    ("older-revision", {"revision": 5}),
    ("newer-revision", {"revision": 7}),
    ("record-and-revision-exchanged", {"record_id": 6, "revision": 5}),
    ("other-deployment", {"scope_id": SCOPE_B}),
    ("other-dek-id", {"dek_id": DEK_B}),
    ("scope-and-dek-exchanged", {"scope_id": DEK_A, "dek_id": SCOPE_A}),
]


def assert_only_own_context_opens(context_aads):
    # One shared key is the worst case: only the AAD separates the values.
    payloads = []
    for index in range(len(context_aads)):
        nonce = bytes([index + 1]) * 12
        payloads.append(
            encrypt_with_nonce(KEY_A, PLAINTEXT_A, context_aads[index], nonce)
        )

    wrongly_accepted = []
    for payload_index in range(len(payloads)):
        for aad_index in range(len(context_aads)):
            payload = payloads[payload_index]
            context_aad = context_aads[aad_index]
            if payload_index == aad_index:
                assert aead.decrypt_bytes(KEY_A, payload, context_aad) == PLAINTEXT_A
            elif not is_rejected(KEY_A, payload, context_aad):
                wrongly_accepted.append((payload_index, aad_index))

    assert wrongly_accepted == []


def test_swaps_between_contexts_are_rejected_in_every_direction():
    context_aads = []
    for case in SWAP_CONTEXTS:
        context_aads.append(build_aad(**case[1]))

    assert len(set(context_aads)) == len(SWAP_CONTEXTS)
    assert_only_own_context_opens(context_aads)


def test_swaps_between_all_approved_fields_are_rejected():
    context_aads = []
    for field in sorted(aad.APPROVED_FIELDS):
        context_aads.append(
            build_aad(purpose_id=field[0], resource_id=field[1], field_id=field[2])
        )

    assert len(set(context_aads)) == len(aad.APPROVED_FIELDS)
    assert_only_own_context_opens(context_aads)


@pytest.mark.parametrize(
    ("name", "bit_count"),
    [("scope_id", 128), ("dek_id", 128), ("record_id", 63), ("revision", 63)],
    ids=["scope", "dek", "record", "revision"],
)
def test_every_single_bit_change_of_a_context_value_is_rejected(name, bit_count):
    payload = make_frame_a()
    original = context()[name]
    accepted = []

    for bit in range(bit_count):
        if type(original) is bytes:
            changed = flip_bit(original, bit // 8, bit % 8)
        else:
            changed = original ^ (1 << bit)
        overrides = {name: changed}
        if not is_rejected(KEY_A, payload, build_aad(**overrides)):
            accepted.append(bit)

    assert accepted == []


def test_moving_payload_key_and_dek_id_to_another_record_is_rejected():
    # The attacker moves the whole protected row content, including its key
    # material and DEK ID. The record ID comes from the authorized request.
    row_five = build_aad(record_id=5, dek_id=DEK_A)
    row_seven = build_aad(record_id=7, dek_id=DEK_B)
    payload_five = encrypt_with_nonce(KEY_A, PLAINTEXT_A, row_five, NONCE_A)
    payload_seven = encrypt_with_nonce(KEY_B, PLAINTEXT_B, row_seven, NONCE_B)

    moved_to_seven = build_aad(record_id=7, dek_id=DEK_A)
    moved_to_five = build_aad(record_id=5, dek_id=DEK_B)

    assert aead.decrypt_bytes(KEY_A, payload_five, row_five) == PLAINTEXT_A
    assert aead.decrypt_bytes(KEY_B, payload_seven, row_seven) == PLAINTEXT_B
    assert_fixed_data_error(catch_data_error(KEY_A, payload_five, moved_to_seven))
    assert_fixed_data_error(catch_data_error(KEY_B, payload_seven, moved_to_five))


# Unknown formats, no downgrade and no trial decryption

@pytest.mark.parametrize(
    "position",
    [FORMAT_POSITION, SUITE_POSITION],
    ids=["format", "suite"],
)
def test_every_unknown_version_byte_is_refused_without_the_library(
    monkeypatch, position
):
    payload = make_frame_a()
    context_aad = build_aad()
    backend = forbid_backend(monkeypatch)

    for value in range(256):
        if value == 1:
            continue
        changed = replace_byte(payload, position, value)
        with pytest.raises(EncryptedDataError) as validate_excinfo:
            aead.validate_payload(changed)
        assert_fixed_data_error(validate_excinfo.value)
        assert_fixed_data_error(catch_data_error(KEY_A, changed, context_aad))

    assert backend.calls == 0


@pytest.mark.parametrize(
    ("payload_format", "suite"),
    [(2, 1), (1, 2), (2, 2), (0, 0)],
    ids=["format-2", "suite-2", "both-2", "both-0"],
)
def test_authentic_data_labelled_with_unknown_version_is_refused(
    monkeypatch, payload_format, suite
):
    # Someone who holds the key builds a frame whose ciphertext and AAD are
    # consistent with an unknown version. It must still not be decrypted.
    context_aad = replace_byte(build_aad(), 5, payload_format)
    context_aad = replace_byte(context_aad, 6, suite)
    sealed = AESGCM(KEY_A).encrypt(NONCE_A, PLAINTEXT_A, context_aad)
    payload = b"CLAE" + bytes([payload_format, suite]) + NONCE_A + sealed
    backend = forbid_backend(monkeypatch)

    assert_fixed_data_error(catch_data_error(KEY_A, payload, context_aad))
    assert backend.calls == 0


def build_foreign_payloads():
    frame = make_frame_a()
    sealed = AESGCM(KEY_A).encrypt(NONCE_A, PLAINTEXT_A, build_aad())
    cases = []
    cases.append(("legacy-plaintext", b"Synthetic legacy note, never encrypted."))
    cases.append(("raw-without-header", NONCE_A + sealed))
    cases.append(("magic-only-removed", frame[4:]))
    cases.append(("hex-text", frame.hex().encode("ascii")))
    cases.append(("base64-text", base64.b64encode(frame)))
    cases.append(("byte-order-mark", b"\xef\xbb\xbf" + frame))
    cases.append(("aad-magic", b"CLAD" + frame[4:]))
    cases.append(("reversed-frame", frame[::-1]))
    wrapped = b'{"v": 1, "ct": "' + base64.b64encode(frame) + b'"}'
    cases.append(("json-wrapper", wrapped))
    return cases


FOREIGN_PAYLOADS = build_foreign_payloads()
FOREIGN_PAYLOAD_IDS = []
for foreign_case in FOREIGN_PAYLOADS:
    FOREIGN_PAYLOAD_IDS.append(foreign_case[0])


@pytest.mark.parametrize(
    ("label", "payload"),
    FOREIGN_PAYLOADS,
    ids=FOREIGN_PAYLOAD_IDS,
)
def test_foreign_data_is_refused_without_fallback(monkeypatch, label, payload):
    context_aad = build_aad()
    backend = forbid_backend(monkeypatch)

    assert_fixed_data_error(catch_data_error(KEY_A, payload, context_aad))
    assert backend.calls == 0


@pytest.mark.parametrize(
    "position",
    [NONCE_START, CIPHERTEXT_START, MIN_FRAME_LENGTH + len(PLAINTEXT_A) - 1],
    ids=["nonce", "ciphertext", "tag"],
)
def test_failed_authentication_makes_exactly_one_attempt(monkeypatch, position):
    context_aad = build_aad()
    changed = flip_bit(make_frame_a(), position, 0)
    recorder = record_backend(monkeypatch)

    assert_fixed_data_error(catch_data_error(KEY_A, changed, context_aad))

    # One key, one attempt, and exactly the received bytes: no second try with
    # another format, key, nonce position or AAD.
    assert recorder.keys == [KEY_A]
    assert recorder.encrypt_calls == []
    assert recorder.decrypt_calls == [
        (changed[NONCE_START:CIPHERTEXT_START], changed[CIPHERTEXT_START:], context_aad)
    ]


# Order of checks

@pytest.mark.parametrize(
    "length",
    [0, 1, MIN_FRAME_LENGTH - 1, MAX_FRAME_LENGTH + 1, 4 * 1024 * 1024],
    ids=["empty", "one-byte", "below-minimum", "above-maximum", "four-mebibytes"],
)
def test_bad_size_with_valid_header_is_refused_without_the_library(
    monkeypatch, length
):
    header = b"CLAE\x01\x01"
    payload = (header + bytes(length))[:length]
    context_aad = build_aad()
    backend = forbid_backend(monkeypatch)

    assert len(payload) == length
    assert_fixed_data_error(catch_data_error(KEY_A, payload, context_aad))
    assert backend.calls == 0


def test_preflight_uses_neither_library_nor_random_source(monkeypatch):
    payload = make_frame_a()
    backend = forbid_backend(monkeypatch)
    random_source = ForbiddenRandom()
    monkeypatch.setattr(secrets, "token_bytes", random_source)

    assert aead.validate_payload(payload) is None

    assert backend.calls == 0
    assert random_source.calls == 0


def test_caller_errors_are_reported_before_the_payload_is_judged(monkeypatch):
    context_aad = build_aad()
    backend = forbid_backend(monkeypatch)

    with pytest.raises(ValueError) as key_excinfo:
        aead.decrypt_bytes(bytes(31), b"not a frame", context_aad)
    with pytest.raises(ValueError) as aad_excinfo:
        aead.decrypt_bytes(KEY_A, b"not a frame", bytes(60))

    assert key_excinfo.value.args == (KEY_LENGTH_MESSAGE,)
    assert aad_excinfo.value.args == (AAD_LENGTH_MESSAGE,)
    assert backend.calls == 0


# One error for every equal-size tamper path

def describe_error(error):
    return (
        type(error),
        str(error),
        repr(error),
        error.args,
        error.__cause__,
        error.__context__,
        vars(error),
    )


def test_equal_size_tamper_paths_give_the_identical_error():
    payload = make_frame_a()
    good_aad = build_aad()
    attempts = [
        ("magic", KEY_A, flip_bit(payload, 0, 0), good_aad),
        ("format", KEY_A, flip_bit(payload, FORMAT_POSITION, 1), good_aad),
        ("suite", KEY_A, flip_bit(payload, SUITE_POSITION, 1), good_aad),
        ("nonce", KEY_A, flip_bit(payload, NONCE_START, 0), good_aad),
        ("ciphertext", KEY_A, flip_bit(payload, CIPHERTEXT_START, 0), good_aad),
        ("tag", KEY_A, flip_bit(payload, len(payload) - 1, 7), good_aad),
        ("key", KEY_B, payload, good_aad),
        ("record", KEY_A, payload, build_aad(record_id=7)),
        ("revision", KEY_A, payload, build_aad(revision=7)),
        ("deployment", KEY_A, payload, build_aad(scope_id=SCOPE_B)),
        ("dek", KEY_A, payload, build_aad(dek_id=DEK_B)),
    ]
    expected = describe_error(catch_data_error(KEY_B, payload, good_aad))

    for label, key, changed, context_aad in attempts:
        assert len(changed) == len(payload)
        actual = describe_error(catch_data_error(key, changed, context_aad))
        assert actual == expected, label


def test_data_rejection_is_separate_from_caller_and_library_errors():
    # A handler for caller mistakes must not swallow a rejected ciphertext.
    assert issubclass(errors.EncryptedDataError, Exception)
    assert not issubclass(errors.EncryptedDataError, ValueError)
    assert not issubclass(errors.EncryptedDataError, TypeError)
    assert not issubclass(errors.EncryptedDataError, InvalidTag)


# Sensitive canaries

KEY_MARKER = "kcanary-5d1e8b"
PLAINTEXT_MARKER = "pcanary-5d1e8b"
AAD_MARKER = "acanary-5d1e8b"
PAYLOAD_MARKER = "fcanary-5d1e8b"
IDENTIFIER_MARKER = "icanary-5d1e8b"

CANARY_KEY = KEY_MARKER.encode("ascii").ljust(32, b"k")
CANARY_PLAINTEXT = PLAINTEXT_MARKER.encode("ascii").ljust(40, b"p")
CANARY_AAD = AAD_MARKER.encode("ascii").ljust(61, b"a")
CANARY_PAYLOAD = (
    b"CLAE\x01\x01" + NONCE_A + PAYLOAD_MARKER.encode("ascii") + bytes(TAG_LENGTH)
)
# 14 bytes, so it has a wrong length for a scope id or DEK id.
CANARY_IDENTIFIER = IDENTIFIER_MARKER.encode("ascii")


def build_forbidden_texts():
    texts = []
    for marker in [
        KEY_MARKER,
        PLAINTEXT_MARKER,
        AAD_MARKER,
        PAYLOAD_MARKER,
        IDENTIFIER_MARKER,
    ]:
        texts.append(marker)
        texts.append(marker.encode("ascii").hex())
    for value in [CANARY_KEY, CANARY_PLAINTEXT, CANARY_AAD, CANARY_PAYLOAD]:
        texts.append(value.hex())
        texts.append(base64.b64encode(value).decode("ascii"))
    return texts


def render_error(error):
    parts = [str(error), repr(error), repr(error.args)]
    parts.append(repr(error.__cause__))
    parts.append(repr(error.__context__))
    parts.append(repr(getattr(error, "__notes__", None)))
    parts.append(repr(vars(error)))
    # The formatted traceback includes the exception chain, but no locals.
    parts.append("".join(traceback.format_exception(error)))
    return "\n".join(parts)


def find_leaks(text):
    leaks = []
    for forbidden in build_forbidden_texts():
        if forbidden in text:
            leaks.append(forbidden)
    return leaks


def decrypt_with_wrong_key():
    sealed = aead.encrypt_bytes(CANARY_KEY, CANARY_PLAINTEXT, CANARY_AAD)
    aead.decrypt_bytes(KEY_B, sealed, CANARY_AAD)


def decrypt_with_wrong_aad():
    sealed = aead.encrypt_bytes(CANARY_KEY, CANARY_PLAINTEXT, CANARY_AAD)
    aead.decrypt_bytes(CANARY_KEY, sealed, flip_bit(CANARY_AAD, 60, 0))


def decrypt_unauthentic_payload():
    aead.decrypt_bytes(CANARY_KEY, CANARY_PAYLOAD, CANARY_AAD)


def decrypt_unknown_suite():
    changed = replace_byte(CANARY_PAYLOAD, SUITE_POSITION, 9)
    aead.decrypt_bytes(CANARY_KEY, changed, CANARY_AAD)


def validate_text_payload():
    aead.validate_payload(CANARY_PAYLOAD.decode("latin-1"))


def encrypt_with_short_key():
    aead.encrypt_bytes(CANARY_KEY[:31], CANARY_PLAINTEXT, CANARY_AAD)


def encrypt_with_mutable_key():
    aead.encrypt_bytes(bytearray(CANARY_KEY), CANARY_PLAINTEXT, CANARY_AAD)


def encrypt_too_long_plaintext():
    too_long = (CANARY_PLAINTEXT * 2000)[:65536]
    aead.encrypt_bytes(CANARY_KEY, too_long, CANARY_AAD)


def encrypt_text_plaintext():
    aead.encrypt_bytes(CANARY_KEY, CANARY_PLAINTEXT.decode("ascii"), CANARY_AAD)


def encrypt_with_long_aad():
    aead.encrypt_bytes(CANARY_KEY, CANARY_PLAINTEXT, CANARY_AAD + b"a")


def build_with_short_scope():
    build_aad(scope_id=CANARY_IDENTIFIER)


def build_with_text_dek():
    build_aad(dek_id=IDENTIFIER_MARKER)


def build_with_text_record():
    build_aad(record_id=IDENTIFIER_MARKER)


CANARY_FAILURES = [
    ("wrong-key", decrypt_with_wrong_key, EncryptedDataError),
    ("wrong-aad", decrypt_with_wrong_aad, EncryptedDataError),
    ("unauthentic-payload", decrypt_unauthentic_payload, EncryptedDataError),
    ("unknown-suite", decrypt_unknown_suite, EncryptedDataError),
    ("text-payload", validate_text_payload, TypeError),
    ("short-key", encrypt_with_short_key, ValueError),
    ("mutable-key", encrypt_with_mutable_key, TypeError),
    ("long-plaintext", encrypt_too_long_plaintext, ValueError),
    ("text-plaintext", encrypt_text_plaintext, TypeError),
    ("long-aad", encrypt_with_long_aad, ValueError),
    ("short-scope", build_with_short_scope, ValueError),
    ("text-dek", build_with_text_dek, TypeError),
    ("text-record", build_with_text_record, TypeError),
]
CANARY_FAILURE_IDS = []
for canary_case in CANARY_FAILURES:
    CANARY_FAILURE_IDS.append(canary_case[0])


def test_canary_detector_finds_a_planted_leak():
    # Without this check a broken detector would make the next tests useless.
    planted = ValueError("leaked " + CANARY_KEY.hex())

    assert find_leaks(render_error(planted)) != []
    assert find_leaks(repr(CANARY_PLAINTEXT)) != []


@pytest.mark.parametrize(
    ("label", "action", "error_type"),
    CANARY_FAILURES,
    ids=CANARY_FAILURE_IDS,
)
def test_failure_reveals_no_sensitive_value(
    caplog, capfd, label, action, error_type
):
    caplog.set_level(logging.DEBUG)

    with pytest.raises(error_type) as excinfo:
        action()

    error = excinfo.value
    assert type(error) is error_type
    assert error.__cause__ is None
    assert error.__context__ is None
    assert find_leaks(render_error(error)) == []
    captured = capfd.readouterr()
    assert captured.out == ""
    assert captured.err == ""
    assert caplog.records == []


def test_successful_operations_write_nothing(caplog, capfd):
    caplog.set_level(logging.DEBUG)

    sealed = aead.encrypt_bytes(CANARY_KEY, CANARY_PLAINTEXT, CANARY_AAD)
    aead.validate_payload(sealed)
    aead.decrypt_bytes(CANARY_KEY, sealed, CANARY_AAD)
    build_aad()

    captured = capfd.readouterr()
    assert captured.out == ""
    assert captured.err == ""
    assert caplog.records == []


# Backend failures

BACKEND_ERROR_TYPES = [
    RuntimeError,
    ValueError,
    TypeError,
    OSError,
    MemoryError,
    OverflowError,
    UnsupportedAlgorithm,
    BackendFailure,
]
BACKEND_ERROR_IDS = [
    "runtime-error",
    "value-error",
    "type-error",
    "os-error",
    "memory-error",
    "overflow-error",
    "unsupported-algorithm",
    "unknown-error",
]


def assert_passed_on_unchanged(excinfo, error):
    assert excinfo.value is error
    assert error.__cause__ is None
    assert error.__context__ is None
    assert find_leaks(render_error(error)) == []


@pytest.mark.parametrize("error_type", BACKEND_ERROR_TYPES, ids=BACKEND_ERROR_IDS)
@pytest.mark.parametrize(
    "failing_backend",
    [FailingConstructor, FailingCipher],
    ids=["construction", "operation"],
)
def test_encryption_backend_failure_is_passed_on(
    monkeypatch, failing_backend, error_type
):
    error = error_type("synthetic backend failure")
    backend = failing_backend(error)
    monkeypatch.setattr(aead, "AESGCM", backend)
    result = None

    with pytest.raises(error_type) as excinfo:
        result = aead.encrypt_bytes(CANARY_KEY, CANARY_PLAINTEXT, CANARY_AAD)

    # No payload and no plaintext fallback, and no retry.
    assert result is None
    assert backend.calls == 1
    assert_passed_on_unchanged(excinfo, error)


@pytest.mark.parametrize("error_type", BACKEND_ERROR_TYPES, ids=BACKEND_ERROR_IDS)
@pytest.mark.parametrize(
    "failing_backend",
    [FailingConstructor, FailingCipher],
    ids=["construction", "operation"],
)
def test_decryption_backend_failure_is_not_a_data_rejection_or_success(
    monkeypatch, failing_backend, error_type
):
    error = error_type("synthetic backend failure")
    backend = failing_backend(error)
    monkeypatch.setattr(aead, "AESGCM", backend)
    result = None

    with pytest.raises(error_type) as excinfo:
        result = aead.decrypt_bytes(CANARY_KEY, CANARY_PAYLOAD, CANARY_AAD)

    assert result is None
    assert backend.calls == 1
    assert_passed_on_unchanged(excinfo, error)


@pytest.mark.parametrize(
    "error_type",
    [OSError, NotImplementedError, RuntimeError, BackendFailure],
    ids=["os-error", "not-implemented", "runtime-error", "unknown-error"],
)
def test_random_source_failure_stops_encryption(monkeypatch, error_type):
    error = error_type("synthetic random source failure")
    random_source = FailingRandom(error)
    monkeypatch.setattr(secrets, "token_bytes", random_source)
    backend = forbid_backend(monkeypatch)
    result = None

    with pytest.raises(error_type) as excinfo:
        result = aead.encrypt_bytes(CANARY_KEY, CANARY_PLAINTEXT, CANARY_AAD)

    assert result is None
    assert random_source.calls == 1
    assert backend.calls == 0
    assert_passed_on_unchanged(excinfo, error)


def test_operations_work_again_after_a_backend_failure(monkeypatch):
    payload = make_frame_a()
    with monkeypatch.context() as patch:
        patch.setattr(aead, "AESGCM", FailingCipher(BackendFailure("synthetic")))
        with pytest.raises(BackendFailure):
            aead.decrypt_bytes(KEY_A, payload, build_aad())

    assert aead.decrypt_bytes(KEY_A, payload, build_aad()) == PLAINTEXT_A


# No activation: no consumers, no watched I/O or application import at import
# time, and no key cache

def is_security_name(name):
    if name == "carelog.security":
        return True
    return name.startswith("carelog.security.")


def find_security_imports(source, package_parts):
    """Return references to carelog.security made with common import forms.

    This guards against mistakes. It is not proof against a deliberate bypass,
    for example an import name that is built at run time.
    """
    found = []
    for node in ast.walk(ast.parse(source)):
        names = []
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.append(alias.name)
        if isinstance(node, ast.ImportFrom):
            parts = []
            if node.level > 0:
                parts = package_parts[:len(package_parts) - node.level + 1]
            if node.module is not None:
                parts = parts + node.module.split(".")
            for alias in node.names:
                names.append(".".join(parts + [alias.name]))
        # Text such as the argument of importlib.import_module().
        if isinstance(node, ast.Constant) and type(node.value) is str:
            if "carelog.security" in node.value:
                names.append("carelog.security")
        for name in names:
            if is_security_name(name):
                found.append(name)
    return found


@pytest.mark.parametrize(
    "source",
    [
        "import carelog.security",
        "import carelog.security.aead as primitive",
        "from carelog import security",
        "from carelog.security import aead",
        "from carelog.security.aad import build_field_aad",
        "from .. import security",
        "from ..security import aead",
        "importlib.import_module('carelog.security.aead')",
        "def load():\n    from carelog.security import aead\n",
    ],
    ids=[
        "import-package",
        "import-module-as",
        "from-carelog",
        "from-security",
        "from-aad",
        "relative-package",
        "relative-module",
        "dynamic",
        "inside-function",
    ],
)
def test_import_detector_finds_each_import_form(source):
    assert find_security_imports(source, ["carelog", "api"]) != []


@pytest.mark.parametrize(
    "layer",
    ["api", "services", "database"],
    ids=["api", "services", "database"],
)
def test_application_layer_does_not_use_the_primitives(layer):
    paths = sorted((PACKAGE_ROOT / layer).rglob("*.py"))
    violations = []

    for path in paths:
        package_parts = list(path.relative_to(PROJECT_ROOT).parent.parts)
        source = path.read_text(encoding="utf-8")
        for name in find_security_imports(source, package_parts):
            violations.append((str(path.relative_to(PROJECT_ROOT)), name))

    assert len(paths) > 0
    assert violations == []


# The only reviewed use of the security package from outside it (SEC-07S): the
# production startup gate must call the provider approval check. No primitive,
# provider or key object may be imported this way.
APPROVED_SECURITY_BOUNDARY = [
    (
        "carelog/config/startup.py",
        "carelog.security.key_management.require_production_provider",
    ),
]


def find_outside_security_imports():
    """Return every carelog.security reference made outside that package."""
    found = []
    for path in sorted(PACKAGE_ROOT.rglob("*.py")):
        if SECURITY_ROOT in path.parents:
            continue
        package_parts = list(path.relative_to(PROJECT_ROOT).parent.parts)
        source = path.read_text(encoding="utf-8")
        for name in find_security_imports(source, package_parts):
            found.append((str(path.relative_to(PROJECT_ROOT)), name))
    return found


def test_no_module_outside_the_security_package_uses_the_primitives():
    violations = []

    for reference in find_outside_security_imports():
        if reference not in APPROVED_SECURITY_BOUNDARY:
            violations.append(reference)

    assert violations == []


def test_startup_gate_uses_the_approved_security_boundary():
    references = find_outside_security_imports()

    for approved in APPROVED_SECURITY_BOUNDARY:
        assert approved in references


def test_security_modules_have_no_broad_exception_handlers():
    paths = sorted(SECURITY_ROOT.rglob("*.py"))
    violations = []

    for path in paths:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.ExceptHandler):
                continue
            if node.type is None:
                violations.append((path.name, node.lineno))
                continue
            for part in ast.walk(node.type):
                if isinstance(part, ast.Name):
                    if part.id in ["Exception", "BaseException"]:
                        violations.append((path.name, node.lineno))

    assert len(paths) > 0
    assert violations == []


# Runs in a new interpreter, because the modules are already imported here.
# The dependencies are imported first, so that only the CareLog imports are
# watched. Reading Python source and bytecode files is the import itself.
IMPORT_PROBE = """
import json
import os
import secrets
import struct
import sys

import collections.abc
import dataclasses
import hmac
import typing

import cryptography.exceptions
import cryptography.hazmat.primitives.ciphers.aead


def forbidden(*args, **kwargs):
    raise RuntimeError("not allowed at import time")


secrets.token_bytes = forbidden
os.urandom = forbidden
cryptography.hazmat.primitives.ciphers.aead.AESGCM = forbidden

events = []
watched = ["socket.", "subprocess.", "os.system", "os.exec", "os.posix_spawn",
           "os.fork", "os.putenv", "os.mkdir", "os.remove", "os.rename",
           "sqlite3.", "urllib.", "http.client."]


def record(event, args):
    if event == "open":
        path = str(args[0])
        mode = str(args[1])
        writes = "w" in mode or "a" in mode or "+" in mode
        is_code = path.endswith(".py") or path.endswith(".pyc")
        if writes or not is_code:
            events.append(event + " " + path)
        return
    for prefix in watched:
        if event.startswith(prefix):
            events.append(event)


sys.addaudithook(record)

import carelog.security.aad
import carelog.security.aead
import carelog.security.errors
import carelog.security.key_management
import carelog.security.dev_key_provider
import carelog.security.key_maintenance
import carelog.security.dev_keyring
import carelog.security.dev_key_maintenance
import carelog.security.key_registry
import carelog.security.key_maintenance_policy
import carelog.security.envelope
import carelog.security.key_lifecycle
import carelog.security.kms_key_provider
import carelog.security.key_rotation
import carelog.security.envelope_reseal
import carelog.security.envelope_verifier
import carelog.security.key_retirement

import_events = list(events)

# Control: the hook must notice an ordinary file access.
open(os.devnull, "rb").close()

loaded = []
for name in sys.modules:
    for prefix in ["carelog.api", "carelog.services", "carelog.database",
                   "fastapi", "psycopg"]:
        if name == prefix or name.startswith(prefix + "."):
            loaded.append(name)

print(json.dumps({
    "import_events": import_events,
    "control_seen": len(events) > len(import_events),
    "loaded": loaded,
}))
"""


def test_importing_the_primitives_does_no_io_and_loads_no_application():
    completed = subprocess.run(
        [sys.executable, "-B", "-c", IMPORT_PROBE],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stderr == ""
    report = json.loads(completed.stdout)
    assert report["control_seen"] is True
    assert report["import_events"] == []
    assert report["loaded"] == []


def snapshot_module(module):
    snapshot = {}
    for name, value in vars(module).items():
        snapshot[name] = id(value)
    return snapshot


def test_use_leaves_no_new_module_state():
    before_aead = snapshot_module(aead)
    before_aad = snapshot_module(aad)
    before_key_management = snapshot_module(key_management)
    before_key_maintenance = snapshot_module(key_maintenance)
    before_dev_keyring = snapshot_module(dev_keyring)
    before_dev_key_provider = snapshot_module(dev_key_provider)
    before_dev_key_maintenance = snapshot_module(dev_key_maintenance)

    payload = aead.encrypt_bytes(KEY_A, PLAINTEXT_A, build_aad())
    aead.decrypt_bytes(KEY_A, payload, build_aad())
    assert is_rejected(KEY_B, payload, build_aad())

    state_key = dev_keyring.DevKey(
        key_purpose=key_management.KEY_PURPOSE_BUSINESS_FIELD,
        kek_id="state-kek",
        kek_version=1,
        key_bytes=KEY_A,
    )
    keyring = dev_keyring.DevKeyring(environment="test", keys=(state_key,))
    runtime = dev_key_provider.DevKeyProvider(keyring=keyring)
    maintenance = dev_key_maintenance.DevMaintenanceKeyProvider(keyring=keyring)
    context = key_management.KeyContext(
        scope_id=bytes(range(1, 17)),
        key_purpose=key_management.KEY_PURPOSE_BUSINESS_FIELD,
    )
    generated = key_management.create_checked_data_key(runtime, context=context)
    key_management.unwrap_checked_data_key(runtime, generated.wrapped, context=context)
    key_maintenance.rewrap_checked_data_key(maintenance, generated.wrapped, context=context)

    assert snapshot_module(aead) == before_aead
    assert snapshot_module(aad) == before_aad
    assert snapshot_module(key_management) == before_key_management
    assert snapshot_module(key_maintenance) == before_key_maintenance
    assert snapshot_module(dev_keyring) == before_dev_keyring
    assert snapshot_module(dev_key_provider) == before_dev_key_provider
    assert snapshot_module(dev_key_maintenance) == before_dev_key_maintenance


@pytest.mark.parametrize(
    ("module", "expected_bytes_names"),
    [
        (aead, ["PAYLOAD_MAGIC"]),
        (aad, ["AAD_MAGIC"]),
        (errors, []),
        (key_management, []),
        (key_maintenance, []),
        (dev_keyring, []),
        (dev_key_provider, []),
        (dev_key_maintenance, []),
        (envelope, []),
        (key_lifecycle, []),
        (kms_key_provider, []),
        (key_rotation, []),
        (envelope_reseal, []),
        (envelope_verifier, []),
        (key_retirement, []),
    ],
    ids=[
        "aead",
        "aad",
        "errors",
        "key-management",
        "key-maintenance",
        "dev-keyring",
        "dev-key-provider",
        "dev-key-maintenance",
        "envelope",
        "key-lifecycle",
        "kms-key-provider",
        "key-rotation",
        "envelope-reseal",
        "envelope-verifier",
        "key-retirement",
    ],
)
def test_module_holds_no_key_material_or_cache(module, expected_bytes_names):
    bytes_names = []
    mutable_names = []
    cached_names = []

    for name, value in vars(module).items():
        if name.startswith("__"):
            continue
        if isinstance(value, bytes):
            bytes_names.append(name)
        if isinstance(value, (list, dict, set, bytearray)):
            mutable_names.append(name)
        if hasattr(value, "cache_info"):
            cached_names.append(name)

    assert bytes_names == expected_bytes_names
    assert mutable_names == []
    assert cached_names == []


def test_cipher_object_is_created_anew_for_every_call(monkeypatch):
    recorder = record_backend(monkeypatch)

    for _ in range(3):
        payload = aead.encrypt_bytes(KEY_A, PLAINTEXT_A, build_aad())
        aead.decrypt_bytes(KEY_A, payload, build_aad())

    assert recorder.keys == [KEY_A, KEY_A, KEY_A, KEY_A, KEY_A, KEY_A]
