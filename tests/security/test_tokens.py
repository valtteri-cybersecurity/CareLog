"""Tests for carelog.security.tokens (SEC-03).

All values are synthetic. The tests do not touch the database.
"""

import ast
import base64
import binascii
import hashlib
import hmac
import inspect
import logging
import os
import random
import secrets
import sys

import pytest

from carelog.security import tokens


TOKEN_ALPHABET = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
    "0123456789"
    "-_"
)
PURPOSES = ("session", "activation", "password-reset")
ZERO_TOKEN = "A" * 43
CANARY = "canary-secret-7f3a9c"

# Fixed high-entropy input for the token and digest tests.
HIGH_ENTROPY_BYTES = bytes.fromhex(
    "3a7f19c05b2e8d64f1a9c3e7085b2d4f6e1a9c3b7d5f0e2a8c4b6d1f3e5a7c9b"
)

# Unpadded base64url text of HIGH_ENTROPY_BYTES.
HIGH_ENTROPY_TOKEN = "On8ZwFsujWTxqcPnCFstT24anDt9Xw4qjEttHz5afJs"

# Literal digests of HIGH_ENTROPY_TOKEN, computed independently with hashlib
# and the OpenSSL CLI.
HIGH_ENTROPY_DIGESTS = (
    ("session", "286dc3b6cd0b8ed0576f0141694a4b98382a12214ca6b6a0b972386693ef51e4"),
    ("activation", "d23ade114f82f706dc26e39a8285506f347dd6bde3c476189b92168225af65be"),
    ("password-reset", "01aeb759a9bee71e16ae2ec83bcbe83c876f36f33927fad6c198c78324fdaabc"),
)

# Literal expectations from docs/security/cryptographic-testing-strategy.md.
GOLDEN_ZERO_DIGESTS = (
    ("session", "c3fa308a9c6a397618d583ac6b0c389ca603e22373434f7d31d34f7bf9a7b06f"),
    ("activation", "e38ee96dca17d3a785a2efe89ebe84e006b65469857972e56c456b315ac62310"),
    ("password-reset", "123e6911f2156e6c9474109eb9454ee983a7b8c68b26584b6089651434fe8c89"),
)

# Expected token text for fixed byte inputs, including '-' and '_'.
ENCODING_VECTORS = (
    (bytes(32), "A" * 43),
    (b"\xff" * 32, "_" * 42 + "8"),
    (b"\xfb\xef\xbe" * 10 + b"\xfb\xef", "-" * 42 + "8"),
    (b"\xff" * 15 + b"\xfb\xef\xbe" * 5 + bytes(2), "_" * 20 + "-" * 20 + "AAA"),
    (b"\x01\x01\x01" * 10 + b"\x01\x01", "AQEB" * 10 + "AQE"),
)

# Fixed messages of the module. They must not contain any input.
TOKEN_TYPE_MESSAGE = "token must be a str"
PURPOSE_TYPE_MESSAGE = "purpose must be a str"
INVALID_TOKEN_MESSAGE = "invalid token"
INVALID_PURPOSE_MESSAGE = "invalid token purpose"


class TokenText(str):
    """A str subclass, which must be rejected as a token."""


class PurposeText(str):
    """A str subclass, which must be rejected as a purpose."""


class FakeRandomBytes:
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


class FakeBase64Decode:
    """Replaces base64.b64decode and records every call."""

    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error
        self.calls = []

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if self.error is not None:
            raise self.error
        return self.result


def fail_if_called(*args, **kwargs):
    raise AssertionError("an unexpected entropy source was used")


def is_token_alphabet_text(text):
    for character in text:
        if character not in TOKEN_ALPHABET:
            return False
    return True


def encode_urlsafe_unpadded(raw_bytes):
    # Independent reference: stdlib encoder, not the CareLog helper.
    return base64.urlsafe_b64encode(raw_bytes).rstrip(b"=").decode("ascii")


def expected_digest(token_bytes, purpose):
    # Independent reconstruction of the domain-framed SHA-256 input.
    frame = b"carelog-token-v1" + b"\x00" + purpose.encode("ascii") + b"\x00" + token_bytes
    return hashlib.sha256(frame).digest()


def build_high_entropy_token():
    return encode_urlsafe_unpadded(HIGH_ENTROPY_BYTES)


# generate_token: output shape


def test_generate_token_returns_plain_str_of_43_characters():
    token = tokens.generate_token()

    assert type(token) is str
    assert len(token) == 43
    assert token.isascii()
    assert is_token_alphabet_text(token)
    assert "=" not in token


def test_generate_token_decodes_to_32_bytes():
    token = tokens.generate_token()

    decoded = base64.urlsafe_b64decode(token + "=")

    assert len(decoded) == 32


# generate_token: requested size and canonical encoding


def test_generate_token_requests_exactly_32_bytes_once(monkeypatch):
    fake = FakeRandomBytes(result=bytes(32))
    monkeypatch.setattr(secrets, "token_bytes", fake)

    tokens.generate_token()

    assert fake.calls == [((32,), {})]


@pytest.mark.parametrize(
    ("raw_bytes", "expected_text"),
    ENCODING_VECTORS,
    ids=["zeros", "all-ff", "fb-ef-be", "mixed-underscore-hyphen", "aqeb"],
)
def test_generate_token_encodes_fixed_bytes_canonically(monkeypatch, raw_bytes, expected_text):
    fake = FakeRandomBytes(result=raw_bytes)
    monkeypatch.setattr(secrets, "token_bytes", fake)

    token = tokens.generate_token()

    assert len(fake.calls) == 1
    assert token == expected_text


# generate_token: simulated RNG failure


@pytest.mark.parametrize(
    "error_class",
    [OSError, NotImplementedError],
    ids=["os-error", "not-implemented"],
)
def test_generate_token_propagates_rng_failure_unchanged(monkeypatch, error_class):
    error = error_class("simulated randomness failure")
    fake = FakeRandomBytes(error=error)
    monkeypatch.setattr(secrets, "token_bytes", fake)
    monkeypatch.setattr(os, "urandom", fail_if_called)
    monkeypatch.setattr(random, "getrandbits", fail_if_called)

    with pytest.raises(error_class) as excinfo:
        tokens.generate_token()

    assert excinfo.value is error
    assert len(fake.calls) == 1
    assert fake.calls[0] == ((32,), {})


# hash_token: golden digests


@pytest.mark.parametrize(
    ("purpose", "expected_hex"),
    GOLDEN_ZERO_DIGESTS,
    ids=["session", "activation", "password-reset"],
)
def test_hash_token_matches_golden_digest_for_zero_fixture(purpose, expected_hex):
    digest = tokens.hash_token(ZERO_TOKEN, purpose=purpose)

    assert digest.hex() == expected_hex


@pytest.mark.parametrize("purpose", PURPOSES)
def test_hash_token_zero_fixture_matches_independent_reconstruction(purpose):
    digest = tokens.hash_token(ZERO_TOKEN, purpose=purpose)

    assert digest == expected_digest(bytes(32), purpose)


def test_high_entropy_token_text_is_canonical_encoding_of_fixed_bytes():
    assert encode_urlsafe_unpadded(HIGH_ENTROPY_BYTES) == HIGH_ENTROPY_TOKEN
    assert len(HIGH_ENTROPY_TOKEN) == 43


@pytest.mark.parametrize(
    ("purpose", "expected_hex"),
    HIGH_ENTROPY_DIGESTS,
    ids=["session", "activation", "password-reset"],
)
def test_hash_token_high_entropy_fixture_matches_literal_digest(purpose, expected_hex):
    digest = tokens.hash_token(HIGH_ENTROPY_TOKEN, purpose=purpose)

    assert digest.hex() == expected_hex


@pytest.mark.parametrize("purpose", PURPOSES)
def test_hash_token_high_entropy_fixture_matches_independent_reconstruction(purpose):
    token = build_high_entropy_token()

    digest = tokens.hash_token(token, purpose=purpose)

    # The expected value is rebuilt here with hashlib, not with CareLog code.
    assert digest == expected_digest(HIGH_ENTROPY_BYTES, purpose)


def test_hash_token_domain_frame_is_label_zero_purpose_zero_bytes():
    token = build_high_entropy_token()
    frame = b"carelog-token-v1" + b"\x00" + b"session" + b"\x00" + HIGH_ENTROPY_BYTES

    digest = tokens.hash_token(token, purpose="session")

    assert digest == hashlib.sha256(frame).digest()


# hash_token: result properties


def test_hash_token_returns_32_bytes_and_is_deterministic():
    token = build_high_entropy_token()

    first = tokens.hash_token(token, purpose="session")
    second = tokens.hash_token(token, purpose="session")

    assert type(first) is bytes
    assert len(first) == 32
    assert first == second


def test_hash_token_different_purposes_give_different_digests_for_same_token():
    digests = []
    for purpose in PURPOSES:
        digests.append(tokens.hash_token(ZERO_TOKEN, purpose=purpose))

    assert len(set(digests)) == 3


def test_hash_token_different_tokens_give_different_digests():
    high_entropy_token = build_high_entropy_token()

    for purpose in PURPOSES:
        zero_digest = tokens.hash_token(ZERO_TOKEN, purpose=purpose)
        high_digest = tokens.hash_token(high_entropy_token, purpose=purpose)
        assert zero_digest != high_digest


def test_generate_then_hash_round_trip_matches_reconstruction():
    token = tokens.generate_token()
    decoded = base64.urlsafe_b64decode(token + "=")

    digest = tokens.hash_token(token, purpose="activation")

    assert len(digest) == 32
    assert digest == expected_digest(decoded, "activation")


# hash_token: rejected token grammar


INVALID_TOKEN_CASES = (
    ("empty", ""),
    ("length-42", ZERO_TOKEN[:42]),
    ("length-44", ZERO_TOKEN + "A"),
    ("padding-equals", "A" * 42 + "="),
    ("plus-first", "+" + "A" * 42),
    ("plus-last", "A" * 42 + "+"),
    ("slash-first", "/" + "A" * 42),
    ("slash-last", "A" * 42 + "/"),
    ("exclamation", "!" + "A" * 42),
    ("space-leading", " " + ZERO_TOKEN[:42]),
    ("space-trailing", ZERO_TOKEN[:42] + " "),
    ("space-inner", "A" * 20 + " " + "A" * 22),
    ("tab-leading", "\t" + ZERO_TOKEN[:42]),
    ("newline-inner", "A" * 21 + "\n" + "A" * 21),
    ("newline-trailing", ZERO_TOKEN[:42] + "\n"),
    ("null-inner", "A" * 20 + "\x00" + "A" * 22),
    ("fullwidth-letter", "Ａ" + "A" * 42),
    ("cyrillic-a", "А" + "A" * 42),
    ("superscript-two", "²" + "A" * 42),
    ("superscript-digit-last", "A" * 42 + "¹"),
    ("latin-e-acute", "é" + "A" * 42),
    ("arabic-digit-last", "A" * 42 + "١"),
    ("lone-surrogate", "\ud800" + "A" * 42),
)


def get_case_labels(cases):
    labels = []
    for case in cases:
        labels.append(case[0])
    return labels


@pytest.mark.parametrize(
    ("label", "token"),
    INVALID_TOKEN_CASES,
    ids=get_case_labels(INVALID_TOKEN_CASES),
)
def test_hash_token_rejects_invalid_token_text(label, token):
    with pytest.raises(ValueError) as excinfo:
        tokens.hash_token(token, purpose="session")

    assert str(excinfo.value) == INVALID_TOKEN_MESSAGE


def test_hash_token_accepts_only_canonical_final_character():
    token = build_high_entropy_token()
    canonical_index = TOKEN_ALPHABET.index(token[-1])
    # The last character holds 4 data bits and 2 unused bits. The three
    # other characters with the same data bits differ only in the unused
    # bits, so they must be rejected.
    data_group_start = canonical_index - canonical_index % 4

    for offset in (1, 2, 3):
        alternate_token = token[:-1] + TOKEN_ALPHABET[data_group_start + offset]
        with pytest.raises(ValueError) as excinfo:
            tokens.hash_token(alternate_token, purpose="session")
        assert str(excinfo.value) == INVALID_TOKEN_MESSAGE

    # The canonical text is still accepted.
    digest = tokens.hash_token(token, purpose="session")
    assert digest == expected_digest(HIGH_ENTROPY_BYTES, "session")


def test_hash_token_rejects_noncanonical_final_bits_of_zero_token():
    # "B" has data bits 000000 with unused bits 01, so it is not canonical.
    noncanonical = "A" * 42 + "B"

    with pytest.raises(ValueError) as excinfo:
        tokens.hash_token(noncanonical, purpose="session")

    assert str(excinfo.value) == INVALID_TOKEN_MESSAGE


# hash_token: rejected purposes


@pytest.mark.parametrize(
    "purpose",
    [
        "",
        "Session",
        "SESSION",
        " session",
        "session ",
        "password_reset",
        "password-reset\n",
        "activation\x00",
        "sessions",
        "reset",
    ],
    ids=[
        "empty",
        "title-case",
        "upper-case",
        "leading-space",
        "trailing-space",
        "underscore-variant",
        "newline",
        "null",
        "plural",
        "short-name",
    ],
)
def test_hash_token_rejects_unknown_purpose(purpose):
    with pytest.raises(ValueError) as excinfo:
        tokens.hash_token(ZERO_TOKEN, purpose=purpose)

    assert str(excinfo.value) == INVALID_PURPOSE_MESSAGE


# hash_token: wrong types


@pytest.mark.parametrize(
    "token",
    [
        None,
        b"A" * 43,
        bytearray(b"A" * 43),
        0,
        True,
        False,
        ["A" * 43],
        TokenText("A" * 43),
    ],
    ids=["none", "bytes", "bytearray", "int", "true", "false", "list", "str-subclass"],
)
def test_hash_token_rejects_wrong_token_type(token):
    with pytest.raises(TypeError) as excinfo:
        tokens.hash_token(token, purpose="session")

    assert str(excinfo.value) == TOKEN_TYPE_MESSAGE


@pytest.mark.parametrize(
    "purpose",
    [
        None,
        b"session",
        bytearray(b"session"),
        1,
        True,
        False,
        ["session"],
        PurposeText("session"),
    ],
    ids=["none", "bytes", "bytearray", "int", "true", "false", "list", "str-subclass"],
)
def test_hash_token_rejects_wrong_purpose_type(purpose):
    with pytest.raises(TypeError) as excinfo:
        tokens.hash_token(ZERO_TOKEN, purpose=purpose)

    assert str(excinfo.value) == PURPOSE_TYPE_MESSAGE


def test_hash_token_purpose_must_be_keyword_only():
    with pytest.raises(TypeError):
        tokens.hash_token(ZERO_TOKEN, "session")


# hash_token: defence-in-depth decoder branch


def test_hash_token_maps_decoder_error_to_fixed_error_without_chain(monkeypatch):
    fake = FakeBase64Decode(error=binascii.Error("simulated decoder failure"))
    monkeypatch.setattr(base64, "b64decode", fake)

    with pytest.raises(ValueError) as excinfo:
        tokens.hash_token(ZERO_TOKEN, purpose="session")

    assert len(fake.calls) == 1
    assert str(excinfo.value) == INVALID_TOKEN_MESSAGE
    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None


@pytest.mark.parametrize("wrong_length", [0, 31, 33], ids=["empty", "31-bytes", "33-bytes"])
def test_hash_token_maps_wrong_decoded_length_to_fixed_error(monkeypatch, wrong_length):
    fake = FakeBase64Decode(result=bytes(wrong_length))
    monkeypatch.setattr(base64, "b64decode", fake)

    with pytest.raises(ValueError) as excinfo:
        tokens.hash_token(ZERO_TOKEN, purpose="session")

    assert len(fake.calls) == 1
    assert str(excinfo.value) == INVALID_TOKEN_MESSAGE
    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None


# Leak checks


def test_error_messages_are_fixed_and_do_not_contain_input():
    canary_inputs = (
        CANARY,
        CANARY + "!",
        " " + CANARY,
        CANARY + "\x00",
        "Ａ" + CANARY,
        "\ud800" + CANARY,
    )

    for canary_input in canary_inputs:
        with pytest.raises(ValueError) as excinfo:
            tokens.hash_token(canary_input, purpose="session")
        assert str(excinfo.value) == INVALID_TOKEN_MESSAGE
        assert CANARY not in str(excinfo.value)
        assert CANARY not in repr(excinfo.value)
        assert excinfo.value.args == (INVALID_TOKEN_MESSAGE,)
        assert excinfo.value.__cause__ is None
        assert excinfo.value.__context__ is None


def test_purpose_error_message_does_not_contain_canary():
    with pytest.raises(ValueError) as excinfo:
        tokens.hash_token(ZERO_TOKEN, purpose=CANARY)

    assert str(excinfo.value) == INVALID_PURPOSE_MESSAGE
    assert CANARY not in repr(excinfo.value)
    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None


def test_type_error_message_does_not_contain_canary():
    with pytest.raises(TypeError) as excinfo:
        tokens.hash_token(TokenText(CANARY), purpose="session")

    assert str(excinfo.value) == TOKEN_TYPE_MESSAGE
    assert CANARY not in repr(excinfo.value)


def test_nothing_is_logged_or_printed(caplog, capsys):
    caplog.set_level(logging.DEBUG)

    tokens.generate_token()
    tokens.hash_token(build_high_entropy_token(), purpose="session")

    invalid_inputs = (CANARY, "A" * 42 + "=", "Ａ" + CANARY)
    for invalid_input in invalid_inputs:
        with pytest.raises(ValueError):
            tokens.hash_token(invalid_input, purpose="session")

    with pytest.raises(ValueError):
        tokens.hash_token(ZERO_TOKEN, purpose=CANARY)

    assert len(caplog.records) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


# Standard-library contracts used by SEC-03


def test_sha256_empty_input_known_vector():
    digest = hashlib.sha256(b"").hexdigest()

    assert digest == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_sha256_abc_known_vector():
    digest = hashlib.sha256(b"abc").hexdigest()

    assert digest == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_hmac_sha256_rfc4231_case_1():
    key = b"\x0b" * 20
    message = b"Hi There"

    digest = hmac.digest(key, message, "sha256")

    assert digest.hex() == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"


def test_hmac_sha256_rfc4231_case_2():
    key = b"Jefe"
    message = b"what do ya want for nothing?"

    digest = hmac.digest(key, message, "sha256")

    assert digest.hex() == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"


def test_hmac_changes_with_different_key():
    message = b"same message"

    first = hmac.digest(b"key-one", message, "sha256")
    second = hmac.digest(b"key-two", message, "sha256")

    assert first != second


def test_hmac_changes_with_different_message():
    key = b"same key"

    first = hmac.digest(key, b"message-one", "sha256")
    second = hmac.digest(key, b"message-two", "sha256")

    assert first != second


def test_compare_digest_accepts_equal_32_byte_verifiers():
    expected = b"\x5a" * 32
    received = bytes(bytearray(expected))

    assert hmac.compare_digest(expected, received) is True


@pytest.mark.parametrize(
    "received",
    [
        b"\x5b" + b"\x5a" * 31,
        b"\x5a" * 31 + b"\x5b",
        b"\xa5" * 32,
    ],
    ids=["first-byte-differs", "last-byte-differs", "all-bytes-differ"],
)
def test_compare_digest_rejects_unequal_32_byte_verifiers(received):
    expected = b"\x5a" * 32

    assert hmac.compare_digest(expected, received) is False


# Module interface and dependencies


def test_public_functions_are_only_generate_token_and_hash_token():
    public_functions = []
    for name in vars(tokens):
        if name.startswith("_"):
            continue
        value = getattr(tokens, name)
        if inspect.isfunction(value) and value.__module__ == tokens.__name__:
            public_functions.append(name)

    assert sorted(public_functions) == ["generate_token", "hash_token"]


def test_module_imports_only_standard_library():
    source = inspect.getsource(tokens)
    tree = ast.parse(source)

    imported_roots = []
    # Walk the whole tree, so that imports inside functions are also checked.
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.append(alias.name.split(".")[0])
        if isinstance(node, ast.ImportFrom):
            imported_roots.append(node.module.split(".")[0])

    assert len(imported_roots) > 0
    for root in imported_roots:
        assert root in sys.stdlib_module_names
