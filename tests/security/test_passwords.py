"""Tests for carelog.security.passwords (SEC-14, hardened in SEC-15).

Pure unit tests: they do not touch the database. All passwords and hashes
are synthetic. The marker strings show that no input is echoed in an error.
"""

import logging
import time

import pytest
from argon2.exceptions import (
    HashingError,
    InvalidHashError,
    VerificationError,
    VerifyMismatchError,
)
from argon2.low_level import Type, hash_secret

from carelog.security import passwords
from carelog.security.passwords import (
    DEFAULT_CONFIG,
    InvalidPasswordError,
    InvalidPasswordHashError,
    PasswordBackendError,
    PasswordConfigError,
    PasswordHashingConfig,
    PasswordHashingError,
    PasswordResourceError,
    check_password_input,
    hash_password,
    needs_rehash,
    verify_password,
)


PASSWORD = "test-only-password-1"
WRONG_PASSWORD = "test-only-password-2"
PASSWORD_MARKER = "SECRET-MARKER-PASSWORD"
HASH_MARKER = "SECRET-MARKER-HASH"

HASH_PREFIX = "$argon2id$v=19$m=19456,t=2,p=1$"

# Synthetic salt and hash texts of the right size and character set
SALT_TEXT = "A" * 22
HASH_TEXT = "A" * 43

# Fixed salt of the hashes that the tests build with other parameters
FIXED_SALT = b"CareLogTestSalt1"

# The longest password, in UTF-8 bytes, that is accepted
MAX_PASSWORD_BYTES = 1024


def build_hash_with_parameters(password, memory_cost_kib, time_cost, parallelism):
    # Builds an Argon2id hash with fixed parameters, as an older profile
    # would have made it. The salt is fixed and synthetic.
    encoded = hash_secret(
        secret=password.encode("utf-8"),
        salt=FIXED_SALT,
        time_cost=time_cost,
        memory_cost=memory_cost_kib,
        parallelism=parallelism,
        hash_len=32,
        type=Type.ID,
    )
    return encoded.decode("ascii")


@pytest.fixture(scope="module")
def good_hash():
    # One real hash with the default profile, shared by the tests below
    return hash_password(PASSWORD)


# HASH ROUND TRIP


def test_hash_then_verify_accepts_the_password(good_hash):
    assert verify_password(PASSWORD, good_hash) is True


def test_verify_rejects_wrong_password(good_hash):
    assert verify_password(WRONG_PASSWORD, good_hash) is False


def test_hash_uses_argon2id_version_19_and_default_profile(good_hash):
    assert good_hash.startswith(HASH_PREFIX)


def test_two_hashes_of_the_same_password_differ():
    first = hash_password(PASSWORD)
    second = hash_password(PASSWORD)

    # A new random salt for every hash, so the strings differ
    assert first != second
    assert first.split("$")[4] != second.split("$")[4]
    assert verify_password(PASSWORD, first) is True
    assert verify_password(PASSWORD, second) is True


def test_password_is_not_normalized():
    # No normalisation is applied (SEC-14 Unicode contract, kept in SEC-15).
    # The composed and the decomposed form of e-acute are different passwords.
    composed = "é"
    decomposed = "é"
    stored = hash_password(composed)

    assert verify_password(composed, stored) is True
    assert verify_password(decomposed, stored) is False


def test_maximum_length_password_is_accepted():
    password = "a" * MAX_PASSWORD_BYTES

    stored = hash_password(password)

    assert verify_password(password, stored) is True


# NEEDS REHASH


def test_needs_rehash_is_false_for_default_profile(good_hash):
    assert needs_rehash(good_hash) is False


def test_needs_rehash_is_true_for_stronger_profile():
    stronger = PasswordHashingConfig(memory_cost_kib=65536, time_cost=3, parallelism=4)
    stronger_hash = hash_password(PASSWORD, stronger)

    assert verify_password(PASSWORD, stronger_hash) is True
    assert needs_rehash(stronger_hash, DEFAULT_CONFIG) is True
    assert needs_rehash(stronger_hash, stronger) is False


def test_approved_stronger_profile_hash_still_verifies_and_needs_rehash():
    older_hash = build_hash_with_parameters(PASSWORD, 65536, 3, 4)

    # An approved profile other than the current one still verifies, so the
    # login works and the hash can be upgraded afterwards
    assert verify_password(PASSWORD, older_hash) is True
    assert needs_rehash(older_hash) is True


@pytest.mark.parametrize(
    "parameters",
    [
        (8192, 1, 1),
        (19455, 2, 1),
        (19456, 1, 1),
        (19456, 3, 1),
        (19456, 2, 2),
        (32768, 2, 1),
        (65536, 3, 1),
        (65536, 6, 4),
    ],
)
def test_hash_outside_approved_profiles_is_rejected(parameters):
    # Real hashes, but not exactly one approved profile. They are not
    # verified, so a weak or an unapproved profile is never accepted.
    unapproved = build_hash_with_parameters(PASSWORD, *parameters)

    with pytest.raises(InvalidPasswordHashError):
        verify_password(PASSWORD, unapproved)
    with pytest.raises(InvalidPasswordHashError):
        needs_rehash(unapproved)


# CONFIGURATION FLOORS AND MAXIMUMS


@pytest.mark.parametrize(
    "config_values",
    [
        {"memory_cost_kib": 19455},
        {"memory_cost_kib": 8192},
        {"time_cost": 1},
        {"parallelism": 0},
        {"memory_cost_kib": 65537},
        {"memory_cost_kib": 32768},
        {"time_cost": 7},
        {"time_cost": 3},
        {"parallelism": 5},
        {"parallelism": 2},
        {"memory_cost_kib": True},
        {"time_cost": True},
        {"parallelism": False},
        {"memory_cost_kib": "19456"},
        {"time_cost": 2.0},
        {"parallelism": None},
    ],
)
def test_config_outside_policy_is_rejected(config_values):
    with pytest.raises(PasswordConfigError):
        PasswordHashingConfig(**config_values)


def test_config_of_approved_profiles_is_accepted():
    PasswordHashingConfig(memory_cost_kib=19456, time_cost=2, parallelism=1)
    PasswordHashingConfig(memory_cost_kib=65536, time_cost=3, parallelism=4)


def test_approved_profiles_keep_the_sec14_floor():
    for memory, time_cost, parallelism in passwords.APPROVED_PROFILES:
        assert memory >= 19456
        assert time_cost >= 2
        assert parallelism >= 1


def test_hash_password_rejects_a_config_of_another_type():
    with pytest.raises(PasswordConfigError):
        hash_password(PASSWORD, config="default")


# MALFORMED AND MANIPULATED HASHES

SALT_OF_TWENTY_TWO = "A" * 22
HASH_OF_FORTY_THREE = "A" * 43
VALID_SHAPE = HASH_PREFIX + SALT_TEXT + "$" + HASH_TEXT

MALFORMED_HASHES = (
    "",
    "not-a-hash",
    "$argon2i$v=19$m=19456,t=2,p=1$" + SALT_OF_TWENTY_TWO + "$" + HASH_OF_FORTY_THREE,
    "$argon2d$v=19$m=19456,t=2,p=1$" + SALT_OF_TWENTY_TWO + "$" + HASH_OF_FORTY_THREE,
    "$argon2id$v=16$m=19456,t=2,p=1$" + SALT_OF_TWENTY_TWO + "$" + HASH_OF_FORTY_THREE,
    VALID_SHAPE + "$extra",
    HASH_PREFIX + SALT_TEXT,
    "$argon2id$v=19$m=19456,t=2$" + SALT_TEXT + "$" + HASH_TEXT,
    "$argon2id$v=19$m=19456,t=2,p=1$" + SALT_TEXT + "$",
    " " + VALID_SHAPE,
    VALID_SHAPE + " ",
    VALID_SHAPE + "\x00",
    VALID_SHAPE + "\n",
    "$argon2id$v=19$m=19456,t=2,p=1$" + "é" * 22 + "$" + HASH_TEXT,
    "$argon2id$v=19$m=+19456,t=2,p=1$" + SALT_TEXT + "$" + HASH_TEXT,
    "$argon2id$v=19$m=019456,t=2,p=1$" + SALT_TEXT + "$" + HASH_TEXT,
    "$argon2id$v=19$m=19456,t=0,p=1$" + SALT_TEXT + "$" + HASH_TEXT,
    "$argon2id$v=19$m=19456,t=2,p=0$" + SALT_TEXT + "$" + HASH_TEXT,
    "$argon2id$v=19$m=7,t=1,p=1$" + SALT_TEXT + "$" + HASH_TEXT,
    "$argon2id$v=19$m=19456,t=2,p=1$" + "@" * 22 + "$" + HASH_TEXT,
    "$argon2id$v=19$m=19456,t=2,p=1$" + SALT_TEXT + "=$" + HASH_TEXT,
    "$argon2id$v=19$m=19456,t=2,p=1$" + "A" * 21 + "B" + "$" + HASH_TEXT,
    "$argon2id$v=19$m=19456,t=2,p=1$" + "A" * 4 + "$" + HASH_TEXT,
    "$argon2id$v=19$m=19456,t=2,p=1$" + "A" * 120 + "$" + HASH_TEXT,
    "$argon2id$v=19$m=19456,t=2,p=1$" + SALT_TEXT + "$" + "A" * 4,
    "$argon2id$v=19$m=19456,t=2,p=1$" + SALT_TEXT + "$" + "A" * 100,
    "$argon2id$v=19$m=19456,t=2,p=1$" + "A" * 11 + "$" + HASH_TEXT,
    "$argon2id$v=19$m=19456,t=2,p=1$" + "A" * 43 + "$" + HASH_TEXT,
    "$argon2id$v=19$m=19456,t=2,p=1$" + SALT_TEXT + "$" + "A" * 22,
    "$argon2id$v=19$m=19456,t=2,p=1$" + "A" * 300 + "$" + HASH_TEXT,
    "test-only-hash-1",
    "legacy",
    "$2b$12$" + "A" * 53,
    "plain:test-only",
    "{SSHA}test-only",
)


@pytest.mark.parametrize("encoded_hash", MALFORMED_HASHES)
def test_verify_raises_for_malformed_hash(encoded_hash):
    # A malformed hash is not a wrong password: it raises, it does not
    # return False
    with pytest.raises(InvalidPasswordHashError):
        verify_password(PASSWORD, encoded_hash)


@pytest.mark.parametrize("encoded_hash", MALFORMED_HASHES)
def test_needs_rehash_rejects_malformed_hash(encoded_hash):
    with pytest.raises(InvalidPasswordHashError):
        needs_rehash(encoded_hash)


@pytest.mark.parametrize("encoded_hash", [None, 123, b"test-only-hash"])
def test_verify_raises_for_non_string_hash(encoded_hash):
    with pytest.raises(InvalidPasswordHashError):
        verify_password(PASSWORD, encoded_hash)


def test_needs_rehash_rejects_non_string_hash():
    with pytest.raises(InvalidPasswordHashError):
        needs_rehash(None)


def test_verify_rejects_hash_with_oversize_length_without_parsing_fields():
    oversize = HASH_PREFIX + "A" * 300

    with pytest.raises(InvalidPasswordHashError):
        verify_password(PASSWORD, oversize)


# RESOURCE BOUND: THE HASH IS REJECTED BEFORE ANY ARGON2 WORK

RESOURCE_BOUND_HASHES = (
    "$argon2id$v=19$m=65536,t=2,p=4$" + SALT_TEXT + "$" + HASH_TEXT,
    "$argon2id$v=19$m=65536,t=10,p=4$" + SALT_TEXT + "$" + HASH_TEXT,
    "$argon2id$v=19$m=131072,t=3,p=4$" + SALT_TEXT + "$" + HASH_TEXT,
    "$argon2id$v=19$m=4194304,t=2,p=1$" + SALT_TEXT + "$" + HASH_TEXT,
    "$argon2id$v=19$m=19456,t=4000000000,p=1$" + SALT_TEXT + "$" + HASH_TEXT,
    "$argon2id$v=19$m=19456,t=2,p=255$" + SALT_TEXT + "$" + HASH_TEXT,
)


@pytest.mark.parametrize("encoded_hash", RESOURCE_BOUND_HASHES)
def test_verify_rejects_huge_cost_quickly(encoded_hash):
    started = time.monotonic()

    with pytest.raises(InvalidPasswordHashError):
        verify_password(PASSWORD, encoded_hash)

    elapsed = time.monotonic() - started
    assert elapsed < 0.5


@pytest.mark.parametrize("encoded_hash", RESOURCE_BOUND_HASHES + tuple(MALFORMED_HASHES))
def test_rejected_hash_never_reaches_the_argon2_backend(monkeypatch, encoded_hash):
    calls = []

    def spy(*args, **kwargs):
        calls.append(1)
        return True

    monkeypatch.setattr(passwords, "verify_secret", spy)

    with pytest.raises(InvalidPasswordHashError):
        verify_password(PASSWORD, encoded_hash)

    assert calls == []


# INPUT RULES OF THE PASSWORD

INVALID_PASSWORDS = (
    None,
    123,
    b"test-only-bytes",
    "",
    "a\x00b",
    "\ud800",
    "a" * (MAX_PASSWORD_BYTES + 1),
    "é" * 513,
)


@pytest.mark.parametrize("password", INVALID_PASSWORDS)
def test_hash_password_rejects_invalid_password(password):
    with pytest.raises(InvalidPasswordError):
        hash_password(password)


@pytest.mark.parametrize("password", INVALID_PASSWORDS)
def test_verify_password_raises_for_invalid_password(good_hash, password):
    with pytest.raises(InvalidPasswordError):
        verify_password(password, good_hash)


@pytest.mark.parametrize("password", INVALID_PASSWORDS)
def test_check_password_input_raises_for_invalid_password(password):
    with pytest.raises(InvalidPasswordError):
        check_password_input(password)


@pytest.mark.parametrize("password", INVALID_PASSWORDS)
def test_invalid_password_never_reaches_the_argon2_backend(monkeypatch, good_hash, password):
    calls = []

    def spy(*args, **kwargs):
        calls.append(1)
        return True

    monkeypatch.setattr(passwords, "verify_secret", spy)

    with pytest.raises(InvalidPasswordError):
        verify_password(password, good_hash)

    assert calls == []


# PASSWORD EDGE CASES (all synthetic)

EDGE_PASSWORDS = (
    "a",
    " ",
    "  leading and trailing spaces  ",
    "tab\tinside\tthe\tpassword",
    "newline\ninside",
    "päivää-ääkköset-åäö",
    "密码测试密码测试密码测试",
    "emoji-\U0001F600\U0001F680-password",
    "!@#$%^&*()_+-=[]{};':\",./<>?|`~",
    "e\u0301e\u0301e\u0301e\u0301e\u0301",
    "a" * 64,
    "a" * MAX_PASSWORD_BYTES,
    "é" * 512,
    "\U0001F600" * 256,
)


@pytest.mark.parametrize("password", EDGE_PASSWORDS)
def test_edge_password_round_trips_exactly(password):
    stored = hash_password(password)

    assert verify_password(password, stored) is True


def test_password_is_not_trimmed_or_truncated():
    stored = hash_password("  spaced password  ")

    assert verify_password("  spaced password  ", stored) is True
    assert verify_password("spaced password", stored) is False
    assert verify_password(" spaced password ", stored) is False

    long_password = "x" * 600 + "A"
    long_stored = hash_password(long_password)
    assert verify_password(long_password, long_stored) is True
    assert verify_password("x" * 600 + "B", long_stored) is False


def test_byte_limit_is_exact_for_multibyte_text():
    # 512 two-byte characters are exactly 1024 bytes and are accepted
    assert len(("é" * 512).encode("utf-8")) == MAX_PASSWORD_BYTES
    check_password_input("é" * 512)

    # One more byte is refused before any encoding of a huge text
    with pytest.raises(InvalidPasswordError):
        check_password_input("é" * 512 + "a")


# ERROR SEMANTICS: only VerifyMismatchError is a wrong password


def patch_verify_secret(monkeypatch, error):
    def failing_verify_secret(*args, **kwargs):
        raise error

    monkeypatch.setattr(passwords, "verify_secret", failing_verify_secret)


def test_verify_mismatch_error_is_the_only_false(monkeypatch, good_hash):
    patch_verify_secret(monkeypatch, VerifyMismatchError("mismatch"))

    assert verify_password(PASSWORD, good_hash) is False


@pytest.mark.parametrize(
    "error",
    [
        VerificationError("backend"),
        HashingError("backend"),
        ValueError("backend"),
        TypeError("backend"),
        OverflowError("backend"),
        RuntimeError("backend"),
        OSError("backend"),
    ],
)
def test_backend_failure_is_not_a_wrong_password(monkeypatch, good_hash, error):
    patch_verify_secret(monkeypatch, error)

    with pytest.raises(PasswordBackendError) as raised:
        verify_password(PASSWORD, good_hash)

    assert not isinstance(raised.value, PasswordResourceError)
    assert str(raised.value) == "password backend failed"


def test_memory_error_is_a_resource_failure(monkeypatch, good_hash):
    patch_verify_secret(monkeypatch, MemoryError("out of memory"))

    with pytest.raises(PasswordResourceError) as raised:
        verify_password(PASSWORD, good_hash)

    assert isinstance(raised.value, PasswordBackendError)
    assert str(raised.value) == "password backend resources exhausted"


def test_library_invalid_hash_error_is_a_corrupt_hash(monkeypatch, good_hash):
    patch_verify_secret(monkeypatch, InvalidHashError("corrupt"))

    with pytest.raises(InvalidPasswordHashError):
        verify_password(PASSWORD, good_hash)


@pytest.mark.parametrize("answer", [False, None, 1, "yes"])
def test_unexpected_backend_answer_is_a_backend_failure(monkeypatch, good_hash, answer):
    def odd_verify_secret(*args, **kwargs):
        return answer

    monkeypatch.setattr(passwords, "verify_secret", odd_verify_secret)

    with pytest.raises(PasswordBackendError):
        verify_password(PASSWORD, good_hash)


def test_backend_errors_carry_no_secret_and_no_chain(monkeypatch, good_hash):
    patch_verify_secret(monkeypatch, RuntimeError(PASSWORD_MARKER + " " + HASH_MARKER))

    with pytest.raises(PasswordBackendError) as raised:
        verify_password(PASSWORD, good_hash)

    text = str(raised.value) + repr(raised.value)
    assert PASSWORD_MARKER not in text
    assert HASH_MARKER not in text
    assert raised.value.__context__ is None
    assert raised.value.__cause__ is None


def test_memory_error_carries_no_chain(monkeypatch, good_hash):
    patch_verify_secret(monkeypatch, MemoryError(PASSWORD_MARKER))

    with pytest.raises(PasswordResourceError) as raised:
        verify_password(PASSWORD, good_hash)

    assert PASSWORD_MARKER not in str(raised.value) + repr(raised.value)
    assert raised.value.__context__ is None
    assert raised.value.__cause__ is None


# SECRET LEAKAGE: errors carry fixed messages and no chained exception


@pytest.mark.parametrize(
    "password",
    [
        PASSWORD_MARKER + "\x00",
        PASSWORD_MARKER + "\ud800",
        PASSWORD_MARKER + "a" * MAX_PASSWORD_BYTES,
    ],
)
def test_password_error_does_not_contain_password(password):
    with pytest.raises(InvalidPasswordError) as error:
        hash_password(password)

    text = str(error.value) + repr(error.value)
    assert PASSWORD_MARKER not in text
    assert error.value.__context__ is None
    assert error.value.__cause__ is None


def test_invalid_hash_error_does_not_contain_hash():
    marked_hash = HASH_PREFIX + HASH_MARKER + "$" + HASH_TEXT

    with pytest.raises(InvalidPasswordHashError) as error:
        needs_rehash(marked_hash)

    text = str(error.value) + repr(error.value)
    assert HASH_MARKER not in text
    assert error.value.__context__ is None
    assert error.value.__cause__ is None


def test_hashing_library_failure_gives_fixed_error(monkeypatch):
    def failing_hash_secret(**kwargs):
        raise RuntimeError(PASSWORD_MARKER + " leaked by the library")

    monkeypatch.setattr(passwords, "hash_secret", failing_hash_secret)

    with pytest.raises(PasswordHashingError) as error:
        hash_password(PASSWORD)

    assert str(error.value) == "password hashing failed"
    text = str(error.value) + repr(error.value)
    assert PASSWORD_MARKER not in text
    assert error.value.__context__ is None
    assert error.value.__cause__ is None


def test_hash_and_verify_emit_no_log_records(caplog, good_hash):
    caplog.set_level(logging.DEBUG)

    hash_password(PASSWORD)
    verify_password(PASSWORD, good_hash)
    verify_password(WRONG_PASSWORD, good_hash)
    with pytest.raises(InvalidPasswordHashError):
        verify_password(PASSWORD, "not-a-hash")

    assert len(caplog.records) == 0
