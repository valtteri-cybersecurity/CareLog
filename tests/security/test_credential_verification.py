"""Tests for carelog.security.credential_verification (SEC-15).

Pure unit tests without a database. All passwords and hashes are synthetic.
They check which operations run on each path. They do NOT prove protection
against timing side channels.
"""

import logging

import pytest
from argon2.exceptions import VerificationError, VerifyMismatchError
from argon2.low_level import Type, hash_secret

from carelog.security import credential_verification
from carelog.security import passwords
from carelog.security.credential_verification import (
    ARGON2ID_FORMAT,
    DUMMY_VERIFIER,
    verify_credential,
    verify_dummy_password,
)
from carelog.security.passwords import (
    DEFAULT_CONFIG,
    InvalidPasswordError,
    PasswordBackendError,
    PasswordHashingConfig,
    PasswordResourceError,
    hash_password,
    needs_rehash,
)


PASSWORD = "synthetic credential passphrase 1"
WRONG_PASSWORD = "synthetic credential passphrase 2"
PASSWORD_MARKER = "SECRET-MARKER-CREDENTIAL"


@pytest.fixture(scope="module")
def good_hash():
    return hash_password(PASSWORD)


def row(verifier, verifier_format=ARGON2ID_FORMAT):
    # Same keys as select_password_credential
    return {
        "user_id": 1,
        "verifier": verifier,
        "verifier_format": verifier_format,
        "version": 1,
        "changed_at": None,
    }


class CallCounter:
    # Counts calls of the Argon2 verification backend and keeps its answer
    def __init__(self, monkeypatch, answer=True, error=None):
        self.calls = []
        self.answer = answer
        self.error = error
        original = passwords.verify_secret
        self.original = original
        monkeypatch.setattr(passwords, "verify_secret", self)

    def __call__(self, encoded, password_bytes, hash_type):
        self.calls.append(encoded)
        if self.error is not None:
            raise self.error
        return self.answer


# NORMAL VERIFICATION


def test_correct_password_authenticates(good_hash):
    result = verify_credential(PASSWORD, row(good_hash))

    assert result.authenticated is True
    assert result.reason == "verified"
    assert result.needs_rehash is False


def test_wrong_password_does_not_authenticate(good_hash):
    result = verify_credential(WRONG_PASSWORD, row(good_hash))

    assert result.authenticated is False
    assert result.reason == "mismatch"
    assert result.needs_rehash is False


def test_stronger_approved_profile_verifies_and_asks_for_rehash():
    stronger = PasswordHashingConfig(memory_cost_kib=65536, time_cost=3, parallelism=4)
    stored = hash_password(PASSWORD, stronger)

    result = verify_credential(PASSWORD, row(stored))

    assert result.authenticated is True
    assert result.needs_rehash is True


def test_rehash_is_never_requested_after_a_failure(good_hash):
    stronger = PasswordHashingConfig(memory_cost_kib=65536, time_cost=3, parallelism=4)
    stored = hash_password(PASSWORD, stronger)

    result = verify_credential(WRONG_PASSWORD, row(stored))

    assert result.authenticated is False
    assert result.needs_rehash is False


def test_existing_password_without_policy_compliance_still_verifies():
    # Verification does not apply the new-password policy
    stored = hash_password("short")

    assert verify_credential("short", row(stored)).authenticated is True


def test_result_is_immutable(good_hash):
    result = verify_credential(PASSWORD, row(good_hash))

    with pytest.raises(AttributeError):
        result.authenticated = False


# LEGACY, NULL AND UNKNOWN CREDENTIALS: never authenticate


def test_legacy_verifier_is_never_verified(monkeypatch, good_hash):
    counter = CallCounter(monkeypatch)

    # Even a real, valid Argon2id string is refused when the format says legacy
    result = verify_credential(PASSWORD, row(good_hash, "legacy"))

    assert result.authenticated is False
    assert result.reason == "unsupported_format"
    # Only the dummy verifier was computed, never the stored value
    assert counter.calls == [DUMMY_VERIFIER.encode("ascii")]


@pytest.mark.parametrize("verifier_format", ["legacy", "bcrypt", "ARGON2ID", "argon2id ", "", None, 5])
def test_unknown_format_is_never_verified(monkeypatch, good_hash, verifier_format):
    counter = CallCounter(monkeypatch)

    result = verify_credential(PASSWORD, row(good_hash, verifier_format))

    assert result.authenticated is False
    assert result.reason == "unsupported_format"
    assert counter.calls == [DUMMY_VERIFIER.encode("ascii")]


def test_missing_format_key_is_never_verified(monkeypatch, good_hash):
    counter = CallCounter(monkeypatch)

    result = verify_credential(PASSWORD, {"verifier": good_hash})

    assert result.authenticated is False
    assert counter.calls == [DUMMY_VERIFIER.encode("ascii")]


def test_null_verifier_never_authenticates(monkeypatch):
    counter = CallCounter(monkeypatch)

    result = verify_credential(PASSWORD, row(None))

    assert result.authenticated is False
    assert result.reason == "no_verifier"
    assert counter.calls == [DUMMY_VERIFIER.encode("ascii")]


def test_missing_credential_never_authenticates(monkeypatch):
    counter = CallCounter(monkeypatch)

    result = verify_credential(PASSWORD, None)

    assert result.authenticated is False
    assert result.reason == "no_credential"
    assert counter.calls == [DUMMY_VERIFIER.encode("ascii")]


@pytest.mark.parametrize("credential", ["not a row", 5, ["verifier"], object()])
def test_credential_of_another_type_never_authenticates(monkeypatch, credential):
    counter = CallCounter(monkeypatch)

    result = verify_credential(PASSWORD, credential)

    assert result.authenticated is False
    assert counter.calls == [DUMMY_VERIFIER.encode("ascii")]


@pytest.mark.parametrize(
    "verifier",
    [
        "",
        "not-a-hash",
        "$2b$12$" + "A" * 53,
        "$argon2id$v=19$m=19456,t=2,p=1$" + "A" * 22,
        "$argon2id$v=19$m=4194304,t=2,p=1$" + "A" * 22 + "$" + "A" * 43,
        "$argon2id$v=19$m=65536,t=10,p=4$" + "A" * 22 + "$" + "A" * 43,
        "$argon2id$v=19$m=8192,t=1,p=1$" + "A" * 22 + "$" + "A" * 43,
        b"bytes",
        42,
    ],
)
def test_corrupt_verifier_is_refused_before_heavy_work(monkeypatch, verifier):
    counter = CallCounter(monkeypatch)

    result = verify_credential(PASSWORD, row(verifier))

    assert result.authenticated is False
    assert result.reason == "corrupt_verifier"
    # The corrupt value was never given to the backend; the dummy was
    assert counter.calls == [DUMMY_VERIFIER.encode("ascii")]


def test_no_default_credential_exists():
    # No password and no empty value can authenticate without a verifier
    for password in (PASSWORD, "password", "admin", "x" * 20):
        assert verify_credential(password, None).authenticated is False
        assert verify_credential(password, row(None)).authenticated is False
        assert verify_credential(password, row("")).authenticated is False


# DUMMY VERIFICATION


def test_dummy_verifier_is_a_valid_approved_default_profile():
    assert needs_rehash(DUMMY_VERIFIER, DEFAULT_CONFIG) is False
    assert DUMMY_VERIFIER.startswith("$argon2id$v=19$m=19456,t=2,p=1$")


@pytest.mark.parametrize("password", [PASSWORD, WRONG_PASSWORD, "password", "x" * 20, "é" * 20])
def test_dummy_verification_never_succeeds(password):
    assert verify_dummy_password(password) is False


def test_dummy_verification_is_false_even_if_the_backend_says_match(monkeypatch):
    counter = CallCounter(monkeypatch, answer=True)

    assert verify_dummy_password(PASSWORD) is False
    assert len(counter.calls) == 1


def test_dummy_verification_runs_one_argon2_operation(monkeypatch):
    counter = CallCounter(monkeypatch, error=VerifyMismatchError("mismatch"))

    assert verify_dummy_password(PASSWORD) is False
    assert counter.calls == [DUMMY_VERIFIER.encode("ascii")]


def test_dummy_verifier_is_a_constant_not_created_per_attempt(monkeypatch):
    def failing_hash(**kwargs):
        raise AssertionError("a hash must not be created during verification")

    monkeypatch.setattr(passwords, "hash_secret", failing_hash)

    verify_credential(PASSWORD, None)
    verify_credential(PASSWORD, row(None))
    verify_credential(PASSWORD, row("x", "legacy"))
    assert type(DUMMY_VERIFIER) is str


def test_dummy_backend_failure_is_not_taken_as_success(monkeypatch):
    CallCounter(monkeypatch, error=VerificationError("backend"))

    with pytest.raises(PasswordBackendError):
        verify_dummy_password(PASSWORD)


def test_dummy_memory_failure_is_not_taken_as_success(monkeypatch):
    CallCounter(monkeypatch, error=MemoryError("out of memory"))

    with pytest.raises(PasswordResourceError):
        verify_dummy_password(PASSWORD)


def test_dummy_rejects_an_unusable_password_before_argon2(monkeypatch):
    counter = CallCounter(monkeypatch)

    with pytest.raises(InvalidPasswordError):
        verify_dummy_password("")

    assert counter.calls == []


def test_dummy_and_normal_paths_both_use_the_same_backend_call(monkeypatch, good_hash):
    # The same operation (one Argon2id verification) runs for an unknown
    # user and for a known user. This does not prove equal timing.
    counter = CallCounter(monkeypatch, error=VerifyMismatchError("mismatch"))

    verify_credential(PASSWORD, None)
    verify_credential(PASSWORD, row(good_hash))

    assert counter.calls == [DUMMY_VERIFIER.encode("ascii"), good_hash.encode("ascii")]


# UNIFORM EXTERNAL RESULT


def test_all_refusals_have_the_same_external_shape(good_hash):
    results = [
        verify_credential(PASSWORD, None),
        verify_credential(PASSWORD, row(None)),
        verify_credential(PASSWORD, row(good_hash, "legacy")),
        verify_credential(PASSWORD, row("corrupt")),
        verify_credential(WRONG_PASSWORD, row(good_hash)),
        verify_credential("", row(good_hash)),
    ]

    for result in results:
        assert result.authenticated is False
        assert result.needs_rehash is False


@pytest.mark.parametrize("password", [None, 5, b"bytes", "", "a\x00b", "\ud800", "a" * 1025, "é" * 513])
def test_unusable_password_is_refused_before_any_argon2_work(monkeypatch, good_hash, password):
    counter = CallCounter(monkeypatch)

    for credential in (None, row(None), row(good_hash)):
        result = verify_credential(password, credential)
        assert result.authenticated is False
        assert result.reason == "invalid_input"

    assert counter.calls == []


# BACKEND FAILURES ARE NOT WRONG PASSWORDS


def test_backend_failure_on_a_real_credential_raises(monkeypatch, good_hash):
    CallCounter(monkeypatch, error=VerificationError("backend"))

    with pytest.raises(PasswordBackendError):
        verify_credential(PASSWORD, row(good_hash))


def test_resource_failure_on_a_real_credential_raises(monkeypatch, good_hash):
    CallCounter(monkeypatch, error=MemoryError(PASSWORD_MARKER))

    with pytest.raises(PasswordResourceError) as error:
        verify_credential(PASSWORD, row(good_hash))

    assert PASSWORD_MARKER not in str(error.value) + repr(error.value)
    assert error.value.__context__ is None
    assert error.value.__cause__ is None


def test_backend_failure_on_the_dummy_path_raises(monkeypatch):
    CallCounter(monkeypatch, error=VerificationError("backend"))

    with pytest.raises(PasswordBackendError):
        verify_credential(PASSWORD, None)


# PRIVACY AND STATELESSNESS


def test_credential_checks_emit_no_log_records(caplog, good_hash):
    caplog.set_level(logging.DEBUG)

    verify_credential(PASSWORD, row(good_hash))
    verify_credential(WRONG_PASSWORD, row(good_hash))
    verify_credential(PASSWORD, None)
    verify_credential(PASSWORD, row(good_hash, "legacy"))
    verify_dummy_password(PASSWORD)

    assert len(caplog.records) == 0


def test_result_holds_no_secret(good_hash):
    result = verify_credential(PASSWORD, row(good_hash))

    text = repr(result)
    assert PASSWORD not in text
    assert good_hash not in text


def test_module_has_no_mutable_state():
    for name in dir(credential_verification):
        if name.startswith("__"):
            continue
        value = getattr(credential_verification, name)
        assert type(value) not in (dict, list, set)
