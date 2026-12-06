"""Tests for carelog.security.password_policy (SEC-15).

Pure unit tests without a database. All passwords are synthetic. The policy
tests must never start an Argon2id operation for a refused password, so the
tests replace the hashing backend with a spy where that matters.
"""

import logging

import pytest

from carelog.security import password_policy
from carelog.security import passwords
from carelog.security.password_policy import (
    COMMON_PASSWORDS,
    DEFAULT_BLOCKLIST,
    DEFAULT_POLICY,
    BlocklistProviderError,
    BlocklistUnavailableError,
    LocalPasswordBlocklist,
    PasswordPolicy,
    PasswordPolicyConfigError,
    PasswordPolicyViolation,
    hash_new_password,
    validate_new_password,
)
from carelog.security.passwords import verify_password


GOOD_PASSWORD = "synthetic test passphrase 42"
PASSWORD_MARKER = "SECRET-MARKER-NEW-PASSWORD"


class FakeBlocklist:
    # An injected provider with a fixed answer
    def __init__(self, answer):
        self.answer = answer
        self.calls = []

    def is_blocked(self, password):
        self.calls.append(password)
        return self.answer


class RaisingBlocklist:
    def __init__(self, error):
        self.error = error

    def is_blocked(self, password):
        raise self.error


@pytest.fixture
def hash_spy(monkeypatch):
    # Counts Argon2id hash operations and fails if one is started
    calls = []

    def spy(**kwargs):
        calls.append(1)
        return b"$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$" + b"A" * 43

    monkeypatch.setattr(passwords, "hash_secret", spy)
    return calls


# LENGTH LIMITS


def test_minimum_length_is_fifteen_characters():
    assert DEFAULT_POLICY.minimum_length == 15
    validate_new_password("a1b2c3d4e5f6g7h", DEFAULT_BLOCKLIST)

    with pytest.raises(PasswordPolicyViolation) as error:
        validate_new_password("a1b2c3d4e5f6g7", DEFAULT_BLOCKLIST)
    assert error.value.reason == "too_short"


def test_length_counts_characters_not_bytes():
    # 15 two-byte characters are 30 bytes but 15 characters
    validate_new_password("é" * 14 + "x", DEFAULT_BLOCKLIST)

    # 14 emoji are 56 bytes but only 14 characters
    with pytest.raises(PasswordPolicyViolation) as error:
        validate_new_password("\U0001F600" * 14, DEFAULT_BLOCKLIST)
    assert error.value.reason == "too_short"


@pytest.mark.parametrize("length", [64, 65, 128, 512, 1024])
def test_long_passwords_up_to_the_limit_are_accepted(length):
    validate_new_password("Qx7" * (length // 3) + "k" * (length % 3), DEFAULT_BLOCKLIST)


def test_password_above_the_character_limit_is_refused_without_encoding():
    with pytest.raises(PasswordPolicyViolation) as error:
        validate_new_password("a" * 1025, DEFAULT_BLOCKLIST)
    assert error.value.reason == "too_long"


def test_password_above_the_byte_limit_is_refused():
    # 513 two-byte characters are 1026 bytes but only 513 characters
    with pytest.raises(PasswordPolicyViolation) as error:
        validate_new_password("é" * 513, DEFAULT_BLOCKLIST)
    assert error.value.reason == "too_long"


def test_byte_limit_is_exact():
    validate_new_password("é" * 512, DEFAULT_BLOCKLIST)
    validate_new_password("é" * 511 + "ab", DEFAULT_BLOCKLIST)


@pytest.mark.parametrize("password", [None, 123, b"synthetic-bytes-password", ["a"] * 20, 1.5])
def test_non_string_password_is_refused(password):
    with pytest.raises(PasswordPolicyViolation) as error:
        validate_new_password(password, DEFAULT_BLOCKLIST)
    assert error.value.reason == "invalid_type"


@pytest.mark.parametrize("password", ["a" * 20 + "\x00", "\ud800" + "a" * 20])
def test_nul_and_lone_surrogate_are_refused(password):
    with pytest.raises(PasswordPolicyViolation) as error:
        validate_new_password(password, DEFAULT_BLOCKLIST)
    assert error.value.reason == "invalid_content"


# ALLOWED CONTENT: no composition rules, no trimming


@pytest.mark.parametrize(
    "password",
    [
        "correct horse battery staple",
        "                   ",
        "          x         ",
        "ALLLOWERCASEORUPPERCASE",
        "onlylowercaseletters",
        "12345678901234x",
        "päivää ääkköset åäö 123",
        "密码测试密码测试密码测试密码测试",
        "emoji \U0001F600\U0001F680 passphrase here",
        "!@#$%^&*()_+!@#$%^&*()",
        "tab\tand\nnewline inside it",
        "éééééééé",
    ],
)
def test_passphrases_without_composition_rules_are_accepted(password):
    validate_new_password(password, DEFAULT_BLOCKLIST)


def test_whitespace_is_not_trimmed_for_the_length_check():
    # 14 characters plus two spaces are 16 characters: no trimming happens
    validate_new_password(" abcdefghijklm ", DEFAULT_BLOCKLIST)
    validate_new_password("  abcdefghijkl  ", DEFAULT_BLOCKLIST)


def test_unicode_is_not_normalized_by_the_policy():
    composed = "é" * 15
    decomposed = "é" * 15

    # 15 code points against 30 code points: counted as given
    validate_new_password(composed, DEFAULT_BLOCKLIST)
    validate_new_password(decomposed, DEFAULT_BLOCKLIST)
    assert len(composed) == 15
    assert len(decomposed) == 30


# POLICY OBJECT: immutable and never below the system floor


def test_policy_is_immutable():
    with pytest.raises(AttributeError):
        DEFAULT_POLICY.minimum_length = 1


def test_policy_may_be_stricter():
    strict = PasswordPolicy(minimum_length=20)

    with pytest.raises(PasswordPolicyViolation):
        validate_new_password("a1b2c3d4e5f6g7h8i9", DEFAULT_BLOCKLIST, strict)
    validate_new_password("a1b2c3d4e5f6g7h8i9j0", DEFAULT_BLOCKLIST, strict)


@pytest.mark.parametrize(
    "values",
    [
        {"minimum_length": 14},
        {"minimum_length": 0},
        {"minimum_length": -1},
        {"maximum_length": 63},
        {"maximum_length": 1025},
        {"maximum_bytes": 63},
        {"maximum_bytes": 255},
        {"maximum_bytes": 1025},
        {"minimum_length": 100, "maximum_length": 64},
        {"minimum_length": True},
        {"minimum_length": 15.0},
        {"maximum_length": "1024"},
        {"maximum_bytes": None},
    ],
)
def test_policy_below_the_system_floor_is_refused(values):
    with pytest.raises(PasswordPolicyConfigError):
        PasswordPolicy(**values)


def test_smallest_byte_limit_still_allows_64_four_byte_characters():
    policy = PasswordPolicy(maximum_bytes=256)

    validate_new_password("\U0001F600" * 64, DEFAULT_BLOCKLIST, policy)


def test_policy_of_another_type_is_refused():
    with pytest.raises(PasswordPolicyConfigError):
        validate_new_password(GOOD_PASSWORD, DEFAULT_BLOCKLIST, "default")


# LOCAL BLOCKLIST


@pytest.mark.parametrize("entry", COMMON_PASSWORDS)
def test_every_builtin_entry_is_blocked_unless_too_short_first(entry):
    assert DEFAULT_BLOCKLIST.is_blocked(entry) is True
    assert DEFAULT_BLOCKLIST.is_blocked(entry.upper()) is True


def test_builtin_entries_that_reach_the_blocklist_are_refused():
    with pytest.raises(PasswordPolicyViolation) as error:
        validate_new_password("PasswordPassword", DEFAULT_BLOCKLIST)
    assert error.value.reason == "blocklisted"

    with pytest.raises(PasswordPolicyViolation) as error:
        validate_new_password("1234567890123456", DEFAULT_BLOCKLIST)
    assert error.value.reason == "blocklisted"


def test_blocklist_checks_the_whole_password_only():
    assert DEFAULT_BLOCKLIST.is_blocked("passwordpassword") is True
    # A listed text inside a longer password is not a match
    assert DEFAULT_BLOCKLIST.is_blocked("passwordpassword!") is False
    assert DEFAULT_BLOCKLIST.is_blocked(" passwordpassword") is False
    assert DEFAULT_BLOCKLIST.is_blocked("xpasswordpassword") is False


def test_blocklist_does_not_trim():
    validate_new_password("passwordpassword ", DEFAULT_BLOCKLIST)


def test_every_builtin_entry_is_lowercase_and_non_empty():
    for entry in COMMON_PASSWORDS:
        assert entry == entry.casefold()
        assert len(entry) > 0


def test_custom_local_blocklist_uses_casefold():
    blocklist = LocalPasswordBlocklist(("Synthetic Blocked Phrase",))

    assert blocklist.is_blocked("SYNTHETIC BLOCKED PHRASE") is True
    assert blocklist.is_blocked("synthetic blocked phrase") is True
    assert blocklist.is_blocked("synthetic blocked phrase2") is False


def test_blocklist_for_a_huge_text_is_cheap_and_false():
    assert DEFAULT_BLOCKLIST.is_blocked("a" * 100000) is False


@pytest.mark.parametrize(
    "entries",
    [
        ["not", "a", "tuple"],
        ("ok", 5),
        ("ok", ""),
        ("a" * 1025,),
        ("x",) * 100001,
        None,
    ],
)
def test_invalid_blocklist_entries_are_refused(entries):
    with pytest.raises(PasswordPolicyConfigError):
        LocalPasswordBlocklist(entries)


def test_builtin_blocklist_is_not_claimed_to_be_a_breach_database():
    # The list is small on purpose and its text says so
    assert len(COMMON_PASSWORDS) < 100
    assert "NOT a breach database" in password_policy.__doc__


# INJECTED PROVIDER


def test_injected_provider_receives_the_whole_unchanged_password():
    provider = FakeBlocklist(False)

    validate_new_password(" " + GOOD_PASSWORD + " ", provider)

    assert provider.calls == [" " + GOOD_PASSWORD + " "]


def test_injected_provider_can_block():
    with pytest.raises(PasswordPolicyViolation) as error:
        validate_new_password(GOOD_PASSWORD, FakeBlocklist(True))
    assert error.value.reason == "blocklisted"


def test_missing_provider_refuses_the_password():
    with pytest.raises(BlocklistUnavailableError):
        validate_new_password(GOOD_PASSWORD, None)


def test_provider_error_refuses_the_password():
    provider = RaisingBlocklist(BlocklistProviderError("backend down"))

    with pytest.raises(BlocklistUnavailableError):
        validate_new_password(GOOD_PASSWORD, provider)


def test_unexpected_provider_error_refuses_the_password():
    # An unknown error is not caught and not turned into acceptance
    provider = RaisingBlocklist(RuntimeError("unexpected"))

    with pytest.raises(RuntimeError):
        validate_new_password(GOOD_PASSWORD, provider)


@pytest.mark.parametrize("answer", [None, 0, 1, "no", "", [], object()])
def test_unclear_provider_answer_refuses_the_password(answer):
    with pytest.raises(BlocklistUnavailableError):
        validate_new_password(GOOD_PASSWORD, FakeBlocklist(answer))


def test_provider_is_not_called_for_a_password_that_fails_the_cheap_checks():
    provider = FakeBlocklist(False)

    with pytest.raises(PasswordPolicyViolation):
        validate_new_password("short", provider)
    with pytest.raises(PasswordPolicyViolation):
        validate_new_password("a" * 2000, provider)

    assert provider.calls == []


def test_provider_failure_message_has_no_password_and_no_chain():
    provider = RaisingBlocklist(BlocklistProviderError(PASSWORD_MARKER))

    with pytest.raises(BlocklistUnavailableError) as error:
        validate_new_password(PASSWORD_MARKER + " padding text", provider)

    text = str(error.value) + repr(error.value)
    assert PASSWORD_MARKER not in text
    assert error.value.__context__ is None
    assert error.value.__cause__ is None


def test_violation_messages_do_not_contain_the_password():
    with pytest.raises(PasswordPolicyViolation) as error:
        validate_new_password(PASSWORD_MARKER + "\x00", DEFAULT_BLOCKLIST)

    text = str(error.value) + repr(error.value)
    assert PASSWORD_MARKER not in text


# NO ARGON2ID WORK FOR A REFUSED PASSWORD


@pytest.mark.parametrize(
    "password",
    [None, 12345, "short", "a" * 1025, "é" * 513, "a" * 20 + "\x00", "passwordpassword"],
)
def test_refused_password_does_not_start_argon2(hash_spy, password):
    with pytest.raises(PasswordPolicyViolation):
        hash_new_password(password, DEFAULT_BLOCKLIST)

    assert hash_spy == []


def test_provider_failure_does_not_start_argon2(hash_spy):
    with pytest.raises(BlocklistUnavailableError):
        hash_new_password(GOOD_PASSWORD, None)
    with pytest.raises(BlocklistUnavailableError):
        hash_new_password(GOOD_PASSWORD, RaisingBlocklist(BlocklistProviderError("x")))
    with pytest.raises(BlocklistUnavailableError):
        hash_new_password(GOOD_PASSWORD, FakeBlocklist(None))

    assert hash_spy == []


def test_accepted_password_is_hashed_once_and_verifies():
    stored = hash_new_password(GOOD_PASSWORD, DEFAULT_BLOCKLIST)

    assert stored.startswith("$argon2id$v=19$m=19456,t=2,p=1$")
    assert verify_password(GOOD_PASSWORD, stored) is True


def test_accepted_password_starts_exactly_one_argon2_operation(hash_spy):
    hash_new_password(GOOD_PASSWORD, DEFAULT_BLOCKLIST)

    assert len(hash_spy) == 1


# PRIVACY AND STATELESSNESS


def test_policy_check_emits_no_log_records(caplog):
    caplog.set_level(logging.DEBUG)

    validate_new_password(GOOD_PASSWORD, DEFAULT_BLOCKLIST)
    with pytest.raises(PasswordPolicyViolation):
        validate_new_password("short", DEFAULT_BLOCKLIST)
    with pytest.raises(PasswordPolicyViolation):
        validate_new_password("passwordpassword", DEFAULT_BLOCKLIST)

    assert len(caplog.records) == 0


def test_blocklist_keeps_no_per_password_state():
    blocklist = LocalPasswordBlocklist(("Synthetic Blocked Phrase",))
    before = dict(vars(blocklist))

    blocklist.is_blocked("some other synthetic password")
    blocklist.is_blocked("synthetic blocked phrase")

    assert vars(blocklist) == before
    assert type(blocklist._entries) is frozenset
