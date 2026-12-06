"""Tests for the TOTP service (SEC-25), carelog.security.totp.

No database. Every secret is synthetic. The RFC 6238 vectors are the published
HMAC-SHA256 test values (8 digits, 32 byte seed).
"""

from datetime import datetime
from datetime import timedelta
from datetime import timezone

import pytest

from carelog.security import totp

RFC_SEED = b"12345678901234567890123456789012"
RFC_VECTORS = (
    (59, "46119246"),
    (1111111109, "68084774"),
    (1111111111, "67062674"),
    (1234567890, "91819424"),
    (2000000000, "90698825"),
    (20000000000, "77737706"),
)
SEED = bytes(range(1, 33))
NOON = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)


def moment_of_step(step, offset_seconds=0):
    return datetime.fromtimestamp(step * 30 + offset_seconds, tz=timezone.utc)


@pytest.mark.parametrize("unix_time,expected", RFC_VECTORS)
def test_rfc_6238_sha256_vectors(unix_time, expected):
    step = unix_time // 30

    assert totp.compute_totp(RFC_SEED, step, 8) == expected


def test_default_code_has_six_digits_and_keeps_leading_zeros():
    found_leading_zero = False
    for step in range(2000):
        code = totp.compute_totp(SEED, step)
        assert len(code) == 6
        assert code.isdigit()
        if code.startswith("0"):
            found_leading_zero = True

    assert found_leading_zero


def test_generated_secrets_are_32_bytes_and_distinct():
    first = totp.generate_totp_secret()
    second = totp.generate_totp_secret()

    assert len(first) == 32
    assert len(second) == 32
    assert first != second


def test_time_step_uses_30_second_steps_of_the_injected_moment():
    assert totp.get_time_step(moment_of_step(100)) == 100
    assert totp.get_time_step(moment_of_step(100, 29)) == 100
    assert totp.get_time_step(moment_of_step(100, 30)) == 101


def test_time_step_refuses_naive_and_offset_moments():
    with pytest.raises(ValueError):
        totp.get_time_step(datetime(2026, 12, 6, 12, 0, 0))
    offset = timezone(timedelta(hours=2))
    with pytest.raises(ValueError):
        totp.get_time_step(datetime(2026, 12, 6, 12, 0, 0, tzinfo=offset))
    with pytest.raises(ValueError):
        totp.get_time_step("2026-12-06")


def test_current_code_matches_its_step():
    step = totp.get_time_step(NOON)
    code = totp.compute_totp(SEED, step)

    assert totp.find_matching_step(SEED, code, NOON) == step


def test_window_accepts_one_step_before_and_after_only():
    step = totp.get_time_step(NOON)

    before = totp.compute_totp(SEED, step - 1)
    after = totp.compute_totp(SEED, step + 1)
    too_old = totp.compute_totp(SEED, step - 2)
    too_new = totp.compute_totp(SEED, step + 2)

    assert totp.find_matching_step(SEED, before, NOON) == step - 1
    assert totp.find_matching_step(SEED, after, NOON) == step + 1
    assert totp.find_matching_step(SEED, too_old, NOON) is None
    assert totp.find_matching_step(SEED, too_new, NOON) is None


def test_expired_code_is_rejected_after_the_clock_moves_on():
    step = totp.get_time_step(NOON)
    code = totp.compute_totp(SEED, step)
    later = NOON + timedelta(seconds=30 * 3)

    assert totp.find_matching_step(SEED, code, later) is None


def test_window_cannot_be_widened_beyond_the_maximum():
    with pytest.raises(ValueError):
        totp.find_matching_step(SEED, "123456", NOON, window_steps=2)
    with pytest.raises(ValueError):
        totp.get_step_bounds(NOON, window_steps=-1)


def test_step_bounds_follow_the_window():
    step = totp.get_time_step(NOON)

    assert totp.get_step_bounds(NOON) == (step - 1, step + 1)
    assert totp.get_step_bounds(NOON, 0) == (step, step)


def test_step_bounds_never_go_below_zero():
    assert totp.get_step_bounds(moment_of_step(0)) == (0, 1)


@pytest.mark.parametrize(
    "bad_code",
    [None, 123456, b"123456", "", "12345", "1234567", "12345a", " 123456", "123456\n", "１２３４５６"],
)
def test_malformed_codes_give_none(bad_code):
    assert totp.find_matching_step(SEED, bad_code, NOON) is None


def test_wrong_code_gives_none():
    step = totp.get_time_step(NOON)
    code = totp.compute_totp(SEED, step)
    wrong = str((int(code) + 1) % 1000000).zfill(6)

    assert totp.find_matching_step(SEED, wrong, NOON) is None


def test_secret_must_be_32_bytes():
    for bad_secret in (None, "secret", b"", b"short", bytes(31), bytes(33)):
        with pytest.raises((TypeError, ValueError)):
            totp.compute_totp(bad_secret, 1)


def test_digits_are_limited():
    with pytest.raises(ValueError):
        totp.compute_totp(SEED, 1, 5)
    with pytest.raises(ValueError):
        totp.compute_totp(SEED, 1, 9)


def test_negative_steps_are_refused():
    with pytest.raises(ValueError):
        totp.compute_totp(SEED, -1)


def test_provisioning_uri_has_the_standard_parameters_and_no_account_data():
    uri = totp.build_provisioning_uri(SEED, "carelog-12", "CareLog")

    assert uri.startswith("otpauth://totp/CareLog:carelog-12?secret=")
    assert "&issuer=CareLog" in uri
    assert "&algorithm=SHA256" in uri
    assert "&digits=6" in uri
    assert "&period=30" in uri


def test_provisioning_uri_refuses_unsafe_labels():
    for account_name, issuer in (("", "CareLog"), ("a:b", "CareLog"), ("a", "A:B"), ("a", ""), (1, "x")):
        with pytest.raises(ValueError):
            totp.build_provisioning_uri(SEED, account_name, issuer)


def test_module_uses_no_sha1_and_no_global_state():
    source = open(totp.__file__, encoding="utf-8").read()

    # The docstring may explain why SHA-1 is not offered. Only its use counts.
    assert "hashlib.sha1" not in source
    assert "sha1(" not in source.lower()
    assert "hashlib.sha256" in source
    assert "global " not in source
