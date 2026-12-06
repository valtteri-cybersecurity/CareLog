"""TOTP, RFC 6238 on top of HOTP, RFC 4226 (SEC-25).

The service is independent of any API, database or key service. It only
computes and checks one-time codes from a secret that the caller provides. It
keeps no state: the clock is a value that is passed in, and the replay
protection (a time step is accepted only once) lives in the database (see
mfa_service). No third-party library and no own cryptographic algorithm is
used: the only primitive is HMAC from the standard library, as RFC 6238 says.

The approved profile (docs/security/cryptographic-standard.md): HMAC-SHA256, a
secret of 32 random bytes, six digits, a step of 30 seconds and at most one step
of clock difference to each side. Many consumer authenticator apps only support
HMAC-SHA1. The approved standard says that app support must be tested before
the feature is enabled, so SHA-1 is NOT offered here, and the compatibility of
real authenticator apps with SHA-256 stays an open decision of the production
phase. The RFC 6238 SHA-256 test vectors use eight digits, so the number of
digits is a parameter (six, seven or eight).

Codes are compared in constant time. A wrong format (type, length or a
character that is not an ASCII digit) is refused before any comparison.
"""

import base64
import hashlib
import hmac
import secrets
from datetime import datetime
from datetime import timedelta
from urllib.parse import quote

SECRET_BYTE_LENGTH = 32
TIME_STEP_SECONDS = 30
DEFAULT_DIGITS = 6
ALLOWED_DIGITS = (6, 7, 8)
# At most one step to each side, as the approved standard says.
MAX_WINDOW_STEPS = 1
DEFAULT_WINDOW_STEPS = 1
ALGORITHM_NAME = "SHA256"

SECRET_ERROR = "invalid TOTP secret"
STEP_ERROR = "invalid TOTP time step"
DIGITS_ERROR = "invalid TOTP digits"
WINDOW_ERROR = "invalid TOTP window"
TIME_ERROR = "invalid TOTP time"
URI_ERROR = "invalid TOTP provisioning values"

EPOCH_SECONDS_MAX = 2**60

DIGIT_CHARACTERS = "0123456789"


def generate_totp_secret() -> bytes:
    """Return a new secret of 256 bits from the secure random source."""
    secret = secrets.token_bytes(SECRET_BYTE_LENGTH)
    # A secret of only zero bytes means that the random source is broken.
    if secret == bytes(SECRET_BYTE_LENGTH):
        raise ValueError(SECRET_ERROR)
    return secret


def get_time_step(moment: datetime) -> int:
    """Return the time step number of an aware UTC datetime."""
    valid = True
    if type(moment) is not datetime:
        valid = False
    elif moment.tzinfo is None:
        valid = False
    elif moment.utcoffset() != timedelta(0):
        valid = False
    if not valid:
        raise ValueError(TIME_ERROR)

    seconds = int(moment.timestamp())
    if seconds < 0:
        raise ValueError(TIME_ERROR)
    return seconds // TIME_STEP_SECONDS


def compute_totp(secret: bytes, time_step: int, digits: int = DEFAULT_DIGITS) -> str:
    """Return the code of one time step as text with leading zeros."""
    _check_secret(secret)
    _check_step(time_step)
    _check_digits(digits)

    # RFC 4226 section 5.3: HMAC of the 8 byte counter, then dynamic
    # truncation to 31 bits.
    counter = time_step.to_bytes(8, "big")
    digest = hmac.new(secret, counter, hashlib.sha256).digest()
    offset = digest[-1] & 0x0F
    binary = (
        ((digest[offset] & 0x7F) << 24)
        | ((digest[offset + 1] & 0xFF) << 16)
        | ((digest[offset + 2] & 0xFF) << 8)
        | (digest[offset + 3] & 0xFF)
    )
    number = binary % (10**digits)
    return str(number).zfill(digits)


def find_matching_step(
    secret: bytes,
    code: object,
    moment: datetime,
    window_steps: int = DEFAULT_WINDOW_STEPS,
    digits: int = DEFAULT_DIGITS,
) -> int | None:
    """Return the time step that the code belongs to, or None.

    Only the steps from the current one minus window_steps to the current one
    plus window_steps are tried. Every candidate is compared in constant time
    and the loop never stops early, so the time does not show which step
    matched. A wrong format gives None. The caller must record the returned
    step durably before it accepts the code (replay protection).
    """
    _check_secret(secret)
    _check_digits(digits)
    _check_window(window_steps)
    current = get_time_step(moment)

    if not _has_valid_format(code, digits):
        return None

    matched = None
    step = current - window_steps
    last = current + window_steps
    while step <= last:
        if step >= 0:
            expected = compute_totp(secret, step, digits)
            if hmac.compare_digest(expected.encode("ascii"), code.encode("ascii")):
                matched = step
        step += 1
    return matched


def get_step_bounds(
    moment: datetime, window_steps: int = DEFAULT_WINDOW_STEPS
) -> tuple[int, int]:
    """Return the lowest and the highest time step that may be accepted now."""
    _check_window(window_steps)
    current = get_time_step(moment)
    lowest = current - window_steps
    if lowest < 0:
        lowest = 0
    return (lowest, current + window_steps)


def build_provisioning_uri(
    secret: bytes, account_name: str, issuer: str, digits: int = DEFAULT_DIGITS
) -> str:
    """Return the otpauth URI that authenticator apps read from a QR code.

    The account name must not be an email address or a name: use an opaque
    label, because the URI is shown to the user and may be stored by the app
    only. The URI contains the secret, so it must be shown once and never be
    logged or stored.
    """
    _check_secret(secret)
    _check_digits(digits)
    if type(account_name) is not str or type(issuer) is not str:
        raise ValueError(URI_ERROR)
    if not account_name or not issuer:
        raise ValueError(URI_ERROR)
    if ":" in issuer or ":" in account_name:
        raise ValueError(URI_ERROR)

    secret_text = base64.b32encode(secret).decode("ascii").rstrip("=")
    label = quote(issuer, safe="") + ":" + quote(account_name, safe="")
    return (
        "otpauth://totp/" + label
        + "?secret=" + secret_text
        + "&issuer=" + quote(issuer, safe="")
        + "&algorithm=" + ALGORITHM_NAME
        + "&digits=" + str(digits)
        + "&period=" + str(TIME_STEP_SECONDS)
    )


def step_start(time_step: int) -> datetime:
    """Return the start of a time step as a naive UTC value for tests."""
    _check_step(time_step)
    return datetime(1970, 1, 1) + timedelta(seconds=time_step * TIME_STEP_SECONDS)


def _has_valid_format(code: object, digits: int) -> bool:
    if type(code) is not str:
        return False
    if len(code) != digits:
        return False
    for character in code:
        if character not in DIGIT_CHARACTERS:
            return False
    return True


def _check_secret(secret: object) -> None:
    valid = True
    if type(secret) is not bytes:
        valid = False
    elif len(secret) != SECRET_BYTE_LENGTH:
        valid = False
    if not valid:
        raise ValueError(SECRET_ERROR)


def _check_step(time_step: object) -> None:
    valid = True
    if type(time_step) is not int:
        valid = False
    elif time_step < 0:
        valid = False
    elif time_step >= EPOCH_SECONDS_MAX:
        valid = False
    if not valid:
        raise ValueError(STEP_ERROR)


def _check_digits(digits: object) -> None:
    if type(digits) is not int:
        raise ValueError(DIGITS_ERROR)
    if digits not in ALLOWED_DIGITS:
        raise ValueError(DIGITS_ERROR)


def _check_window(window_steps: object) -> None:
    valid = True
    if type(window_steps) is not int:
        valid = False
    elif window_steps < 0:
        valid = False
    elif window_steps > MAX_WINDOW_STEPS:
        valid = False
    if not valid:
        raise ValueError(WINDOW_ERROR)
