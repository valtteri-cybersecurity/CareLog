"""Argon2id password hashing and verification (SEC-14, hardened in SEC-15).

This module only hashes and verifies. The policy for NEW passwords (minimum
length, blocklist) lives in password_policy.py. No normalisation is applied
here: the password is encoded to UTF-8 exactly as it was given.

Stored hashes use the PHC string format of Argon2id version 19:

    $argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>

The salt is always created here from the secure random source of the operating
system. A caller can never supply one.

A stored hash is untrusted input. verify_password parses it with a strict
parser BEFORE any Argon2 computation. Only the exact parameter profiles in
APPROVED_PROFILES are accepted, with the exact salt and output sizes of new
hashes, so a manipulated hash cannot force a large memory or time use and a
weak profile is never verified. A hash of another approved profile still
verifies, so that needs_rehash can ask for an upgrade after a successful
login.

Error contract:

    verify_password   True   only for a correct password
                      False  ONLY when the library reports VerifyMismatchError
                      raises InvalidPasswordError         unusable password
                      raises InvalidPasswordHashError     malformed, corrupt or
                                                          unapproved hash
                      raises PasswordResourceError        Python MemoryError
                      raises PasswordBackendError         any other backend
                                                          failure, including
                                                          an allocation failure
                                                          inside libargon2
                                                          (VerificationError)
    hash_password     raises PasswordServiceError subclasses
    needs_rehash      raises InvalidPasswordHashError for a bad hash

A failure is never a wrong password and never a success, so every error path
is fail-closed. The caller maps the errors to one external answer.

All messages are fixed strings. They never contain a password, a hash, a salt
or any other input. Exceptions are raised outside of except blocks, so they
carry no __context__ or __cause__ that could hold sensitive text.

Memory note: one Argon2id computation with the default profile allocates about
19 MiB (m=19456 KiB) and p=1 uses one lane, so a Lambda with 256-512 MB can run
it with headroom. Real p95/p99 timing must be benchmarked in the target Lambda
before production.

The module has no mutable state, caches, files, environment reads, threads or
import-time hashing, so it is safe for serverless use.
"""

import base64
import os
from dataclasses import dataclass

from argon2.exceptions import Argon2Error
from argon2.exceptions import InvalidHashError
from argon2.exceptions import VerifyMismatchError
from argon2.low_level import Type
from argon2.low_level import hash_secret
from argon2.low_level import verify_secret

# The errors that the Argon2 library can raise while hashing or verifying.
# They are listed by name on purpose: a broad "except Exception" is not allowed
# in the security modules. MemoryError is handled on its own, because it means
# resource exhaustion. Argon2Error also covers VerificationError and
# HashingError.
LIBRARY_ERRORS = (
    Argon2Error,
    ValueError,
    TypeError,
    OverflowError,
    RuntimeError,
    MemoryError,
    OSError,
)
BACKEND_ERRORS = (
    Argon2Error,
    ValueError,
    TypeError,
    OverflowError,
    RuntimeError,
    OSError,
)

# Approved minimum of the hashing profile (SEC-14). It is the default and the
# security floor: no profile below it is ever created or verified.
MINIMUM_MEMORY_COST_KIB = 19456
MINIMUM_TIME_COST = 2
MINIMUM_PARALLELISM = 1

# The only approved (memory KiB, time cost, parallelism) profiles. They are
# used for new hashes and for verification of stored hashes. The second one is
# the RFC 9106 second recommended profile. A new profile needs a reviewed
# change here. Every profile has at least the SEC-14 floor above.
APPROVED_PROFILES = (
    (19456, 2, 1),
    (65536, 3, 4),
)

# Upper bounds of the approved profiles. They are used only for documentation
# and for tests: a stored hash must match an approved profile exactly.
MAXIMUM_MEMORY_COST_KIB = 65536
MAXIMUM_TIME_COST = 3
MAXIMUM_PARALLELISM = 4

MAX_ENCODED_HASH_LENGTH = 255

# Output sizes of new hashes. A stored hash must have exactly these sizes.
SALT_BYTES = 16
HASH_BYTES = 32

# Resource limit for the password input. This is not a password policy.
MAX_PASSWORD_BYTES = 1024

# Format tokens of the only accepted hash format.
HASH_TYPE_TOKEN = "argon2id"
HASH_VERSION_TOKEN = "v=19"
MAX_DECIMAL_DIGITS = 10
DIGITS = "0123456789"
FIRST_PRINTABLE_ASCII = 0x21
LAST_PRINTABLE_ASCII = 0x7E

# Error messages are fixed so that no input can ever appear in them.
CONFIG_ERROR = "invalid password hashing configuration"
INVALID_PASSWORD_ERROR = "invalid password input"
INVALID_PASSWORD_HASH_ERROR = "invalid password hash"
HASHING_ERROR = "password hashing failed"
BACKEND_ERROR = "password backend failed"
RESOURCE_ERROR = "password backend resources exhausted"

# Internal results of one library verification.
OUTCOME_MATCH = "match"
OUTCOME_MISMATCH = "mismatch"
OUTCOME_CORRUPT = "corrupt"
OUTCOME_RESOURCE = "resource"
OUTCOME_BACKEND = "backend"


class PasswordServiceError(Exception):
    """Base class of the errors of the password service."""


class PasswordConfigError(PasswordServiceError):
    """The hashing configuration is invalid or below the approved minimum."""


class InvalidPasswordError(PasswordServiceError):
    """The password cannot be hashed because of its type, size or content."""


class InvalidPasswordHashError(PasswordServiceError):
    """The stored hash is malformed or outside the accepted bounds."""


class PasswordBackendError(PasswordServiceError):
    """The cryptographic backend failed. This is not a wrong password."""


class PasswordResourceError(PasswordBackendError):
    """The backend ran out of memory or a similar resource."""


class PasswordHashingError(PasswordBackendError):
    """The hashing library failed unexpectedly."""


def _is_plain_int(value: object) -> bool:
    """Return True for an int that is not a bool."""
    return type(value) is int


def _is_approved_profile(
    memory_cost_kib: int, time_cost: int, parallelism: int
) -> bool:
    """Return True when the values are exactly one approved profile."""
    for profile in APPROVED_PROFILES:
        if profile[0] != memory_cost_kib:
            continue
        if profile[1] != time_cost:
            continue
        if profile[2] != parallelism:
            continue
        return True
    return False


@dataclass(frozen=True)
class PasswordHashingConfig:
    """Argon2id cost parameters for new hashes."""

    memory_cost_kib: int = MINIMUM_MEMORY_COST_KIB
    time_cost: int = MINIMUM_TIME_COST
    parallelism: int = MINIMUM_PARALLELISM

    def __post_init__(self) -> None:
        valid = True
        if not _is_plain_int(self.memory_cost_kib):
            valid = False
        elif not _is_plain_int(self.time_cost):
            valid = False
        elif not _is_plain_int(self.parallelism):
            valid = False
        elif not _is_approved_profile(
            self.memory_cost_kib, self.time_cost, self.parallelism
        ):
            valid = False

        # Raise here, outside of any except block.
        if not valid:
            raise PasswordConfigError(CONFIG_ERROR)


DEFAULT_CONFIG = PasswordHashingConfig()


@dataclass(frozen=True)
class _ParsedHash:
    """Checked values of a stored hash. It never holds salt or hash bytes."""

    memory_cost_kib: int
    time_cost: int
    parallelism: int
    salt_bytes: int
    hash_bytes: int


def hash_password(
    password: str, config: PasswordHashingConfig = DEFAULT_CONFIG
) -> str:
    """Return a new Argon2id PHC string for a password."""
    if type(config) is not PasswordHashingConfig:
        raise PasswordConfigError(CONFIG_ERROR)

    password_bytes = _encode_password(password)
    if password_bytes is None:
        raise InvalidPasswordError(INVALID_PASSWORD_ERROR)

    # The salt comes from the secure random source of the operating system.
    # If it fails, the error is passed on, because a hash must never be
    # created with a weaker salt.
    salt = os.urandom(SALT_BYTES)

    encoded_bytes = None
    failed = False
    try:
        encoded_bytes = hash_secret(
            secret=password_bytes,
            salt=salt,
            time_cost=config.time_cost,
            memory_cost=config.memory_cost_kib,
            parallelism=config.parallelism,
            hash_len=HASH_BYTES,
            type=Type.ID,
        )
    except LIBRARY_ERRORS:
        # Only record the failure here. Raising below keeps the library error
        # out of the exception chain.
        failed = True

    if failed:
        raise PasswordHashingError(HASHING_ERROR)
    return encoded_bytes.decode("ascii")


def check_password_input(password: object) -> None:
    """Raise InvalidPasswordError for a password that cannot be used.

    It applies the input rules of hash and verify and starts no Argon2 work.
    """
    if _encode_password(password) is None:
        raise InvalidPasswordError(INVALID_PASSWORD_ERROR)


def verify_password(password: str, encoded_hash: str) -> bool:
    """Return True for a correct password, False only for a wrong one.

    False means that the library reported VerifyMismatchError and nothing
    else. Every other problem raises a typed error (see the error contract in
    the module text), so a failure can never look like a wrong password or a
    success. The password and the hash are checked before any Argon2 work.
    """
    password_bytes = _encode_password(password)
    if password_bytes is None:
        raise InvalidPasswordError(INVALID_PASSWORD_ERROR)

    parsed = _parse_encoded_hash(encoded_hash)
    if parsed is None:
        raise InvalidPasswordHashError(INVALID_PASSWORD_HASH_ERROR)

    # All checks passed, so the original text is now safe to hand over. Only
    # the outcome is recorded inside the except blocks. The errors are raised
    # below, so the library error stays out of the exception chain.
    outcome = OUTCOME_BACKEND
    try:
        matched = verify_secret(
            encoded_hash.encode("ascii"), password_bytes, Type.ID
        )
        if matched is True:
            outcome = OUTCOME_MATCH
    except VerifyMismatchError:
        outcome = OUTCOME_MISMATCH
    except InvalidHashError:
        outcome = OUTCOME_CORRUPT
    except MemoryError:
        outcome = OUTCOME_RESOURCE
    except BACKEND_ERRORS:
        outcome = OUTCOME_BACKEND

    if outcome == OUTCOME_MATCH:
        return True
    if outcome == OUTCOME_MISMATCH:
        return False
    if outcome == OUTCOME_CORRUPT:
        raise InvalidPasswordHashError(INVALID_PASSWORD_HASH_ERROR)
    if outcome == OUTCOME_RESOURCE:
        raise PasswordResourceError(RESOURCE_ERROR)
    raise PasswordBackendError(BACKEND_ERROR)


def needs_rehash(
    encoded_hash: str, config: PasswordHashingConfig = DEFAULT_CONFIG
) -> bool:
    """Return True when a valid hash does not match the given profile.

    Call this only after verify_password has returned True.
    """
    if type(config) is not PasswordHashingConfig:
        raise PasswordConfigError(CONFIG_ERROR)

    parsed = _parse_encoded_hash(encoded_hash)
    if parsed is None:
        raise InvalidPasswordHashError(INVALID_PASSWORD_HASH_ERROR)

    if parsed.memory_cost_kib != config.memory_cost_kib:
        return True
    if parsed.time_cost != config.time_cost:
        return True
    if parsed.parallelism != config.parallelism:
        return True
    if parsed.salt_bytes != SALT_BYTES:
        return True
    if parsed.hash_bytes != HASH_BYTES:
        return True
    return False


def _encode_password(password: object) -> bytes | None:
    """Return the UTF-8 bytes of a usable password or None."""
    if type(password) is not str:
        return None
    if len(password) == 0:
        return None
    # Every character needs at least one byte, so a longer text is too large.
    # This avoids encoding a huge text.
    if len(password) > MAX_PASSWORD_BYTES:
        return None
    if "\x00" in password:
        return None

    password_bytes = None
    try:
        password_bytes = password.encode("utf-8")
    except UnicodeEncodeError:
        # A lone surrogate cannot be encoded. The error text is not kept.
        password_bytes = None

    if password_bytes is None:
        return None
    if len(password_bytes) > MAX_PASSWORD_BYTES:
        return None
    return password_bytes


def _parse_encoded_hash(encoded_hash: object) -> _ParsedHash | None:
    """Return the checked values of an Argon2id hash or None.

    This runs before any Argon2 computation. It checks the exact format, the
    approved cost profile and the sizes of salt and hash.
    """
    if type(encoded_hash) is not str:
        return None
    if len(encoded_hash) == 0:
        return None
    if len(encoded_hash) > MAX_ENCODED_HASH_LENGTH:
        return None

    # Only visible ASCII characters are allowed. This rejects whitespace,
    # control characters, NUL and non-ASCII text.
    for character in encoded_hash:
        code = ord(character)
        if code < FIRST_PRINTABLE_ASCII:
            return None
        if code > LAST_PRINTABLE_ASCII:
            return None

    # A valid hash starts with "$", so the first part is empty.
    parts = encoded_hash.split("$")
    if len(parts) != 6:
        return None
    if parts[0] != "":
        return None
    if parts[1] != HASH_TYPE_TOKEN:
        return None
    if parts[2] != HASH_VERSION_TOKEN:
        return None

    cost_values = _parse_cost_token(parts[3])
    if cost_values is None:
        return None
    memory_cost_kib = cost_values[0]
    time_cost = cost_values[1]
    parallelism = cost_values[2]

    # Only an exactly approved profile is accepted, so memory, time and
    # parallelism of a manipulated hash can never exceed the approved cost.
    if not _is_approved_profile(memory_cost_kib, time_cost, parallelism):
        return None

    salt = _decode_unpadded_base64(parts[4])
    if salt is None:
        return None
    if len(salt) != SALT_BYTES:
        return None

    hash_value = _decode_unpadded_base64(parts[5])
    if hash_value is None:
        return None
    if len(hash_value) != HASH_BYTES:
        return None

    return _ParsedHash(
        memory_cost_kib=memory_cost_kib,
        time_cost=time_cost,
        parallelism=parallelism,
        salt_bytes=len(salt),
        hash_bytes=len(hash_value),
    )


def _parse_cost_token(token: str) -> tuple[int, int, int] | None:
    """Return (m, t, p) from the text "m=<n>,t=<n>,p=<n>" or None."""
    fields = token.split(",")
    if len(fields) != 3:
        return None

    names = ("m=", "t=", "p=")
    values = []
    index = 0
    for name in names:
        field_text = fields[index]
        index += 1
        if not field_text.startswith(name):
            return None
        number_text = field_text[len(name) :]
        number = _parse_decimal(number_text)
        if number is None:
            return None
        values.append(number)

    return (values[0], values[1], values[2])


def _parse_decimal(text: str) -> int | None:
    """Return a canonical unsigned decimal number or None."""
    if len(text) == 0:
        return None
    if len(text) > MAX_DECIMAL_DIGITS:
        return None
    for character in text:
        if character not in DIGITS:
            return None
    # Leading zeros are not canonical.
    if len(text) > 1 and text[0] == "0":
        return None
    return int(text)


def _decode_unpadded_base64(text: str) -> bytes | None:
    """Return the bytes of canonical base64 text without padding or None."""
    if len(text) == 0:
        return None
    if "=" in text:
        return None

    remainder = len(text) % 4
    if remainder == 1:
        return None
    padding = ""
    if remainder == 2:
        padding = "=="
    if remainder == 3:
        padding = "="

    decoded = None
    try:
        decoded = base64.b64decode(text + padding, validate=True)
    except ValueError:
        # Invalid text is reported as None below, outside of this block.
        decoded = None

    if decoded is None:
        return None

    # The last character can have unused bits, so several texts could decode
    # to the same bytes. Accept only the text that the encoder would produce.
    canonical = base64.b64encode(decoded).decode("ascii").rstrip("=")
    if canonical != text:
        return None
    return decoded
