"""Password policy for NEW passwords and the blocklist interface (SEC-15).

The policy is checked when a password is created or changed. It is separate
from verify_password, which checks an EXISTING password against a stored hash.
A password that fails the policy never reaches Argon2id: validate_new_password
runs first and hash_new_password hashes only after it has passed.

Rules (NIST SP 800-63B-4 and OWASP):

- at least 15 characters (Unicode code points) and at least 64 allowed
- at most 1,024 UTF-8 bytes, checked before the text is encoded
- Unicode, spaces, special characters and long passphrases are allowed
- no composition rules and no periodic change
- no trimming, truncation or normalisation: the text is used as it was given,
  the same contract as passwords.py
- the whole password is checked against a blocklist

The policy is immutable. A configuration of an organisation or a sector may
make it stricter but never below the system floor: PasswordPolicy refuses
values that are weaker.

Blocklist: the interface is provider independent. The built-in provider is a
SMALL local list of common passwords. It is NOT a breach database and must not
be described as one. A later compromised-password provider has to run inside
the approved environment (a local or injected data set) and must never send a
plain password to an external service. If the provider is missing, fails or
gives an unclear answer, the password is refused: it is never accepted
unchecked.

Nothing here logs, stores or caches a password. There is no mutable state, so
the module is safe for serverless use. The error messages are fixed Finnish
texts without any input.
"""

from dataclasses import dataclass
from typing import Protocol

from carelog.security.passwords import DEFAULT_CONFIG
from carelog.security.passwords import MAX_PASSWORD_BYTES
from carelog.security.passwords import PasswordHashingConfig
from carelog.security.passwords import hash_password

# System floor of the policy. An organisation setting cannot go below it.
SYSTEM_MINIMUM_LENGTH = 15
SYSTEM_MINIMUM_MAX_LENGTH = 64

# One character takes up to 4 UTF-8 bytes. The byte limit must therefore allow
# 64 characters of any kind.
SYSTEM_MINIMUM_MAX_BYTES = 4 * SYSTEM_MINIMUM_MAX_LENGTH

# Resource bound of the blocklist.
MAX_BLOCKLIST_ENTRIES = 100000
MAX_BLOCKLIST_ENTRY_LENGTH = 1024

# Reason codes. The API layer maps them to its own responses.
REASON_INVALID_TYPE = "invalid_type"
REASON_TOO_SHORT = "too_short"
REASON_TOO_LONG = "too_long"
REASON_INVALID_CONTENT = "invalid_content"
REASON_BLOCKLISTED = "blocklisted"

# Fixed user-facing texts (Finnish).
MESSAGE_INVALID_TYPE = "Salasana on virheellinen."
MESSAGE_TOO_SHORT = "Salasana on liian lyhyt."
MESSAGE_TOO_LONG = "Salasana on liian pitkä."
MESSAGE_INVALID_CONTENT = "Salasana sisältää kiellettyjä merkkejä."
MESSAGE_BLOCKLISTED = "Salasana on liian yleinen tai heikko."
MESSAGE_PROVIDER_UNAVAILABLE = "Salasanan tarkistusta ei voitu tehdä."
MESSAGE_POLICY_CONFIG = "Salasanapolitiikan asetus on virheellinen."
MESSAGE_BLOCKLIST_CONFIG = "Estolistan asetus on virheellinen."

MESSAGES = {
    REASON_INVALID_TYPE: MESSAGE_INVALID_TYPE,
    REASON_TOO_SHORT: MESSAGE_TOO_SHORT,
    REASON_TOO_LONG: MESSAGE_TOO_LONG,
    REASON_INVALID_CONTENT: MESSAGE_INVALID_CONTENT,
    REASON_BLOCKLISTED: MESSAGE_BLOCKLISTED,
}

# Common passwords that are long enough for the minimum length. Short common
# passwords fail on length already. This is a small local list, not a breach
# database. All entries are lower case because the check uses casefold.
COMMON_PASSWORDS = (
    "passwordpassword",
    "password1234567",
    "password12345678",
    "password123456789",
    "123456789012345",
    "1234567890123456",
    "12345678901234567890",
    "qwertyuiopasdfgh",
    "qwertyuiopasdfghjkl",
    "qwertyqwertyqwerty",
    "iloveyouiloveyou",
    "administratoradmin",
    "adminadminadminadmin",
    "letmeinletmeinletmein",
    "welcomewelcomewelcome",
    "carelogcarelogcarelog",
    "changemechangeme",
    "abcdefghijklmnopqrstuvwxyz",
    "aaaaaaaaaaaaaaa",
    "000000000000000",
    "111111111111111",
)


class PasswordPolicyError(Exception):
    """Base class of the errors of the password policy."""


class PasswordPolicyConfigError(PasswordPolicyError):
    """A policy or blocklist setting is invalid or below the system floor."""


class PasswordPolicyViolation(PasswordPolicyError):
    """The new password does not meet the policy.

    reason is one of the REASON_ codes. The message is a fixed Finnish text.
    """

    def __init__(self, reason: str) -> None:
        message = MESSAGES.get(reason, MESSAGE_INVALID_TYPE)
        super().__init__(message)
        self.reason = reason


class BlocklistProviderError(PasswordPolicyError):
    """A blocklist provider could not give a trustworthy answer.

    Providers raise this error for a failure. The password is then refused.
    """


class BlocklistUnavailableError(PasswordPolicyError):
    """The blocklist is missing or failed, so the password was not checked."""


class PasswordBlocklistProvider(Protocol):
    """Provider independent blocklist interface.

    is_blocked gets the whole password and returns exactly True or False. It
    must not store, log or send the password. It raises BlocklistProviderError
    when it cannot answer. Any other result or error also refuses the
    password.
    """

    def is_blocked(self, password: str) -> bool: ...


def _is_plain_int(value: object) -> bool:
    return type(value) is int


@dataclass(frozen=True)
class PasswordPolicy:
    """Immutable policy limits. Values below the system floor are refused."""

    minimum_length: int = SYSTEM_MINIMUM_LENGTH
    maximum_length: int = MAX_PASSWORD_BYTES
    maximum_bytes: int = MAX_PASSWORD_BYTES

    def __post_init__(self) -> None:
        valid = True
        if not _is_plain_int(self.minimum_length):
            valid = False
        elif not _is_plain_int(self.maximum_length):
            valid = False
        elif not _is_plain_int(self.maximum_bytes):
            valid = False
        elif self.minimum_length < SYSTEM_MINIMUM_LENGTH:
            valid = False
        elif self.maximum_length < SYSTEM_MINIMUM_MAX_LENGTH:
            valid = False
        elif self.maximum_length > MAX_PASSWORD_BYTES:
            valid = False
        elif self.maximum_bytes < SYSTEM_MINIMUM_MAX_BYTES:
            valid = False
        elif self.maximum_bytes > MAX_PASSWORD_BYTES:
            valid = False
        elif self.minimum_length > self.maximum_length:
            valid = False

        # Raise here, outside of any except block.
        if not valid:
            raise PasswordPolicyConfigError(MESSAGE_POLICY_CONFIG)


DEFAULT_POLICY = PasswordPolicy()


class LocalPasswordBlocklist:
    """A local blocklist held in memory. It is not a breach database.

    Entries are compared with the whole password after casefold. There is no
    trimming. The set is immutable, so it can be built once at import time
    without per-user or per-invocation state.
    """

    def __init__(self, entries: tuple[str, ...] = COMMON_PASSWORDS) -> None:
        valid = True
        if type(entries) is not tuple:
            valid = False
        elif len(entries) > MAX_BLOCKLIST_ENTRIES:
            valid = False

        folded = []
        if valid:
            for entry in entries:
                if type(entry) is not str:
                    valid = False
                    break
                if len(entry) == 0:
                    valid = False
                    break
                if len(entry) > MAX_BLOCKLIST_ENTRY_LENGTH:
                    valid = False
                    break
                folded.append(entry.casefold())

        # Raise here, outside of any except block.
        if not valid:
            raise PasswordPolicyConfigError(MESSAGE_BLOCKLIST_CONFIG)

        self._entries = frozenset(folded)

    def is_blocked(self, password: str) -> bool:
        if type(password) is not str:
            raise BlocklistProviderError(MESSAGE_PROVIDER_UNAVAILABLE)
        if len(password) > MAX_PASSWORD_BYTES:
            # Longer than any entry: it cannot be in the list. The size is
            # bounded before casefold, so a huge text costs nothing.
            return False
        return password.casefold() in self._entries


DEFAULT_BLOCKLIST = LocalPasswordBlocklist()


def validate_new_password(
    password: object,
    blocklist: PasswordBlocklistProvider | None,
    policy: PasswordPolicy = DEFAULT_POLICY,
) -> None:
    """Raise if a new password does not meet the policy. Return None if it does.

    The order is: type, character count, UTF-8 byte count, content, blocklist.
    The cheap checks run first and no Argon2id work happens here.
    PasswordPolicyViolation means the password was refused. Other
    PasswordPolicyError subclasses mean the check could not be completed. In
    both cases the password must not be accepted.
    """
    if type(policy) is not PasswordPolicy:
        raise PasswordPolicyConfigError(MESSAGE_POLICY_CONFIG)

    if type(password) is not str:
        raise PasswordPolicyViolation(REASON_INVALID_TYPE)

    # The character count comes first, so a huge text is never encoded.
    length = len(password)
    if length < policy.minimum_length:
        raise PasswordPolicyViolation(REASON_TOO_SHORT)
    if length > policy.maximum_length:
        raise PasswordPolicyViolation(REASON_TOO_LONG)

    # NUL cannot be part of a password. Nothing else is restricted.
    if "\x00" in password:
        raise PasswordPolicyViolation(REASON_INVALID_CONTENT)

    encoded = None
    try:
        encoded = password.encode("utf-8")
    except UnicodeEncodeError:
        # A lone surrogate cannot be encoded. The error text is not kept.
        encoded = None
    if encoded is None:
        raise PasswordPolicyViolation(REASON_INVALID_CONTENT)
    if len(encoded) > policy.maximum_bytes:
        raise PasswordPolicyViolation(REASON_TOO_LONG)

    _check_blocklist(password, blocklist)


def _check_blocklist(
    password: str, blocklist: PasswordBlocklistProvider | None
) -> None:
    """Refuse the password unless the provider clearly says it is not blocked."""
    if blocklist is None:
        raise BlocklistUnavailableError(MESSAGE_PROVIDER_UNAVAILABLE)

    # The provider is injected, so only its own documented error is expected.
    # Any other error is not caught: it passes on and the password is not
    # accepted, because validate_new_password never returns.
    answer = None
    failed = False
    try:
        answer = blocklist.is_blocked(password)
    except BlocklistProviderError:
        failed = True

    # Raise here, outside of the except block, so no chain holds the text.
    if failed:
        raise BlocklistUnavailableError(MESSAGE_PROVIDER_UNAVAILABLE)
    if answer is True:
        raise PasswordPolicyViolation(REASON_BLOCKLISTED)
    if answer is not False:
        raise BlocklistUnavailableError(MESSAGE_PROVIDER_UNAVAILABLE)


def hash_new_password(
    password: object,
    blocklist: PasswordBlocklistProvider | None,
    policy: PasswordPolicy = DEFAULT_POLICY,
    config: PasswordHashingConfig = DEFAULT_CONFIG,
) -> str:
    """Return an Argon2id hash for a new password that passed the policy.

    The policy and the blocklist run before the hash, so a refused password
    never starts an Argon2id operation.
    """
    validate_new_password(password, blocklist, policy)
    return hash_password(password, config)
