"""Local password credential verification and dummy verification (SEC-15).

This module sits on top of the credential row of SEC-13 (password_credentials)
and the Argon2id service of SEC-14. It does not read the database, look up a
user or log anyone in. A later login service reads the row with the "auth"
database capability and passes it here.

verify_credential answers one question: does this password match the local
credential row? The answer is True only when ALL of these hold:

- the password is a usable text (checked before any Argon2 work)
- a row exists and its verifier is not NULL
- verifier_format is exactly "argon2id"
- the verifier is a well formed hash of an approved Argon2id profile
- the library reports a match

Everything else is a refusal. A legacy verifier is never verified, there is no
legacy fallback and no automatic migration. NULL, unknown, corrupt and
unsupported credentials all run the same dummy verification, so a caller sees
one computation path for unknown users and for accounts without an approved
local verifier. The dummy verification can never succeed.

External semantics for the login service: use only "authenticated". Every
False result, whatever the reason, must produce the same response, so the
response does not show whether an account exists. The reason code is for
internal, secret-free use only and must not be sent to the client. A backend
or resource failure raises PasswordBackendError: it is not a wrong password
and not a success, and the login service must map it to one generic failure
for every account.

Limits: this module does not hide timing differences completely. Both paths
run one Argon2id verification with the same approved profile, but the unit
tests only check which operations run, not timing. Distributed rate limiting
belongs to a later phase and wraps calls to this module. One verification
allocates about 19 MiB (m=19456 KiB) and the dummy verification costs the same,
so a concurrency limit of the later phase must count both.

The module has no state, cache, file access, lock or thread. It is safe for
serverless use. The dummy verifier is a constant and is never created per
login attempt.
"""

from collections.abc import Mapping
from dataclasses import dataclass

from carelog.security.passwords import DEFAULT_CONFIG
from carelog.security.passwords import InvalidPasswordError
from carelog.security.passwords import InvalidPasswordHashError
from carelog.security.passwords import PasswordHashingConfig
from carelog.security.passwords import check_password_input
from carelog.security.passwords import needs_rehash
from carelog.security.passwords import verify_password

# The only verifier format that can be verified.
ARGON2ID_FORMAT = "argon2id"

# A constant verifier of the approved default profile. It was made once from a
# random secret that was thrown away. It belongs to no account and no real
# password. It is never used to authenticate anybody.
DUMMY_VERIFIER = (
    "$argon2id$v=19$m=19456,t=2,p=1$"
    "9l1KyQrl5gF0XqGsCMyG9A$lBZ1A8tXEqxMn2d9lThWxuG2++MQJHiTtJj998jsAy4"
)

# Internal reason codes. They are not for the client.
REASON_VERIFIED = "verified"
REASON_MISMATCH = "mismatch"
REASON_INVALID_INPUT = "invalid_input"
REASON_NO_CREDENTIAL = "no_credential"
REASON_NO_VERIFIER = "no_verifier"
REASON_UNSUPPORTED_FORMAT = "unsupported_format"
REASON_CORRUPT_VERIFIER = "corrupt_verifier"


@dataclass(frozen=True)
class CredentialVerification:
    """Result of one credential check.

    authenticated is the only value that may decide a login. reason is for
    internal use. needs_rehash is True only after a successful verification
    with a hash that is not in the current profile.
    """

    authenticated: bool
    reason: str
    needs_rehash: bool


def verify_dummy_password(password: object) -> bool:
    """Run one Argon2id verification against the constant dummy verifier.

    The result is always False. The backend answer is not used: even a
    matching password cannot succeed. A backend or resource failure raises
    PasswordBackendError, it is never taken as success. An unusable password
    raises InvalidPasswordError before any Argon2 work, like a real check.
    """
    verify_password(password, DUMMY_VERIFIER)
    return False


def verify_credential(
    password: object,
    credential: Mapping | None,
    config: PasswordHashingConfig = DEFAULT_CONFIG,
) -> CredentialVerification:
    """Check a password against a credential row and return the result.

    credential is the row of select_password_credential or None when the
    account has no password sign-in. Do not pass a row of another account.
    """
    # An unusable password is refused before any Argon2 work, whether or not
    # a credential exists, so it cannot be used to tell accounts apart.
    invalid_input = False
    try:
        check_password_input(password)
    except InvalidPasswordError:
        invalid_input = True
    if invalid_input:
        return CredentialVerification(False, REASON_INVALID_INPUT, False)

    reason = _find_refusal_reason(credential)
    if reason is not None:
        # The same computation path for every credential that cannot be
        # verified. The result of the dummy verification is not used.
        verify_dummy_password(password)
        return CredentialVerification(False, reason, False)

    verifier = credential["verifier"]

    corrupt = False
    matched = False
    try:
        matched = verify_password(password, verifier)
    except InvalidPasswordHashError:
        corrupt = True
    if corrupt:
        verify_dummy_password(password)
        return CredentialVerification(False, REASON_CORRUPT_VERIFIER, False)

    if not matched:
        return CredentialVerification(False, REASON_MISMATCH, False)

    rehash = needs_rehash(verifier, config)
    return CredentialVerification(True, REASON_VERIFIED, rehash)


def _find_refusal_reason(credential: object) -> str | None:
    """Return why a credential row cannot be verified, or None if it can."""
    if credential is None:
        return REASON_NO_CREDENTIAL
    if not isinstance(credential, Mapping):
        return REASON_NO_CREDENTIAL

    verifier = credential.get("verifier")
    if verifier is None:
        return REASON_NO_VERIFIER

    # The format is checked BEFORE the hash is parsed or verified. A legacy
    # or unknown format is never verified.
    if credential.get("verifier_format") != ARGON2ID_FORMAT:
        return REASON_UNSUPPORTED_FORMAT
    if type(verifier) is not str:
        return REASON_CORRUPT_VERIFIER
    return None
