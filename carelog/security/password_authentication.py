"""Password authentication service (SEC-16), in the security package.

This service checks a login identifier and a password against the local
password credential of an account. It does not know HTTP, creates no session
or token, does not check MFA and does not authorize access to any
organization. A later API layer calls it. It builds on the Argon2id service
(SEC-14), the credential verification and dummy verification (SEC-15) and the
authentication repositories and the append-only generation ledger (SEC-13,
migration 18).

Steps of authenticate_password:

1. Check types and sizes of the input. Unusable input is rejected before any
   database or Argon2 work.
2. Normalize the identifier: the existing email shape rules, then the
   database compares without letter case, like the unique index of users.
3. Account directory step: find the account id and its active flag with the
   application database account. That account can read no verifier.
4. Authentication snapshot step: with the "auth" database account read the
   user, the password credential and the current generation (the highest
   generation of the append-only ledger). This step runs for EVERY valid
   input. For an unknown or inactive account it reads the id 0, which no
   account has, and the rows are not used. So all valid inputs open the same
   connections and a failure of the "auth" connection looks the same for
   every identifier.
5. Verify with SEC-15: a real Argon2id verification, or the dummy
   verification when the account is unknown or inactive or has no usable
   approved verifier (NULL, legacy, unknown format, corrupt hash, a row of
   another account, a missing generation). A legacy hash is never verified.
6. Only after a successful verification, read the state again. The result is
   accepted only if the account is still active, and the credential (version,
   format and verifier) and the generation are exactly what they were when the
   credential was checked. Otherwise the outcome is a rejection.
7. Return a small immutable outcome.

No database connection is open while Argon2id runs, and no row is locked. Each
database step opens its own short connection, reads and closes it. The service
has no state, cache, file access, lock or thread, so it is safe for serverless
use. The factories passed in decide how a connection is made (a new short-lived
connection for every call).

Failure semantics for the API layer. There are only three ways out (a wrong
password hashing configuration raises PasswordConfigError before any work, for
every input, so it is a deployment error and reveals nothing about accounts):

- authenticated: outcome.authenticated is True and outcome.result is set.
- rejected: outcome.authenticated is False. Unknown account, wrong password,
  inactive account, missing, NULL, legacy or corrupt verifier, stale state and
  unusable input are ALL the same for the client: use outcome.external_code
  (EXTERNAL_REJECTED) and nothing else. outcome.reason is an internal
  secret-free code for a later audit layer. It must never be sent to the client
  and never be written to a log together with the identifier.
- AuthenticationUnavailableError: a database or cryptographic service failure.
  It is never a wrong password and never a success. The API layer maps it to
  one generic temporary failure (EXTERNAL_UNAVAILABLE) that does not depend on
  the account. The service does not retry, because a retry repeats the costly
  Argon2id work: a retry decision belongs to the caller and its rate limiting.

Contract for SEC-17 (session creation). A success here is NOT a session, and
not an authorization to use any protected resource. The result says only that
this password matched the credential version and generation named in it at
one moment. Session creation must, in ONE database transaction, check again
that the account is active, that the credential still has result.credential_id
and result.credential_version (the version restarts when a credential is
deleted and created again, so the id is needed) and that the highest
generation of the account is still result.auth_generation, and insert the
session with that generation. If any
of these changed, no session is created. Because the result has
mfa_required=True, session creation must also apply the MFA and account
activation requirements. A global role of a user (admin or worker) is not a
tenant permission and is not part of this result. Organization membership and
tenant authorization come from a later SecurityContext.

Rehash. The result can say rehash_required after a successful verification
with an approved hash of an old profile. This service never writes. A later
approved phase may replace the verifier with update_password_credential only
as a compare-and-set on result.credential_id and result.credential_version,
and only if the generation is still result.auth_generation, all in one
transaction. If any of them changed, the rehash is dropped. Only a result
made in this process by authenticate_password may be used for this.

Rate limiting. A later distributed rate limiter must run BEFORE this service
is called: use login_rate_limit_key to derive its key. One call costs
one Argon2id verification (about 19 MiB), also for unknown accounts, so the
limiter must count every call. Use login_rate_limit_key for the key: it is the
same for every letter case of an address. This module has no artificial
delays. The connection factories must raise only psycopg errors,
DatabaseConnectionError or ConfigurationError, the API layer wraps others.

Privacy. Passwords, verifiers and identifiers are never put into results,
reasons, errors or logs. Messages are fixed strings. Errors are raised outside
of except blocks, so no driver error or SQL detail is chained to them.
"""

from collections.abc import Callable
from dataclasses import dataclass

import psycopg

from carelog.config.errors import ConfigurationError
from carelog.config.errors import DatabaseConnectionError
from carelog.database.repositories.auth_statement import AuthStatementError
from carelog.database.repositories.select_account_auth_state import (
    select_account_auth_state,
)
from carelog.database.repositories.select_login_account import select_login_account
from carelog.database.repositories.select_password_credential import (
    select_password_credential,
)
from carelog.database.repositories.select_user import select_user
from carelog.security.credential_verification import REASON_CORRUPT_VERIFIER
from carelog.security.credential_verification import REASON_INVALID_INPUT
from carelog.security.credential_verification import REASON_MISMATCH
from carelog.security.credential_verification import REASON_NO_CREDENTIAL
from carelog.security.credential_verification import REASON_NO_VERIFIER
from carelog.security.credential_verification import REASON_UNSUPPORTED_FORMAT
from carelog.security.credential_verification import REASON_VERIFIED
from carelog.security.credential_verification import CredentialVerification
from carelog.security.credential_verification import verify_credential
from carelog.security.passwords import DEFAULT_CONFIG
from carelog.security.passwords import InvalidPasswordError
from carelog.security.passwords import PasswordConfigError
from carelog.security.passwords import PasswordHashingConfig
from carelog.security.passwords import PasswordServiceError
from carelog.security.passwords import check_password_input
from carelog.services.exceptions import InputValidationError
from carelog.services.users import validate_email

# Internal reason codes added by this service. The codes of SEC-15 are used
# too. All are for internal, secret-free use and are never sent to a client.
REASON_UNKNOWN_ACCOUNT = "unknown_account"
REASON_INACTIVE_ACCOUNT = "inactive_account"
REASON_INTEGRITY_ERROR = "integrity_error"
REASON_STALE_STATE = "stale_state"

# What the API layer may tell a client.
EXTERNAL_AUTHENTICATED = "authenticated"
EXTERNAL_REJECTED = "invalid_credentials"
EXTERNAL_UNAVAILABLE = "temporarily_unavailable"

# Internal codes of AuthenticationUnavailableError.
UNAVAILABLE_DATABASE = "database"
UNAVAILABLE_CRYPTO = "crypto"

# An id that no account has. Used to run the snapshot step for every input.
NO_ACCOUNT_ID = 0

CONFIG_ERROR = "invalid password hashing configuration"
UNAVAILABLE_ERROR = "password authentication is unavailable"
RESULT_ERROR = "invalid password authentication result"

# Resource limit of the raw identifier text, before it is stripped.
MAX_IDENTIFIER_INPUT_LENGTH = 1024

# Errors that mean the database or its connection settings failed. They are
# never a wrong password.
DATABASE_ERRORS = (
    psycopg.Error,
    AuthStatementError,
    DatabaseConnectionError,
    ConfigurationError,
    OSError,
)


class AuthenticationUnavailableError(Exception):
    """The database or the cryptographic service failed.

    This is not a wrong password and not a success. The message is fixed and
    code is one of the UNAVAILABLE_ codes. The API layer gives the same answer
    for every account.
    """

    external_code = EXTERNAL_UNAVAILABLE

    def __init__(self, code: str) -> None:
        super().__init__(UNAVAILABLE_ERROR)
        self.code = code

    def __reduce__(self) -> tuple[type, tuple[str]]:
        # Copying must keep the code, which is not part of args.
        return (AuthenticationUnavailableError, (self.code,))


@dataclass(frozen=True, slots=True)
class PasswordAuthenticationResult:
    """What the next authentication step may know after a password check.

    It holds no password, verifier, name, email, role or database row. It is
    not a session and does not authorize anything (see the module text).
    """

    user_id: int
    auth_generation: int
    credential_id: int
    credential_version: int
    password_verified: bool
    mfa_required: bool
    rehash_required: bool

    def __post_init__(self) -> None:
        valid = True
        if type(self.user_id) is not int:
            valid = False
        elif type(self.auth_generation) is not int:
            valid = False
        elif type(self.credential_id) is not int:
            valid = False
        elif type(self.credential_version) is not int:
            valid = False
        elif self.password_verified is not True:
            valid = False
        elif self.mfa_required is not True:
            # A password alone never completes authentication.
            valid = False
        elif type(self.rehash_required) is not bool:
            valid = False

        # Raise here, outside of any except block.
        if not valid:
            raise ValueError(RESULT_ERROR)


@dataclass(frozen=True, slots=True)
class PasswordAuthenticationOutcome:
    """The answer of authenticate_password: a success or a rejection."""

    reason: str
    result: PasswordAuthenticationResult | None

    def __post_init__(self) -> None:
        valid = True
        if self.reason not in INTERNAL_REASONS:
            valid = False
        elif self.reason == REASON_VERIFIED:
            if type(self.result) is not PasswordAuthenticationResult:
                valid = False
        elif self.result is not None:
            valid = False

        if not valid:
            raise ValueError(RESULT_ERROR)

    @property
    def authenticated(self) -> bool:
        return self.result is not None

    @property
    def external_code(self) -> str:
        # The only value that may reach a client. It does not depend on why
        # a rejection happened.
        if self.result is not None:
            return EXTERNAL_AUTHENTICATED
        return EXTERNAL_REJECTED


def normalize_login_identifier(identifier: object) -> str | None:
    """Return the normalized login identifier or None for unusable input.

    It applies the email rules of user administration (type, null character,
    valid text, no whitespace inside, one '@', length). The letter case is
    kept: the database compares without it. A rate limiter must NOT use this
    for its key: it is case sensitive. Use login_rate_limit_key.
    """
    if type(identifier) is not str:
        return None
    if len(identifier) > MAX_IDENTIFIER_INPUT_LENGTH:
        return None

    normalized = None
    try:
        normalized = validate_email(identifier)
    except InputValidationError:
        normalized = None

    return normalized


def login_rate_limit_key(identifier: object) -> str | None:
    """Return the key for rate limiting login attempts, or None.

    Every letter case of an address gives the same key, so a limit per account
    cannot be bypassed with case variants. It is the identifier itself: a
    later limiter must store it only as a keyed digest.
    """
    normalized = normalize_login_identifier(identifier)
    if normalized is None:
        return None
    return normalized.lower()


def authenticate_password(
    identifier: object,
    password: object,
    directory_connect: Callable,
    auth_connect: Callable,
    config: PasswordHashingConfig = DEFAULT_CONFIG,
) -> PasswordAuthenticationOutcome:
    """Check a login identifier and password. See the module text.

    directory_connect opens a short-lived connection of the application
    database account. auth_connect opens one of the "auth" database account.
    Both are called for every step that needs a connection, and each
    connection is closed before the next step.
    """
    # A wrong configuration is refused before any work, for every password.
    if type(config) is not PasswordHashingConfig:
        raise PasswordConfigError(CONFIG_ERROR)

    normalized = normalize_login_identifier(identifier)
    if normalized is None:
        return PasswordAuthenticationOutcome(REASON_INVALID_INPUT, None)
    if not _password_is_usable(password):
        return PasswordAuthenticationOutcome(REASON_INVALID_INPUT, None)

    account = _read_step(directory_connect, _read_directory, normalized)

    refusal_reason = None
    credential = None
    credential_id = None
    credential_version = None
    auth_generation = None

    # The snapshot step runs for every valid input. An unknown or inactive
    # account reads the id 0, which no account has, so the connections of
    # all paths are the same. Those rows are not used.
    user_id = NO_ACCOUNT_ID
    if account is not None:
        if account["is_active"] is True:
            user_id = account["id"]
    snapshot = _read_step(auth_connect, _read_snapshot, user_id)

    if account is None:
        refusal_reason = REASON_UNKNOWN_ACCOUNT
    elif account["is_active"] is not True:
        refusal_reason = REASON_INACTIVE_ACCOUNT
    else:
        snapshot_reason = _check_snapshot(snapshot, user_id)
        if snapshot_reason is not None:
            refusal_reason = snapshot_reason
        else:
            credential = snapshot["credential"]
            credential_id = credential["id"]
            credential_version = credential["version"]
            auth_generation = snapshot["generation"]["auth_generation"]

    # No connection is open here. The credential is None for every refusal,
    # so the dummy verification runs and the result cannot succeed.
    verification = _verify(password, credential, config)

    # The password is not needed any more. Clearing the local name keeps it
    # out of a traceback of a later failure.
    password = None

    if refusal_reason is not None:
        return PasswordAuthenticationOutcome(refusal_reason, None)
    if not verification.authenticated:
        return PasswordAuthenticationOutcome(verification.reason, None)

    # The password matched. Accept it only if nothing changed meanwhile.
    current = _read_step(auth_connect, _read_snapshot, user_id)
    if not _is_unchanged(current, user_id, credential, auth_generation):
        return PasswordAuthenticationOutcome(REASON_STALE_STATE, None)

    result = PasswordAuthenticationResult(
        user_id=user_id,
        auth_generation=auth_generation,
        credential_id=credential_id,
        credential_version=credential_version,
        password_verified=True,
        mfa_required=True,
        rehash_required=verification.needs_rehash,
    )
    return PasswordAuthenticationOutcome(REASON_VERIFIED, result)


def _password_is_usable(password: object) -> bool:
    """Return True when the password passes the SEC-14 input rules."""
    usable = True
    try:
        check_password_input(password)
    except InvalidPasswordError:
        usable = False
    return usable


def _read_step(connect: Callable, reader: Callable, argument: object) -> object:
    """Run one short read with its own connection and close it.

    A failure of the connection or of the read is a database failure. The
    new error is raised outside the except block, so the driver error, which
    can hold SQL detail, is not attached to it.
    """
    failed = False
    value = None

    try:
        connection = connect()
        try:
            with connection.cursor() as cursor:
                value = reader(cursor, argument)
            # Nothing is written. This ends the read transaction.
            connection.rollback()
        finally:
            connection.close()
    except DATABASE_ERRORS:
        failed = True
        value = None

    if failed:
        raise AuthenticationUnavailableError(UNAVAILABLE_DATABASE)
    return value


def _read_directory(cursor: object, email: str) -> dict | None:
    return select_login_account(cursor, email)


def _read_snapshot(cursor: object, user_id: int) -> dict:
    # The three reads of the "auth" database account. No row is locked.
    return {
        "user": select_user(cursor, user_id),
        "credential": select_password_credential(cursor, user_id),
        "generation": select_account_auth_state(cursor, user_id),
    }


def _check_snapshot(snapshot: dict, user_id: int) -> str | None:
    """Return the refusal reason of a snapshot, or None if it can be used.

    A missing or NULL credential is not an integrity error: such an account
    just has no local password. An unusable verifier or format is judged by
    the credential verification. An integrity error is a state that must not
    exist: a credential row of another account, or no usable generation.
    """
    user = snapshot["user"]
    if user is None:
        return REASON_INTEGRITY_ERROR
    if user["id"] != user_id:
        return REASON_INTEGRITY_ERROR
    if user["is_active"] is not True:
        return REASON_INACTIVE_ACCOUNT

    generation = snapshot["generation"]
    if generation is None:
        return REASON_INTEGRITY_ERROR
    if generation["user_id"] != user_id:
        return REASON_INTEGRITY_ERROR
    if type(generation["auth_generation"]) is not int:
        return REASON_INTEGRITY_ERROR
    if generation["auth_generation"] < 1:
        return REASON_INTEGRITY_ERROR

    credential = snapshot["credential"]
    if credential is None:
        return REASON_NO_CREDENTIAL
    if credential["user_id"] != user_id:
        return REASON_INTEGRITY_ERROR
    if type(credential["id"]) is not int:
        return REASON_INTEGRITY_ERROR
    if type(credential["version"]) is not int:
        return REASON_INTEGRITY_ERROR
    if credential["verifier"] is None:
        return REASON_NO_VERIFIER
    if credential["verifier_format"] != "argon2id":
        return REASON_UNSUPPORTED_FORMAT

    return None


def _is_unchanged(
    current: dict, user_id: int, credential: dict, auth_generation: int
) -> bool:
    """Return True when the state is exactly what it was at verification."""
    if _check_snapshot(current, user_id) is not None:
        return False

    now_credential = current["credential"]
    if now_credential["id"] != credential["id"]:
        return False
    if now_credential["version"] != credential["version"]:
        return False
    if now_credential["verifier_format"] != credential["verifier_format"]:
        return False
    # The version restarts when a credential is deleted and created again, so
    # the verifier itself is compared too.
    if now_credential["verifier"] != credential["verifier"]:
        return False

    if current["generation"]["auth_generation"] != auth_generation:
        return False
    return True


def _verify(
    password: str, credential: dict | None, config: PasswordHashingConfig
) -> CredentialVerification:
    """Run the SEC-15 verification and map a crypto failure to an error.

    Without a credential the SEC-15 dummy verification runs. A backend or
    resource failure is never a wrong password.
    """
    failed = False
    verification = None

    try:
        verification = verify_credential(password, credential, config)
    except PasswordServiceError:
        failed = True

    if failed:
        raise AuthenticationUnavailableError(UNAVAILABLE_CRYPTO)
    return verification


# Reasons that the credential verification itself can give. They are listed so
# that tests and the audit layer can check the complete set of internal codes.
INTERNAL_REASONS = (
    REASON_VERIFIED,
    REASON_MISMATCH,
    REASON_INVALID_INPUT,
    REASON_NO_CREDENTIAL,
    REASON_NO_VERIFIER,
    REASON_UNSUPPORTED_FORMAT,
    REASON_CORRUPT_VERIFIER,
    REASON_UNKNOWN_ACCOUNT,
    REASON_INACTIVE_ACCOUNT,
    REASON_INTEGRITY_ERROR,
    REASON_STALE_STATE,
)
