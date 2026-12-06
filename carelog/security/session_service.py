"""Server side session service (SEC-17).

Opaque bearer sessions: a token of 256 random bits (carelog.security.tokens),
only its purpose bound SHA-256 digest is stored. The service does not know
HTTP, cookies, JWT or refresh tokens, creates no MFA, and gives no access to any
organization. It is stateless: no cache, lock, file, thread or connection is
kept between calls, and nothing depends on sticky routing. Every database step
opens its own short connection (a factory is passed in) and closes it.

Operations: issue_session, validate_session, revoke_session,
revoke_all_sessions. Time comes from an injected clock (UTC) and the limits from
a SessionPolicy chosen by the server (session_policy.py). The database clock
sets created_at, so a clock of the application that is far behind it can break
the expiry constraint of the table: that fails closed as a database failure.

Issuing and the trust boundary
------------------------------
A session is issued only with BOTH of these, made inside this process:

- the PasswordAuthenticationResult of SEC-16 (it always has mfa_required=True),
- an MfaEvidence for the same user and the same generation, with assurance
  aal2 or higher.

A password result alone never gives a session, and a boolean from a caller or a
client is never accepted as MFA proof: only an exact MfaEvidence is. Its
constructor needs a key that is private to this module, so an object cannot be
built from request data. That is the whole trust boundary: it separates data
from trusted code in one process. It does NOT stop code that runs in the
process and imports the private key. No MFA service exists yet, so there is
no production code that makes an MfaEvidence; tests make synthetic evidence
with the private key. The real MFA integration is a later phase.

An immutable Python object cannot prove that an authentication happened only
once. In this phase every MfaEvidence is consumed in memory by the first
issue_session call that gets past the type checks, also when it fails later. That prevents accidental
reuse inside one flow. It is NOT durable replay protection: another process
can still be given a copy that it builds. Durable single use needs a stored
challenge or token state (for example the MFA challenge of SEC-24/25, or a new
consumption table), and a schema change is not made here. It is an explicit
open dependency. Until then the replay window is bounded by the evidence expiry,
by the atomic checks below and by the session limit. The evidence may
live at most MAX_EVIDENCE_LIFETIME. The password result of SEC-16 is a plain
object too: evidence is bound to the user and the generation only, so the real
MFA phase must also bind it to the credential or to a challenge that started
from the password step. The session limit is a soft limit: two concurrent
statements can both pass it, and so can two processes.

The checks of the database are in ONE statement (insert_authenticated_session):
the account is active, the credential has the verified id and version, the
generation is the expected one, and the session limit is not reached. A stale
generation is never replaced by a newer one. Sessions of an older generation
do not count for the session limit. The token is returned only after
the commit succeeded.

- A definite rollback (SQLSTATE 40001) is retried a bounded number of times with
  a NEW token, and the state is checked again by the statement.
- A failure before the commit gives SessionUnavailableError, no session.
- A failure DURING the commit is ambiguous. The service raises
  SessionCommitUnknownError, never returns the token and never retries by
  itself, so no second usable session is created. A row that may exist is
  useless because nobody has its token, and it ends at its expiry.

Validation
----------
validate_session reads the session, its revocation marker, the active flag of
the user and the current generation in ONE statement, so the decision uses one
consistent view. It refuses: a malformed token, an unknown digest, a revoked
session, an inactive user, a session of another generation than the current one
(also a generation that is not safe), an expired session (the policy lifetime
counts from created_at too, so a long expires_at written by direct SQL does not
help), and a too low assurance. Database or crypto failures raise
SessionUnavailableError and never validate (fail closed). The internal reason
codes are for a later audit layer and must never be sent to a client. The
client answer is external_code only.

Contract for SEC-18 (protected writes). Validation alone does not decide a
protected write that races with a revocation: the session can be revoked after
validate_session returned and before the write commits. A protected write must
read the same state (select_session_state) INSIDE its own transaction and must
commit only if that transaction cannot miss a concurrent revocation. Under
snapshot isolation, as in PostgreSQL REPEATABLE READ or Aurora DSQL, two
transactions that write different rows do not conflict, so the write has to
touch a per-account fence row that every revocation and generation change also
writes (like admin_guard), or run SERIALIZABLE with a bounded retry on 40001
and a fresh validation. That fence needs a schema and role decision and is not
built here.

Revocation
----------
A revocation is a marker row that is only added (v018). It is idempotent, it can
not be undone, and a cleanup that removes an expired session removes its marker
with it, but an expired session never validates again. There is no session
renewal: a new session needs fresh evidence, so renewal cannot bypass a
revocation. revoke_all_sessions marks every existing session AND appends a new
generation, which also stops sessions that are issued at the same moment. The
generation is not appended when it is not safe (see below), because the
sessions of such an account never validate anyway.
Deactivation and role changes append a generation in user administration, so
they stop old sessions. A future password change service must append a
generation in the same transaction as the credential change, and must do the
same for deleting or creating a credential.

Open findings of SEC-14, handled here only as far as code can:

- A generation near the maximum of BIGINT (a role with INSERT on the ledger can
  write one) would make the next generation overflow. Every generation at or above
  MAX_SAFE_GENERATION is treated as an integrity error: it issues and validates
  nothing, and revoke_all_sessions still works with markers. A CHECK constraint
  in the database is the real fix and needs a migration, which is a proposed
  and not approved change.
- Direct SQL by the "auth" account can insert a session with a FUTURE
  generation, a session for ANY user with the CURRENT generation (a valid
  session without any authentication), or a ledger row with any generation.
  User administration appends generations with a plain insert, so a concurrent
  compare-and-set append makes it fail with a unique violation (no generation
  is lost or lowered). The checks of the
  repositories do not protect against an account that writes SQL itself. This is
  not a database-level protection. It needs separate roles for issuing sessions
  and for appending generations and a foreign key from the session generation to
  an existing ledger row: a schema and role architecture change that is not
  approved and not built here. It stays a NO-GO dependency for production.

Disaster recovery. A restored database may lack revocations and generations
that were made after the restore point, so old sessions could work again. Before
traffic is opened after a restore, every session must be revoked or every
account must get a new generation. The traffic block of SEC-12 stays until that
is done and checked.

Privacy. Only the digest, the user id, the generation, the assurance level and
the times are stored. No device, browser, address or location data is stored or
logged. Tokens, digests and user data are never put into errors, results or
logs, and the messages are fixed strings.
"""

from collections.abc import Callable
from dataclasses import dataclass
from dataclasses import field
from datetime import datetime
from datetime import timedelta
from datetime import timezone

import psycopg

from carelog.config.errors import ConfigurationError
from carelog.config.errors import DatabaseConnectionError
from carelog.database.repositories.advance_auth_generation import (
    advance_auth_generation,
)
from carelog.database.repositories.auth_statement import AuthStatementError
from carelog.database.repositories.insert_authenticated_session import (
    insert_authenticated_session,
)
from carelog.database.repositories.revoke_session_by_digest import (
    revoke_session_by_digest,
)
from carelog.database.repositories.revoke_user_sessions import revoke_user_sessions
from carelog.database.repositories.select_account_auth_state import (
    select_account_auth_state,
)
from carelog.database.repositories.select_password_credential import (
    select_password_credential,
)
from carelog.database.repositories.select_session_state import select_session_state
from carelog.database.repositories.select_user import select_user
from carelog.security.password_authentication import PasswordAuthenticationResult
from carelog.security.session_policy import DEVELOPMENT_POLICY
from carelog.security.session_policy import MAX_EVIDENCE_LIFETIME
from carelog.security.session_policy import MINIMUM_ISSUE_ASSURANCE
from carelog.security.session_policy import SessionPolicy
from carelog.security.session_policy import get_assurance_rank
from carelog.security.session_policy import read_clock
from carelog.security.session_policy import system_clock
from carelog.security.session_policy import to_database_time
from carelog.security.tokens import generate_token
from carelog.security.tokens import hash_token

# A generation equal to or above this is an integrity error. It is far below the maximum
# of BIGINT, so the next generation cannot overflow.
MAX_SAFE_GENERATION = 2**62

# Internal reason codes. They are not for a client.
REASON_ISSUED = "issued"
REASON_MFA_REQUIRED = "mfa_required"
REASON_INVALID_EVIDENCE = "invalid_evidence"
REASON_STALE_STATE = "stale_state"
REASON_INACTIVE_ACCOUNT = "inactive_account"
REASON_NOT_ISSUED = "not_issued"
REASON_VALID = "valid"
REASON_INVALID_TOKEN = "invalid_token"
REASON_NOT_FOUND = "not_found"
REASON_REVOKED = "revoked"
REASON_EXPIRED = "expired"
REASON_STALE_GENERATION = "stale_generation"
REASON_ASSURANCE_TOO_LOW = "assurance_too_low"
REASON_INTEGRITY_ERROR = "integrity_error"

ISSUE_REASONS = (
    REASON_ISSUED,
    REASON_MFA_REQUIRED,
    REASON_INVALID_EVIDENCE,
    REASON_STALE_STATE,
    REASON_INACTIVE_ACCOUNT,
    REASON_NOT_ISSUED,
)
VALIDATION_REASONS = (
    REASON_VALID,
    REASON_INVALID_TOKEN,
    REASON_NOT_FOUND,
    REASON_REVOKED,
    REASON_EXPIRED,
    REASON_INACTIVE_ACCOUNT,
    REASON_STALE_GENERATION,
    REASON_ASSURANCE_TOO_LOW,
    REASON_INTEGRITY_ERROR,
)

# What the API layer may tell a client.
EXTERNAL_VALID = "valid"
EXTERNAL_INVALID = "unauthenticated"
EXTERNAL_ISSUED = "issued"
EXTERNAL_NOT_ISSUED = "not_issued"
EXTERNAL_UNAVAILABLE = "temporarily_unavailable"

# Internal codes of SessionUnavailableError.
UNAVAILABLE_DATABASE = "database"
UNAVAILABLE_CONFLICT = "conflict"
UNAVAILABLE_COMMIT_UNKNOWN = "commit_unknown"

UNAVAILABLE_ERROR = "session service is unavailable"
COMMIT_UNKNOWN_ERROR = "session commit result is unknown"
EVIDENCE_ERROR = "invalid MFA evidence"
RESULT_ERROR = "invalid session result"
ARGUMENT_ERROR = "invalid session service argument"
COPY_ERROR = "MFA evidence cannot be copied"
CHANGE_ERROR = "MFA evidence cannot be changed"

SQLSTATE_SERIALIZATION_FAILURE = "40001"
MAX_REVOKE_ATTEMPTS = 3

# Errors that mean the database or its connection failed.
DATABASE_ERRORS = (
    psycopg.Error,
    AuthStatementError,
    DatabaseConnectionError,
    ConfigurationError,
    OSError,
)

# Outcomes of one database transaction.
STATE_COMMITTED = "committed"
STATE_ROLLED_BACK = "rolled_back"
STATE_RETRY = "retry"

# The key that only this module has. It makes MfaEvidence hard to build from
# data. It is a boundary between data and trusted code, not a defense against
# code that runs in the process (see the module text).
_EVIDENCE_KEY = object()


class SessionUnavailableError(Exception):
    """The database failed or kept conflicting. It is never a success.

    The message is fixed and code is one of the UNAVAILABLE_ codes. The API
    layer gives one generic temporary failure for every account.
    """

    external_code = EXTERNAL_UNAVAILABLE

    def __init__(self, code: str) -> None:
        super().__init__(UNAVAILABLE_ERROR)
        self.code = code

    def __reduce__(self) -> tuple[type, tuple[str]]:
        return (SessionUnavailableError, (self.code,))


class SessionCommitUnknownError(SessionUnavailableError):
    """The commit of a session or revocation has an unknown result.

    For issue_session no token is returned and the caller must not issue a new
    session by itself: a new login is needed. A revocation is idempotent, so
    repeating it is safe.
    """

    def __init__(self) -> None:
        super().__init__(UNAVAILABLE_COMMIT_UNKNOWN)
        self.args = (COMMIT_UNKNOWN_ERROR,)

    def __reduce__(self) -> tuple[type, tuple]:
        return (SessionCommitUnknownError, ())


class MfaEvidence:
    """Proof that MFA was completed for one user and one generation.

    Only trusted code of this process can make it (see the module text). It is
    consumed by the first issue_session call. Its fields cannot be assigned and
    it cannot be copied or pickled. Its one-shot marker is a plain list: code
    that runs in the process and reaches into it can reset it (see the
    module text on the trust boundary).
    """

    __slots__ = (
        "_user_id",
        "_auth_generation",
        "_assurance_level",
        "_expires_at",
        "_unused",
    )

    def __init__(
        self,
        key: object,
        user_id: int,
        auth_generation: int,
        assurance_level: str,
        expires_at: datetime,
    ) -> None:
        valid = True
        if key is not _EVIDENCE_KEY:
            valid = False
        elif type(user_id) is not int:
            valid = False
        elif type(auth_generation) is not int:
            valid = False
        elif get_assurance_rank(assurance_level) < 0:
            valid = False
        elif type(expires_at) is not datetime:
            valid = False
        elif expires_at.tzinfo is None:
            valid = False
        elif expires_at.utcoffset() != timedelta(0):
            valid = False

        # Raise here, outside of any except block.
        if not valid:
            raise ValueError(EVIDENCE_ERROR)

        object.__setattr__(self, "_user_id", user_id)
        object.__setattr__(self, "_auth_generation", auth_generation)
        object.__setattr__(self, "_assurance_level", assurance_level)
        object.__setattr__(self, "_expires_at", expires_at)
        # One marker that consume removes. list.pop is atomic.
        object.__setattr__(self, "_unused", [True])

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError(CHANGE_ERROR)

    def __delattr__(self, name: str) -> None:
        raise AttributeError(CHANGE_ERROR)

    def __reduce__(self) -> tuple:
        raise TypeError(COPY_ERROR)

    def __repr__(self) -> str:
        return "MfaEvidence()"

    @property
    def user_id(self) -> int:
        return self._user_id

    @property
    def auth_generation(self) -> int:
        return self._auth_generation

    @property
    def assurance_level(self) -> str:
        return self._assurance_level

    @property
    def expires_at(self) -> datetime:
        return self._expires_at

    def consume(self) -> bool:
        """Return True the first time and False every later time."""
        try:
            self._unused.pop()
        except IndexError:
            return False
        return True


@dataclass(frozen=True, slots=True)
class SessionDescriptor:
    """What the caller may know about a valid session.

    It holds no token, digest, email, role or organization. A session does
    not authorize access to any organization.
    """

    session_id: int
    user_id: int
    auth_generation: int
    assurance_level: str
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class IssuedSession:
    """A new session. The token is the only copy and is not in the repr."""

    token: str = field(repr=False)
    descriptor: SessionDescriptor


@dataclass(frozen=True, slots=True)
class SessionIssueOutcome:
    """The answer of issue_session: a session or a refusal."""

    reason: str
    issued: IssuedSession | None

    def __post_init__(self) -> None:
        valid = True
        if self.reason not in ISSUE_REASONS:
            valid = False
        elif self.reason == REASON_ISSUED:
            if type(self.issued) is not IssuedSession:
                valid = False
        elif self.issued is not None:
            valid = False

        if not valid:
            raise ValueError(RESULT_ERROR)

    @property
    def external_code(self) -> str:
        if self.issued is not None:
            return EXTERNAL_ISSUED
        return EXTERNAL_NOT_ISSUED


@dataclass(frozen=True, slots=True)
class SessionValidationOutcome:
    """The answer of validate_session: a descriptor or a refusal."""

    reason: str
    descriptor: SessionDescriptor | None

    def __post_init__(self) -> None:
        valid = True
        if self.reason not in VALIDATION_REASONS:
            valid = False
        elif self.reason == REASON_VALID:
            if type(self.descriptor) is not SessionDescriptor:
                valid = False
        elif self.descriptor is not None:
            valid = False

        if not valid:
            raise ValueError(RESULT_ERROR)

    @property
    def valid(self) -> bool:
        return self.descriptor is not None

    @property
    def external_code(self) -> str:
        # The only value that may reach a client. It does not depend on why a
        # session was refused.
        if self.descriptor is not None:
            return EXTERNAL_VALID
        return EXTERNAL_INVALID


def issue_session(
    result: object,
    evidence: object,
    auth_connect: Callable,
    policy: SessionPolicy = DEVELOPMENT_POLICY,
    clock: Callable = system_clock,
) -> SessionIssueOutcome:
    """Issue a session after password and MFA. See the module text.

    result must be the PasswordAuthenticationResult of SEC-16 and evidence an
    MfaEvidence for the same user and generation. The token is in the answer
    only after the commit succeeded.
    """
    _check_policy(policy)
    now = read_clock(clock)

    if type(result) is not PasswordAuthenticationResult:
        return SessionIssueOutcome(REASON_INVALID_EVIDENCE, None)
    if result.mfa_required is not True:
        return SessionIssueOutcome(REASON_INVALID_EVIDENCE, None)
    if type(evidence) is not MfaEvidence:
        # A password result alone, a boolean or any other value is no MFA
        # proof.
        return SessionIssueOutcome(REASON_MFA_REQUIRED, None)

    # The evidence is used up by the first call that gets here, also when
    # the checks below or the database fail.
    if not evidence.consume():
        return SessionIssueOutcome(REASON_INVALID_EVIDENCE, None)

    if evidence.user_id != result.user_id:
        return SessionIssueOutcome(REASON_INVALID_EVIDENCE, None)
    if evidence.auth_generation != result.auth_generation:
        return SessionIssueOutcome(REASON_STALE_STATE, None)
    if evidence.expires_at <= now:
        return SessionIssueOutcome(REASON_INVALID_EVIDENCE, None)
    if evidence.expires_at > now + MAX_EVIDENCE_LIFETIME:
        # Evidence with a long life is refused, so a copy cannot be kept.
        return SessionIssueOutcome(REASON_INVALID_EVIDENCE, None)
    if get_assurance_rank(evidence.assurance_level) < get_assurance_rank(
        policy.minimum_issue_assurance
    ):
        return SessionIssueOutcome(REASON_MFA_REQUIRED, None)
    if result.auth_generation < 1:
        return SessionIssueOutcome(REASON_STALE_STATE, None)
    if result.auth_generation >= MAX_SAFE_GENERATION:
        return SessionIssueOutcome(REASON_STALE_STATE, None)

    # The lifetime comes from the server policy only.
    expires_at = now + policy.absolute_lifetime
    assurance_level = evidence.assurance_level
    context = {"token": None}

    def work(cursor: object) -> tuple:
        # A new token for every attempt. Only the digest goes to the database.
        token = generate_token()
        digest = hash_token(token, purpose="session")
        context["token"] = token

        inserted = insert_authenticated_session(
            cursor,
            result.user_id,
            result.credential_id,
            result.credential_version,
            result.auth_generation,
            digest,
            assurance_level,
            to_database_time(expires_at),
            policy.max_active_sessions,
        )
        if inserted is None:
            reason = _diagnose_refusal(cursor, result)
            return (("refused", reason), False)
        return (("inserted", inserted[0]), True)

    succeeded = False
    try:
        value = _run_with_retries(auth_connect, work, policy.max_issue_attempts)
        succeeded = True
    finally:
        if not succeeded:
            # No token stays in the frame of a traceback after a failure.
            context["token"] = None

    if value[0] == "refused":
        # Nothing was committed, and the token was never shown.
        context["token"] = None
        return SessionIssueOutcome(value[1], None)

    descriptor = SessionDescriptor(
        session_id=value[1],
        user_id=result.user_id,
        auth_generation=result.auth_generation,
        assurance_level=assurance_level,
        expires_at=expires_at,
    )
    issued = IssuedSession(token=context["token"], descriptor=descriptor)
    return SessionIssueOutcome(REASON_ISSUED, issued)


def validate_session(
    token: object,
    auth_connect: Callable,
    policy: SessionPolicy = DEVELOPMENT_POLICY,
    clock: Callable = system_clock,
    required_assurance: str = MINIMUM_ISSUE_ASSURANCE,
) -> SessionValidationOutcome:
    """Check a session token. See the module text.

    Validation alone does not make a protected write safe against a race
    with a revocation (contract for SEC-18 in the module text).
    """
    _check_policy(policy)
    if get_assurance_rank(required_assurance) < 0:
        raise ValueError(ARGUMENT_ERROR)
    now = read_clock(clock)

    digest = _hash_session_token(token)
    if digest is None:
        return SessionValidationOutcome(REASON_INVALID_TOKEN, None)

    def work(cursor: object) -> tuple:
        return (select_session_state(cursor, digest), False)

    state = _run_with_retries(auth_connect, work, policy.max_issue_attempts)
    reason = _judge_session(state, policy, now, required_assurance)
    if reason != REASON_VALID:
        return SessionValidationOutcome(reason, None)

    expires_at = _get_effective_expiry(state, policy)
    descriptor = SessionDescriptor(
        session_id=state["id"],
        user_id=state["user_id"],
        auth_generation=state["auth_generation"],
        assurance_level=state["assurance_level"],
        expires_at=expires_at,
    )
    return SessionValidationOutcome(REASON_VALID, descriptor)


def revoke_session(
    token: object,
    auth_connect: Callable,
    policy: SessionPolicy = DEVELOPMENT_POLICY,
) -> bool:
    """Revoke one session. It is idempotent.

    Returns True only when this call revoked the session. A malformed token,
    an unknown session and a revoked session all give False, so the answer
    does not show whether a session exists. A failure raises
    SessionUnavailableError, and an unknown commit result raises
    SessionCommitUnknownError: repeating the revocation is safe.
    """
    _check_policy(policy)

    digest = _hash_session_token(token)
    if digest is None:
        return False

    def work(cursor: object) -> tuple:
        return (revoke_session_by_digest(cursor, digest), True)

    return _run_with_retries(auth_connect, work, policy.max_issue_attempts)


def revoke_all_sessions(
    user_id: object,
    auth_connect: Callable,
    policy: SessionPolicy = DEVELOPMENT_POLICY,
) -> int:
    """Revoke every session of an account and append a new generation.

    user_id must come from a validated session or from an authorized admin
    action, never from a request body.

    Returns the number of sessions that this call marked as revoked. It is
    idempotent. The generation is appended with a compare-and-set, so a
    concurrent change never lowers it, and a session issued at the same
    moment is stopped by the new generation.
    """
    _check_policy(policy)
    if type(user_id) is not int:
        raise ValueError(ARGUMENT_ERROR)
    if user_id < 1:
        raise ValueError(ARGUMENT_ERROR)

    def work(cursor: object) -> tuple:
        advanced = False
        attempt = 0
        while attempt < MAX_REVOKE_ATTEMPTS:
            attempt += 1
            state = select_account_auth_state(cursor, user_id)
            if state is None:
                # No ledger row, so there is no generation to append.
                advanced = True
                break
            current = state["auth_generation"]
            if type(current) is not int:
                advanced = True
                break
            if current >= MAX_SAFE_GENERATION:
                # The sessions of this account never validate. Markers
                # below still revoke the existing ones.
                advanced = True
                break
            if advance_auth_generation(cursor, user_id, current) is not None:
                advanced = True
                break

        if not advanced:
            # Another request advanced the generation every time.
            return (None, False)

        count = revoke_user_sessions(cursor, user_id)
        return (count, True)

    count = _run_with_retries(auth_connect, work, policy.max_issue_attempts)
    if count is None:
        raise SessionUnavailableError(UNAVAILABLE_CONFLICT)
    return count


def _check_policy(policy: object) -> None:
    if type(policy) is not SessionPolicy:
        raise ValueError(ARGUMENT_ERROR)


def _hash_session_token(token: object) -> bytes | None:
    """Return the digest of a well formed session token, or None."""
    digest = None
    try:
        digest = hash_token(token, purpose="session")
    except (TypeError, ValueError):
        digest = None
    return digest


def _get_sqlstate(error: BaseException) -> str | None:
    sqlstate = getattr(error, "sqlstate", None)
    if type(sqlstate) is str:
        return sqlstate
    return None


def _run_with_retries(connect: Callable, work: Callable, attempts: int) -> object:
    """Run work in a transaction, with a bounded retry of definite rollbacks.

    work(cursor) returns (value, commit). Only a rollback that is certain
    (SQLSTATE 40001) is retried, and work runs again from the start, so it
    reads the state again. Other failures raise SessionUnavailableError, and
    a failure of the commit itself raises SessionCommitUnknownError.
    """
    attempt = 0
    while attempt < attempts:
        attempt += 1
        value, state = _run_transaction(connect, work)
        if state != STATE_RETRY:
            return value
    raise SessionUnavailableError(UNAVAILABLE_CONFLICT)


def _run_transaction(connect: Callable, work: Callable) -> tuple:
    """Run one transaction with its own connection and close the connection.

    Returns (value, state). The errors are raised outside of the except block,
    so no driver error, which can hold SQL detail, is chained to them.
    """
    failed = False
    retry = False
    unknown = False
    in_commit = False
    value = None
    state = STATE_ROLLED_BACK
    connection = None

    try:
        try:
            connection = connect()
            with connection.cursor() as cursor:
                value, should_commit = work(cursor)
            if should_commit:
                in_commit = True
                connection.commit()
                state = STATE_COMMITTED
            else:
                connection.rollback()
        except DATABASE_ERRORS as error:
            value = None
            if _get_sqlstate(error) == SQLSTATE_SERIALIZATION_FAILURE:
                # A conflict is a rollback that is certain, also at the commit.
                retry = True
            elif in_commit:
                unknown = True
            else:
                failed = True
    finally:
        # Also an unexpected error closes the connection.
        _close_quietly(connection)

    if unknown:
        raise SessionCommitUnknownError()
    if failed:
        raise SessionUnavailableError(UNAVAILABLE_DATABASE)
    if retry:
        return (None, STATE_RETRY)
    return (value, state)


def _close_quietly(connection: object) -> None:
    """Close a connection. A failure to close changes no result."""
    if connection is None:
        return
    try:
        connection.close()
    except DATABASE_ERRORS:
        return


def _diagnose_refusal(cursor: object, result: PasswordAuthenticationResult) -> str:
    """Return the internal reason why no session was inserted.

    The reads run in the transaction that is rolled back. A change that
    happens between the statement and these reads can only make the reason
    less exact: no session exists in any case.
    """
    user = select_user(cursor, result.user_id)
    if user is None:
        return REASON_INACTIVE_ACCOUNT
    if user["is_active"] is not True:
        return REASON_INACTIVE_ACCOUNT

    credential = select_password_credential(cursor, result.user_id)
    if credential is None:
        return REASON_STALE_STATE
    if credential["id"] != result.credential_id:
        return REASON_STALE_STATE
    if credential["version"] != result.credential_version:
        return REASON_STALE_STATE
    if credential["verifier"] is None:
        return REASON_STALE_STATE
    if credential["verifier_format"] != "argon2id":
        return REASON_STALE_STATE

    generation = select_account_auth_state(cursor, result.user_id)
    if generation is None:
        return REASON_STALE_STATE
    if generation["auth_generation"] != result.auth_generation:
        return REASON_STALE_STATE

    # Everything matches, so the session limit was reached (or something
    # changed meanwhile).
    return REASON_NOT_ISSUED


def _is_safe_generation(value: object) -> bool:
    if type(value) is not int:
        return False
    if value < 1:
        return False
    if value >= MAX_SAFE_GENERATION:
        return False
    return True


def _to_utc(value: object) -> datetime | None:
    """Return a stored UTC time as an aware datetime, or None."""
    if type(value) is not datetime:
        return None
    if value.tzinfo is not None:
        return None
    return value.replace(tzinfo=timezone.utc)


def _get_effective_expiry(state: dict, policy: SessionPolicy) -> datetime:
    """Return the earlier of the stored expiry and created_at plus the policy."""
    expires_at = _to_utc(state["expires_at"])
    created_at = _to_utc(state["created_at"])
    policy_end = created_at + policy.absolute_lifetime
    if policy_end < expires_at:
        return policy_end
    return expires_at


def _judge_session(
    state: dict | None,
    policy: SessionPolicy,
    now: datetime,
    required_assurance: str,
) -> str:
    """Return the internal reason code for a session state."""
    if state is None:
        return REASON_NOT_FOUND
    if state["revoked_at"] is not None:
        return REASON_REVOKED
    if state["user_is_active"] is not True:
        return REASON_INACTIVE_ACCOUNT

    # A generation that is not safe is an integrity error: nothing validates.
    if not _is_safe_generation(state["current_generation"]):
        return REASON_INTEGRITY_ERROR
    if not _is_safe_generation(state["auth_generation"]):
        return REASON_INTEGRITY_ERROR
    if state["auth_generation"] != state["current_generation"]:
        return REASON_STALE_GENERATION

    if _to_utc(state["expires_at"]) is None:
        return REASON_INTEGRITY_ERROR
    if _to_utc(state["created_at"]) is None:
        return REASON_INTEGRITY_ERROR
    if _get_effective_expiry(state, policy) <= now:
        return REASON_EXPIRED

    if get_assurance_rank(state["assurance_level"]) < get_assurance_rank(
        required_assurance
    ):
        return REASON_ASSURANCE_TOO_LOW
    return REASON_VALID
