"""Multi-factor authentication service (SEC-25).

API independent: no HTTP, FastAPI, cookie or JWT. It is stateless. No cache,
lock, file, thread or connection is kept between calls, nothing depends on
sticky routing, and no secret is kept in memory after a call. Every database
step opens its own short connection (a factory is passed in) and closes it. It
runs on several independent instances (for example Lambda instances) because
every fact that decides an authentication is in the database.

Login with a second factor
--------------------------
1. start_mfa_challenge: after the password step of SEC-16 (and its rate limit
   gate of SEC-19), a challenge is stored. The caller gets an opaque token; the
   database holds only its digest, the user, the credential id and version of the
   password step, the account generation, the purpose, issued_at and the expiry.
   The authenticity of the challenge is that stored row, not a Python object.
   A challenge is refused for an account that has no active authenticator.
2. complete_mfa_login: the attempt first passes the rate limiter (SEC-19, its
   own purpose "mfa_verify", mandatory and before anything is read or decrypted).
   Only for an allowed attempt the seed of the active authenticator is read
   (the "mfa" role), opened with the key service, and the code is compared in
   constant time for the allowed time steps. A correct code gives an MfaEvidence
   and issue_session (carelog.security.session_service) decides in ONE
   transaction: it consumes the challenge, records the accepted TOTP time step
   and issues the session. That transaction is the only place where these three
   facts are written, so there is no check-then-act chain: two parallel requests,
   or two Lambda instances, with the same challenge or the same code cannot both
   get a session (a unique marker per challenge and per authenticator and step),
   and a refused attempt consumes nothing.

An unknown, expired, consumed, foreign or too old challenge, a wrong or old code,
a replayed time step, a revoked authenticator, a changed credential and a changed
generation are all refused with the same outcome (REASON_INVALID_EVIDENCE of
the session service, external code "not_issued"). The reason never goes to a
client. Failures of the database, of the commit, of the rate limiter and of the
key service raise errors that the API layer maps to one generic temporary failure;
nothing is allowed on a failure, and there is no fallback that skips the second
factor or reads a plaintext seed. A commit with an unknown result raises
SessionCommitUnknownError and never creates a second session (the challenge may
or may not be consumed, so the user starts again with a new password step).

There is no boolean, synthetic or development switch that skips the second
factor in this code. The strict development configuration of a test is a
different Python object that production code never builds.

Privacy: no device, browser, address or location data is stored by the MFA
tables. The network address of the rate limiter exists only as a keyed digest.
Seeds, codes, tokens and digests are never put into errors, results or logs.
"""

from collections.abc import Callable
from dataclasses import dataclass
from dataclasses import field
from datetime import datetime

from carelog.database.repositories.delete_expired_mfa_records import (
    delete_expired_mfa_records,
)
from carelog.database.repositories.insert_mfa_challenge import insert_mfa_challenge
from carelog.database.repositories.select_active_mfa_authenticator_secret import (
    select_active_mfa_authenticator_secret,
)
from carelog.security.authentication_gate import AuthenticationRateLimitedError
from carelog.security.authentication_gate import AuthenticationRefusedError
from carelog.security.authentication_gate import UNAVAILABLE_CAPACITY
from carelog.security.authentication_gate import UNAVAILABLE_LEASE_EXPIRED
from carelog.security.authentication_gate import UNAVAILABLE_RATE_LIMITER
from carelog.security.errors import EncryptedDataError
from carelog.security.errors import KeyUnavailableError
from carelog.security.key_management import RuntimeKeyProvider
from carelog.security.mfa_policy import CHALLENGE_LIFETIME
from carelog.security.mfa_policy import MAX_OPEN_CHALLENGES
from carelog.security.mfa_policy import MAX_PURGE_BATCH
from carelog.security.mfa_policy import MFA_RETENTION_GRACE
from carelog.security.mfa_policy import VERIFIED_EVIDENCE_LIFETIME
from carelog.security.mfa_seed_protection import open_totp_seed
from carelog.security.password_authentication import PasswordAuthenticationResult
from carelog.security.rate_limit_policy import POOL_ARGON2ID_STANDARD
from carelog.security.rate_limit_policy import PURPOSE_MFA_VERIFY
from carelog.security.rate_limit_source import TrustedSourceContext
from carelog.security.rate_limiter import EVENT_CAPACITY_EXCEEDED
from carelog.security.rate_limiter import EVENT_LEASE_EXPIRED
from carelog.security.rate_limiter import KIND_CAPACITY_EXCEEDED
from carelog.security.rate_limiter import KIND_RATE_LIMITED
from carelog.security.rate_limiter import DistributedRateLimiter
from carelog.security.session_policy import ASSURANCE_AAL2
from carelog.security.session_policy import DEVELOPMENT_POLICY
from carelog.security.session_policy import SessionPolicy
from carelog.security.session_policy import read_clock
from carelog.security.session_policy import system_clock
from carelog.security.session_policy import to_database_time
from carelog.security.session_service import MAX_SAFE_GENERATION
from carelog.security.session_service import REASON_INVALID_EVIDENCE
from carelog.security.session_service import REASON_MFA_REQUIRED
from carelog.security.session_service import SessionIssueOutcome
from carelog.security.session_service import SessionUnavailableError
from carelog.security.session_service import _run_with_retries
from carelog.security.session_service import build_mfa_evidence
from carelog.security.session_service import issue_session
from carelog.security.tokens import generate_token
from carelog.security.tokens import hash_token
from carelog.security.totp import find_matching_step

# Internal reasons of a challenge. They are not for a client.
REASON_CHALLENGE_ISSUED = "issued"
REASON_CHALLENGE_REFUSED = "refused"
CHALLENGE_REASONS = (REASON_CHALLENGE_ISSUED, REASON_CHALLENGE_REFUSED)

EXTERNAL_CHALLENGE_ISSUED = "challenge_issued"
EXTERNAL_CHALLENGE_REFUSED = "not_issued"

# Internal code of MfaUnavailableError for the key service.
UNAVAILABLE_KEY_SERVICE = "key_service"

ARGUMENT_ERROR = "invalid MFA service argument"
RESULT_ERROR = "invalid MFA result"
CHALLENGE_PURPOSE_TOKEN = "mfa-challenge"
ACCOUNT_KEY_PREFIX = "mfa-user-"


class MfaUnavailableError(SessionUnavailableError):
    """The key service failed. It is never a success.

    It is a SessionUnavailableError, so the API layer answers with the same
    generic temporary failure for every cause. The message is fixed.
    """

    def __reduce__(self) -> tuple[type, tuple[str]]:
        return (MfaUnavailableError, (self.code,))


@dataclass(frozen=True, slots=True)
class MfaChallenge:
    """A new challenge. The token is the only copy and is not in the repr."""

    token: str = field(repr=False)
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class MfaChallengeOutcome:
    """The answer of start_mfa_challenge: a challenge or a refusal."""

    reason: str
    challenge: MfaChallenge | None

    def __post_init__(self) -> None:
        valid = True
        if self.reason not in CHALLENGE_REASONS:
            valid = False
        elif self.reason == REASON_CHALLENGE_ISSUED:
            if type(self.challenge) is not MfaChallenge:
                valid = False
        elif self.challenge is not None:
            valid = False

        if not valid:
            raise ValueError(RESULT_ERROR)

    @property
    def external_code(self) -> str:
        if self.challenge is not None:
            return EXTERNAL_CHALLENGE_ISSUED
        return EXTERNAL_CHALLENGE_REFUSED


def start_mfa_challenge(
    result: object,
    auth_connect: Callable,
    policy: SessionPolicy = DEVELOPMENT_POLICY,
    clock: Callable = system_clock,
) -> MfaChallengeOutcome:
    """Store the challenge of the second factor after the password step.

    result must be the PasswordAuthenticationResult of SEC-16. The token is in
    the answer only after the commit succeeded. A failure raises
    SessionUnavailableError and an unknown commit result raises
    SessionCommitUnknownError: the token is then never returned and the caller
    starts again with a new password step.
    """
    _check_session_policy(policy)
    now = read_clock(clock)

    if type(result) is not PasswordAuthenticationResult:
        return MfaChallengeOutcome(REASON_CHALLENGE_REFUSED, None)
    if result.auth_generation < 1:
        return MfaChallengeOutcome(REASON_CHALLENGE_REFUSED, None)
    if result.auth_generation >= MAX_SAFE_GENERATION:
        return MfaChallengeOutcome(REASON_CHALLENGE_REFUSED, None)

    expires_at = now + CHALLENGE_LIFETIME
    context = {"token": None}

    def work(cursor: object) -> tuple:
        # A new token for every attempt. Only the digest goes to the database.
        token = generate_token()
        digest = hash_token(token, purpose=CHALLENGE_PURPOSE_TOKEN)
        context["token"] = token

        inserted = insert_mfa_challenge(
            cursor,
            result.user_id,
            digest,
            result.credential_id,
            result.credential_version,
            result.auth_generation,
            to_database_time(now),
            to_database_time(expires_at),
            MAX_OPEN_CHALLENGES,
        )
        if inserted is None:
            return ("refused", False)
        return ("inserted", True)

    succeeded = False
    try:
        value = _run_with_retries(auth_connect, work, policy.max_issue_attempts)
        succeeded = True
    finally:
        if not succeeded:
            # No token stays in the frame of a traceback after a failure.
            context["token"] = None

    if value == "refused":
        context["token"] = None
        return MfaChallengeOutcome(REASON_CHALLENGE_REFUSED, None)

    challenge = MfaChallenge(token=context["token"], expires_at=expires_at)
    return MfaChallengeOutcome(REASON_CHALLENGE_ISSUED, challenge)


def complete_mfa_login(
    result: object,
    challenge_token: object,
    code: object,
    source: object,
    limiter: object,
    mfa_connect: Callable,
    auth_connect: Callable,
    key_provider: RuntimeKeyProvider,
    scope_id: bytes,
    policy: SessionPolicy = DEVELOPMENT_POLICY,
    clock: Callable = system_clock,
) -> SessionIssueOutcome:
    """Check a TOTP code and issue the session. See the module text.

    result must be the PasswordAuthenticationResult of SEC-16 for the same
    challenge. The limiter must be the one of the purpose "mfa_verify". The
    answer is the answer of issue_session: a session or one uniform refusal.
    """
    _check_session_policy(policy)
    read_clock(clock)
    if type(result) is not PasswordAuthenticationResult:
        raise TypeError(ARGUMENT_ERROR)

    # A token that is not a well formed token needs no budget and no work.
    if _hash_challenge_token(challenge_token) is None:
        return SessionIssueOutcome(REASON_INVALID_EVIDENCE, None)

    def operation() -> SessionIssueOutcome:
        return _verify_and_issue(
            result,
            challenge_token,
            code,
            mfa_connect,
            auth_connect,
            key_provider,
            scope_id,
            policy,
            clock,
        )

    return run_rate_limited(
        limiter, PURPOSE_MFA_VERIFY, result.user_id, source, operation
    )


def run_rate_limited(
    limiter: object,
    purpose: str,
    user_id: object,
    source: object,
    operation: Callable,
) -> object:
    """Run operation only for an attempt that the rate limiter allows.

    The limiter must be a DistributedRateLimiter of exactly this purpose, and the
    source a TrustedSourceContext. For a refused attempt nothing of operation
    runs: no seed is read, no code is compared and no write happens. The slot is
    given back after a result and after an error. If the lease ended while the
    operation ran, the result is not used (fail closed). The same errors as the
    password gate are raised, so the API layer handles them alike.
    """
    valid = True
    if type(limiter) is not DistributedRateLimiter:
        valid = False
    elif limiter.purpose != purpose:
        valid = False
    elif type(source) is not TrustedSourceContext:
        valid = False
    elif type(user_id) is not int:
        valid = False
    elif user_id < 1:
        valid = False
    if not valid:
        raise TypeError(ARGUMENT_ERROR)

    decision = limiter.admit(
        account_key=get_mfa_account_key(user_id),
        source=source,
        pool=POOL_ARGON2ID_STANDARD,
    )

    if decision.kind == KIND_RATE_LIMITED:
        raise AuthenticationRateLimitedError(
            decision.retry_after_seconds, decision.event_code
        )
    if decision.kind == KIND_CAPACITY_EXCEEDED:
        raise AuthenticationRefusedError(UNAVAILABLE_CAPACITY, EVENT_CAPACITY_EXCEEDED)
    if not decision.allowed:
        raise AuthenticationRefusedError(UNAVAILABLE_RATE_LIMITER, decision.event_code)

    lease = decision.lease
    outcome = None
    live = False
    try:
        outcome = operation()
        # Judged right after the operation, before the release call can take
        # more time.
        live = limiter.lease_is_live(lease)
    finally:
        limiter.release(lease)

    if not live:
        raise AuthenticationRefusedError(UNAVAILABLE_LEASE_EXPIRED, EVENT_LEASE_EXPIRED)
    return outcome


def get_mfa_account_key(user_id: int) -> str:
    """Return the account key of the MFA rate limit counters.

    The key is made from the id of the account that the password step verified,
    never from a value of the request. The limiter turns it into a keyed digest.
    """
    return ACCOUNT_KEY_PREFIX + str(user_id)


def purge_expired_mfa_records(
    maintenance_connect: Callable,
    clock: Callable = system_clock,
    grace=MFA_RETENTION_GRACE,
    batch_size: int = MAX_PURGE_BATCH,
    policy: SessionPolicy = DEVELOPMENT_POLICY,
) -> dict:
    """Remove ended MFA records that are older than the grace time.

    It uses the "mfa_maintenance" role: that role can see only end times and
    delete, and it never reads a seed or a digest. Returns the number of
    removed rows of each kind. Retention is bounded: a challenge, a pending
    enrollment, a revoked authenticator and a revoked recovery set are removed
    after their end plus the grace time.
    """
    _check_session_policy(policy)
    now = read_clock(clock)

    valid = True
    if type(batch_size) is not int:
        valid = False
    elif batch_size < 1:
        valid = False
    elif batch_size > MAX_PURGE_BATCH:
        valid = False
    if not valid:
        raise ValueError(ARGUMENT_ERROR)

    cutoff = to_database_time(now - grace)

    def work(cursor: object) -> tuple:
        return (delete_expired_mfa_records(cursor, cutoff, batch_size), True)

    return _run_with_retries(maintenance_connect, work, policy.max_issue_attempts)


def _verify_and_issue(
    result: PasswordAuthenticationResult,
    challenge_token: str,
    code: object,
    mfa_connect: Callable,
    auth_connect: Callable,
    key_provider: RuntimeKeyProvider,
    scope_id: bytes,
    policy: SessionPolicy,
    clock: Callable,
) -> SessionIssueOutcome:
    """Run after the rate limiter allowed the attempt."""
    authenticator = _read_seed(
        result.user_id, mfa_connect, key_provider, scope_id, policy
    )
    if authenticator is None:
        # No active authenticator: the second factor cannot be satisfied.
        return SessionIssueOutcome(REASON_MFA_REQUIRED, None)

    authenticator_id, authenticator_version, seed = authenticator
    now = read_clock(clock)
    step = find_matching_step(seed, code, now)
    # The seed is not used again. The local names are dropped at once.
    seed = None
    authenticator = None

    if step is None:
        return SessionIssueOutcome(REASON_INVALID_EVIDENCE, None)

    evidence = build_mfa_evidence(
        user_id=result.user_id,
        auth_generation=result.auth_generation,
        assurance_level=ASSURANCE_AAL2,
        expires_at=now + VERIFIED_EVIDENCE_LIFETIME,
        issued_at=now,
        challenge_digest=_hash_challenge_token(challenge_token),
        credential_id=result.credential_id,
        credential_version=result.credential_version,
        authenticator_id=authenticator_id,
        authenticator_version=authenticator_version,
        time_step=step,
    )
    return issue_session(result, evidence, auth_connect, policy, clock)


def _read_seed(
    user_id: int,
    mfa_connect: Callable,
    key_provider: RuntimeKeyProvider,
    scope_id: bytes,
    policy: SessionPolicy,
) -> tuple | None:
    """Return (authenticator id, version, seed) of the active authenticator.

    Returns None if the user has none. A failure of the database raises
    SessionUnavailableError. A failure of the key service or of the decryption
    raises MfaUnavailableError: there is no plaintext fallback.
    """

    def work(cursor: object) -> tuple:
        return (select_active_mfa_authenticator_secret(cursor, user_id), False)

    stored = _run_with_retries(mfa_connect, work, policy.max_issue_attempts)
    if stored is None:
        return None

    seed = None
    failed = False
    try:
        seed = open_totp_seed(key_provider, stored, scope_id=scope_id)
    except (EncryptedDataError, KeyUnavailableError, TypeError, ValueError):
        # The new error is raised below, outside this block, so no error of the
        # key service, which can hold details, is chained to it.
        failed = True

    if failed:
        raise MfaUnavailableError(UNAVAILABLE_KEY_SERVICE)
    return (stored["id"], stored["version"], seed)


def _hash_challenge_token(token: object) -> bytes | None:
    """Return the digest of a well formed challenge token, or None."""
    digest = None
    try:
        digest = hash_token(token, purpose=CHALLENGE_PURPOSE_TOKEN)
    except (TypeError, ValueError):
        digest = None
    return digest


def _check_session_policy(policy: object) -> None:
    if type(policy) is not SessionPolicy:
        raise ValueError(ARGUMENT_ERROR)
