"""Recovery codes (SEC-25).

Recovery codes are a way to prove access to an account when the authenticator is
lost. They are NOT an ordinary second factor and they NEVER give a session:
redeeming a code gives only a RecoveryProof, a short lived, single use record
that a later account recovery phase can consume (consume_recovery_proof_once).
No part of this module calls the session service, and there is no email or SMS
path. The recovery and authentication level agreement is not decided yet, so the
proof stays a bounded token with no authority of its own: it does not log anyone
in, it does not skip the second factor of a login, and it does not create or
change an authenticator.

Codes
-----
Each code is an independent draw of 16 random bytes (128 bits) from the secure
random source, written as 22 Base64url characters. A set has at most
MAX_RECOVERY_CODE_COUNT codes (ten by default). The plaintext codes are returned
once, after the commit, and are never stored or logged. The database holds only
the full HMAC-SHA256 digest of each code under a key of its own (the digester),
bound to the purpose and to the user, so a digest of one user is useless for
another user and for any other purpose. The digester key is independent of every
other key. It comes from the trusted configuration of the deployment: the
approved key purposes do not have a recovery digest purpose yet, which stays an
open decision.

Generating a set (generate_recovery_codes) needs a fresh, strong session (a
password AND a second factor, issued at most STEP_UP_FRESHNESS ago). The new set
and the revocation markers of every older set are committed in one transaction,
so a new set always invalidates the earlier one, and two concurrent requests
cannot leave two active sets (the compare-and-set sequence of the sets).

Redeeming (redeem_recovery_code) needs the challenge of the password step. The
attempt first passes the rate limiter (purpose "account_recovery", mandatory,
before anything is read). Then ONE transaction of the "auth" role consumes the
challenge, uses up the code (a unique marker per code, so a code works once
also for parallel requests and parallel instances) and stores the proof. A wrong
code rolls everything back and consumes nothing. Every refusal is the same
outcome for a client. A restored backup cannot make a used code or a revoked set
work again if the restore procedure raises every account generation before
traffic opens (a challenge and a proof are bound to the generation).
"""

import base64
import hashlib
import hmac
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from dataclasses import field
from datetime import datetime
from typing import NoReturn

from carelog.database.repositories.consume_mfa_challenge import consume_mfa_challenge
from carelog.database.repositories.consume_recovery_code import consume_recovery_code
from carelog.database.repositories.consume_recovery_proof import consume_recovery_proof
from carelog.database.repositories.insert_recovery_code import insert_recovery_code
from carelog.database.repositories.insert_recovery_proof import insert_recovery_proof
from carelog.database.repositories.insert_recovery_set import insert_recovery_set
from carelog.database.repositories.revoke_older_recovery_sets import (
    revoke_older_recovery_sets,
)
from carelog.security.mfa_enrollment import _get_fresh_session_user
from carelog.security.mfa_policy import CHALLENGE_LIFETIME
from carelog.security.mfa_policy import CHALLENGE_PURPOSE_MFA_LOGIN
from carelog.security.mfa_policy import MAX_RECOVERY_CODE_COUNT
from carelog.security.mfa_policy import RECOVERY_CODE_BYTE_LENGTH
from carelog.security.mfa_policy import RECOVERY_CODE_COUNT
from carelog.security.mfa_policy import RECOVERY_CODE_TEXT_LENGTH
from carelog.security.mfa_policy import RECOVERY_PROOF_LIFETIME
from carelog.security.mfa_service import _hash_challenge_token
from carelog.security.mfa_service import run_rate_limited
from carelog.security.password_authentication import PasswordAuthenticationResult
from carelog.security.rate_limit_policy import PURPOSE_ACCOUNT_RECOVERY
from carelog.security.session_policy import DEVELOPMENT_POLICY
from carelog.security.session_policy import SessionPolicy
from carelog.security.session_policy import read_clock
from carelog.security.session_policy import system_clock
from carelog.security.session_policy import to_database_time
from carelog.security.session_service import MAX_SAFE_GENERATION
from carelog.security.session_service import _run_with_retries
from carelog.security.tokens import generate_token
from carelog.security.tokens import hash_token

MIN_DIGEST_KEY_BYTES = 32
DIGEST_LABEL = b"carelog-recovery-code-v1"
DIGEST_PURPOSE = b"recovery-code"
SEPARATOR = b"\x00"
USER_ID_BYTES = 8
CODE_ALPHABET = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
    "0123456789"
    "-_"
)

# Internal reasons. They are not for a client.
REASON_CREATED = "created"
REASON_REDEEMED = "redeemed"
REASON_REFUSED = "refused"
REASON_STEP_UP_REQUIRED = "step_up_required"
GENERATE_REASONS = (REASON_CREATED, REASON_REFUSED, REASON_STEP_UP_REQUIRED)
REDEEM_REASONS = (REASON_REDEEMED, REASON_REFUSED)

EXTERNAL_REDEEMED = "recovery_proof_issued"
EXTERNAL_NOT_REDEEMED = "not_issued"

KEY_ERROR = "invalid recovery digest key"
KEY_CHANGE_ERROR = "a recovery digester cannot be changed or copied"
ARGUMENT_ERROR = "invalid recovery argument"
RESULT_ERROR = "invalid recovery result"
PROOF_TOKEN_PURPOSE = "recovery-proof"


class RecoveryCodeDigester:
    """Keyed digests (HMAC-SHA256) of recovery codes.

    It holds the key and nothing else. It cannot be changed, copied or pickled
    and it shows nothing in its repr.
    """

    __slots__ = ("_key",)

    def __init__(self, *, key: bytes) -> None:
        valid = True
        if type(key) is not bytes:
            valid = False
        elif len(key) < MIN_DIGEST_KEY_BYTES:
            valid = False
        elif key == bytes(len(key)):
            valid = False

        # Raise here, outside of any except block.
        if not valid:
            raise ValueError(KEY_ERROR)
        object.__setattr__(self, "_key", key)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError(KEY_CHANGE_ERROR)

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError(KEY_CHANGE_ERROR)

    def __reduce__(self) -> NoReturn:
        raise TypeError(KEY_CHANGE_ERROR)

    def __repr__(self) -> str:
        return "RecoveryCodeDigester(<hidden>)"

    def digest(self, user_id: int, code: str) -> bytes | None:
        """Return the 32 byte digest of a canonical code of one user.

        Returns None for text that is not a canonical recovery code.
        """
        if type(user_id) is not int:
            raise TypeError(ARGUMENT_ERROR)
        if user_id < 1:
            raise ValueError(ARGUMENT_ERROR)
        code_bytes = _decode_code(code)
        if code_bytes is None:
            return None

        message = DIGEST_LABEL + SEPARATOR + DIGEST_PURPOSE + SEPARATOR
        message += user_id.to_bytes(USER_ID_BYTES, "big") + SEPARATOR
        message += code_bytes
        return hmac.new(self._key, message, hashlib.sha256).digest()


@dataclass(frozen=True, slots=True)
class RecoveryCodeSet:
    """A new set of codes. The codes are shown once and are not in the repr."""

    codes: tuple = field(repr=False)


@dataclass(frozen=True, slots=True)
class RecoveryCodeSetOutcome:
    """The answer of generate_recovery_codes: a set or a refusal."""

    reason: str
    code_set: RecoveryCodeSet | None

    def __post_init__(self) -> None:
        valid = True
        if self.reason not in GENERATE_REASONS:
            valid = False
        elif self.reason == REASON_CREATED:
            if type(self.code_set) is not RecoveryCodeSet:
                valid = False
        elif self.code_set is not None:
            valid = False

        if not valid:
            raise ValueError(RESULT_ERROR)


@dataclass(frozen=True, slots=True)
class RecoveryProof:
    """The proof of a used recovery code. It is NOT a session.

    The token is the only copy and is not in the repr. It authorizes nothing by
    itself: a later account recovery phase consumes it once.
    """

    token: str = field(repr=False)
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class RecoveryRedemptionOutcome:
    """The answer of redeem_recovery_code: a proof or one uniform refusal."""

    reason: str
    proof: RecoveryProof | None

    def __post_init__(self) -> None:
        valid = True
        if self.reason not in REDEEM_REASONS:
            valid = False
        elif self.reason == REASON_REDEEMED:
            if type(self.proof) is not RecoveryProof:
                valid = False
        elif self.proof is not None:
            valid = False

        if not valid:
            raise ValueError(RESULT_ERROR)

    @property
    def external_code(self) -> str:
        if self.proof is not None:
            return EXTERNAL_REDEEMED
        return EXTERNAL_NOT_REDEEMED


def generate_recovery_codes(
    session_token: object,
    auth_connect: Callable,
    mfa_connect: Callable,
    digester: object,
    policy: SessionPolicy = DEVELOPMENT_POLICY,
    clock: Callable = system_clock,
    count: int = RECOVERY_CODE_COUNT,
) -> RecoveryCodeSetOutcome:
    """Create a new set of recovery codes and revoke the earlier sets.

    It needs a fresh, strong session; the user comes from that session. The
    plaintext codes are in the answer only after the commit succeeded. An
    unknown commit result raises SessionCommitUnknownError: the codes were never
    shown, so the user generates a new set.
    """
    _check_policy(policy)
    read_clock(clock)
    if type(digester) is not RecoveryCodeDigester:
        raise TypeError(ARGUMENT_ERROR)
    valid_count = True
    if type(count) is not int:
        valid_count = False
    elif count < 1:
        valid_count = False
    elif count > MAX_RECOVERY_CODE_COUNT:
        valid_count = False
    if not valid_count:
        raise ValueError(ARGUMENT_ERROR)

    session_user = _get_fresh_session_user(session_token, auth_connect, policy, clock)
    if session_user is None:
        return RecoveryCodeSetOutcome(REASON_STEP_UP_REQUIRED, None)
    user_id = session_user[0]

    codes = []
    digests = []
    while len(codes) < count:
        code = _generate_code()
        digest = digester.digest(user_id, code)
        # A duplicate has a probability of about 2**-120 and is skipped.
        if digest in digests:
            continue
        codes.append(code)
        digests.append(digest)

    def work(cursor: object) -> tuple:
        created = insert_recovery_set(cursor, user_id, count)
        if created is None:
            return (REASON_REFUSED, False)
        set_id = created[0]
        for digest in digests:
            insert_recovery_code(cursor, set_id, user_id, digest)
        revoke_older_recovery_sets(cursor, user_id, set_id)
        return (REASON_CREATED, True)

    reason = _run_with_retries(mfa_connect, work, policy.max_issue_attempts)
    if reason != REASON_CREATED:
        return RecoveryCodeSetOutcome(REASON_REFUSED, None)
    return RecoveryCodeSetOutcome(REASON_CREATED, RecoveryCodeSet(tuple(codes)))


def redeem_recovery_code(
    result: object,
    challenge_token: object,
    code: object,
    source: object,
    limiter: object,
    auth_connect: Callable,
    digester: object,
    policy: SessionPolicy = DEVELOPMENT_POLICY,
    clock: Callable = system_clock,
) -> RecoveryRedemptionOutcome:
    """Use a recovery code once and return a bounded proof, never a session.

    result must be the PasswordAuthenticationResult of SEC-16 for the same
    challenge. The limiter must be the one of the purpose "account_recovery".
    """
    _check_policy(policy)
    read_clock(clock)
    if type(result) is not PasswordAuthenticationResult:
        raise TypeError(ARGUMENT_ERROR)
    if type(digester) is not RecoveryCodeDigester:
        raise TypeError(ARGUMENT_ERROR)

    # A challenge or a code that is not well formed needs no budget and no work.
    challenge_digest = _hash_challenge_token(challenge_token)
    if challenge_digest is None:
        return RecoveryRedemptionOutcome(REASON_REFUSED, None)
    code_digest = digester.digest(result.user_id, code)
    if code_digest is None:
        return RecoveryRedemptionOutcome(REASON_REFUSED, None)
    if result.auth_generation < 1:
        return RecoveryRedemptionOutcome(REASON_REFUSED, None)
    if result.auth_generation >= MAX_SAFE_GENERATION:
        return RecoveryRedemptionOutcome(REASON_REFUSED, None)

    def operation() -> RecoveryRedemptionOutcome:
        return _redeem(result, challenge_digest, code_digest, auth_connect, policy, clock)

    return run_rate_limited(
        limiter, PURPOSE_ACCOUNT_RECOVERY, result.user_id, source, operation
    )


def consume_recovery_proof_once(
    proof_token: object,
    user_id: object,
    auth_connect: Callable,
    policy: SessionPolicy = DEVELOPMENT_POLICY,
    clock: Callable = system_clock,
) -> bool:
    """Consume a recovery proof once. For the account recovery phase.

    Returns True only for the one call that consumed an unexpired proof of this
    user, whose account generation has not changed since. Every other case is
    False. The proof gives no session by itself.
    """
    _check_policy(policy)
    now = read_clock(clock)
    if type(user_id) is not int:
        raise TypeError(ARGUMENT_ERROR)
    if user_id < 1:
        raise ValueError(ARGUMENT_ERROR)

    digest = None
    try:
        digest = hash_token(proof_token, purpose=PROOF_TOKEN_PURPOSE)
    except (TypeError, ValueError):
        digest = None
    if digest is None:
        return False

    max_age_seconds = int(RECOVERY_PROOF_LIFETIME.total_seconds())

    def work(cursor: object) -> tuple:
        consumed = consume_recovery_proof(
            cursor, digest, user_id, to_database_time(now), max_age_seconds
        )
        return (consumed is not None, True)

    return _run_with_retries(auth_connect, work, policy.max_issue_attempts)


def _redeem(
    result: PasswordAuthenticationResult,
    challenge_digest: bytes,
    code_digest: bytes,
    auth_connect: Callable,
    policy: SessionPolicy,
    clock: Callable,
) -> RecoveryRedemptionOutcome:
    """Run after the rate limiter allowed the attempt."""
    now = read_clock(clock)
    expires_at = now + RECOVERY_PROOF_LIFETIME
    database_now = to_database_time(now)
    context = {"token": None}

    def work(cursor: object) -> tuple:
        consumed = consume_mfa_challenge(
            cursor,
            challenge_digest,
            CHALLENGE_PURPOSE_MFA_LOGIN,
            result.user_id,
            result.credential_id,
            result.credential_version,
            result.auth_generation,
            database_now,
            int(CHALLENGE_LIFETIME.total_seconds()),
        )
        if consumed is None:
            return (REASON_REFUSED, False)

        used = consume_recovery_code(cursor, code_digest, result.user_id)
        if used is None:
            return (REASON_REFUSED, False)

        # A new token for every attempt. Only the digest goes to the database.
        token = generate_token()
        proof_digest = hash_token(token, purpose=PROOF_TOKEN_PURPOSE)
        context["token"] = token
        stored = insert_recovery_proof(
            cursor,
            result.user_id,
            proof_digest,
            result.credential_id,
            result.credential_version,
            result.auth_generation,
            database_now,
            to_database_time(expires_at),
        )
        if stored is None:
            return (REASON_REFUSED, False)
        return (REASON_REDEEMED, True)

    succeeded = False
    try:
        reason = _run_with_retries(auth_connect, work, policy.max_issue_attempts)
        succeeded = True
    finally:
        if not succeeded:
            # No token stays in the frame of a traceback after a failure.
            context["token"] = None

    if reason != REASON_REDEEMED:
        context["token"] = None
        return RecoveryRedemptionOutcome(REASON_REFUSED, None)
    proof = RecoveryProof(token=context["token"], expires_at=expires_at)
    return RecoveryRedemptionOutcome(REASON_REDEEMED, proof)


def _generate_code() -> str:
    """Return a new recovery code: 16 random bytes as 22 Base64url characters."""
    random_bytes = secrets.token_bytes(RECOVERY_CODE_BYTE_LENGTH)
    # Zero bytes only means that the random source is broken.
    if random_bytes == bytes(RECOVERY_CODE_BYTE_LENGTH):
        raise ValueError(ARGUMENT_ERROR)
    return _encode_code(random_bytes)


def _encode_code(code_bytes: bytes) -> str:
    padded = base64.urlsafe_b64encode(code_bytes)
    return padded.rstrip(b"=").decode("ascii")


def _decode_code(code: object) -> bytes | None:
    """Return the 16 bytes of a canonical code, or None."""
    if type(code) is not str:
        return None
    if len(code) != RECOVERY_CODE_TEXT_LENGTH:
        return None
    for character in code:
        if character not in CODE_ALPHABET:
            return None

    decoded = None
    try:
        decoded = base64.b64decode(code + "==", altchars=b"-_", validate=True)
    except ValueError:
        decoded = None
    if decoded is None:
        return None
    if len(decoded) != RECOVERY_CODE_BYTE_LENGTH:
        return None
    # The last character has unused bits. Only the text that the encoder
    # produces is accepted.
    if _encode_code(decoded) != code:
        return None
    return decoded


def _check_policy(policy: object) -> None:
    if type(policy) is not SessionPolicy:
        raise ValueError(ARGUMENT_ERROR)
