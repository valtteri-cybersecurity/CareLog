"""Rate limiting gate in front of the password authentication (SEC-19).

authenticate_with_rate_limit is the ONLY entry that a later public
authentication path may use for a password check. It asks the distributed rate
limiter first and starts authenticate_password (SEC-16) only for an allowed
attempt. For a refused attempt NOTHING of the following happens: no user
lookup, no credential lookup, no Argon2id or dummy verification, no MFA step
and no session step. A later MFA or account recovery service uses the same
limiter with its own purpose (rate_limit_policy.PURPOSES) and its own policy,
so its counters and limits stay apart from the password login.

The gate cannot be made impossible to go around in Python: authenticate_password
stays a public function with its SEC-16 contract. A test (a static check of the
imports of the whole carelog package) fails if any other module imports it, so
a new public path cannot call it directly without the test failing. Do not
create a public FastAPI login endpoint that does not call this gate.

Order of the steps:

1. The hashing configuration is checked (PasswordConfigError, as in SEC-16, for
   every input alike). The source must be a TrustedSourceContext.
2. The rate limit key is login_rate_limit_key(identifier): the same for every
   letter case. An identifier that cannot be a login identifier gets the same
   cheap rejection as in SEC-16 (REASON_INVALID_INPUT) without any database
   or Argon2id work, so it needs no budget. Every other identifier, known or
   unknown, is counted alike: the limiter never looks up an account, so the
   behavior cannot show whether an account exists.
3. The limiter admits the attempt (one atomic reservation of all counters and
   one capacity slot) or refuses it.
4. Only for an allowed attempt: authenticate_password runs. The slot is given
   back when it ends, also after an error.
5. If the lease of the slot ended while the operation ran, the capacity may
   have been given to another operation early. The result is then not used
   (AuthenticationUnavailableError, UNAVAILABLE_LEASE_EXPIRED): fail closed.

Errors for the API layer (generic and independent of the account):

- AuthenticationRateLimitedError: too many attempts. The API layer answers
  HTTP 429 with the external code EXTERNAL_RATE_LIMITED and a Retry-After of
  retry_after_seconds. It does not say which limit applied.
- AuthenticationUnavailableError (the SEC-16 contract, unchanged): the
  provider failed, the commit result was unknown, the capacity is full, or the
  lease ended. The API layer answers HTTP 503 with EXTERNAL_UNAVAILABLE. A
  failure of the rate limiter never allows an attempt without limits.

event_code of the errors and the codes of rate_limiter.SECURITY_EVENT_CODES are
for the later logging only (never with an identifier) and never go to a client.
"""

import unicodedata
from collections.abc import Callable

from carelog.security.password_authentication import AuthenticationUnavailableError
from carelog.security.password_authentication import PasswordAuthenticationOutcome
from carelog.security.password_authentication import authenticate_password
from carelog.security.password_authentication import login_rate_limit_key
from carelog.security.credential_verification import REASON_INVALID_INPUT
from carelog.security.passwords import DEFAULT_CONFIG
from carelog.security.passwords import PasswordConfigError
from carelog.security.passwords import PasswordHashingConfig
from carelog.security.rate_limit_policy import POOL_ARGON2ID_STANDARD
from carelog.security.rate_limit_policy import POOL_ARGON2ID_STRONG
from carelog.security.rate_limit_policy import PURPOSE_PASSWORD_LOGIN
from carelog.security.rate_limit_source import TrustedSourceContext
from carelog.security.rate_limiter import EVENT_CAPACITY_EXCEEDED
from carelog.security.rate_limiter import EVENT_LEASE_EXPIRED
from carelog.security.rate_limiter import EXTERNAL_RATE_LIMITED
from carelog.security.rate_limiter import KIND_CAPACITY_EXCEEDED
from carelog.security.rate_limiter import KIND_RATE_LIMITED
from carelog.security.rate_limiter import DistributedRateLimiter

# Internal codes of AuthenticationUnavailableError added by the gate. The
# SEC-16 codes are unchanged.
UNAVAILABLE_RATE_LIMITER = "rate_limiter"
UNAVAILABLE_CAPACITY = "capacity"
UNAVAILABLE_LEASE_EXPIRED = "lease_expired"

# The approved Argon2id profiles and the capacity pool of each.
MEMORY_COST_STANDARD_KIB = 19456
MEMORY_COST_STRONG_KIB = 65536

CONFIG_ERROR = "invalid password hashing configuration"
GATE_ERROR = "invalid authentication gate arguments"
RATE_LIMITED_ERROR = "too many authentication attempts"


class AuthenticationRateLimitedError(Exception):
    """The attempt was refused because a limit was reached.

    The message is fixed. retry_after_seconds is the time until the window
    that is full ends. event_code is for later logging only.
    """

    external_code = EXTERNAL_RATE_LIMITED

    def __init__(self, retry_after_seconds: int, event_code: str) -> None:
        super().__init__(RATE_LIMITED_ERROR)
        self.retry_after_seconds = retry_after_seconds
        self.event_code = event_code

    def __reduce__(self) -> tuple[type, tuple[int, str]]:
        # Copying must keep the values, which are not part of args.
        return (
            AuthenticationRateLimitedError,
            (self.retry_after_seconds, self.event_code),
        )


class AuthenticationRefusedError(AuthenticationUnavailableError):
    """A refusal of the gate that is not a rate limit.

    It is an AuthenticationUnavailableError, so the SEC-16 contract of the API
    layer holds: one generic temporary failure. event_code is for later
    logging only.
    """

    def __init__(self, code: str, event_code: str) -> None:
        super().__init__(code)
        self.event_code = event_code

    def __reduce__(self) -> tuple[type, tuple[str, str]]:
        return (AuthenticationRefusedError, (self.code, self.event_code))


def get_account_limit_key(identifier: object) -> str | None:
    """Return the account key of the limiter, or None for unusable input.

    login_rate_limit_key only lowercases with Python rules. The database
    compares with its own lower(), which maps some characters differently
    (for example U+0130 becomes "i" there, but "i" plus a combining dot in
    Python). Different Python keys could then reach the same account. So the
    key is made coarser than any of these: compatibility decomposition (NFKD),
    removal of combining marks, then case folding. Extra collisions between
    different addresses only make the limit stricter, never weaker.
    """
    key = login_rate_limit_key(identifier)
    if key is None:
        return None

    decomposed = unicodedata.normalize("NFKD", key)
    kept = []
    for character in decomposed:
        if not unicodedata.combining(character):
            kept.append(character)
    return "".join(kept).casefold()


def get_capacity_pool(config: PasswordHashingConfig) -> str:
    """Return the capacity pool of an Argon2id profile.

    The profile m=19456, t=2, p=1 and the profile m=65536, t=3, p=4 are
    approved. Each has its own pool, because their cost is very different.
    """
    if type(config) is not PasswordHashingConfig:
        raise PasswordConfigError(CONFIG_ERROR)
    if config.memory_cost_kib == MEMORY_COST_STRONG_KIB:
        return POOL_ARGON2ID_STRONG
    return POOL_ARGON2ID_STANDARD


def authenticate_with_rate_limit(
    identifier: object,
    password: object,
    source: TrustedSourceContext,
    limiter: DistributedRateLimiter,
    directory_connect: Callable,
    auth_connect: Callable,
    config: PasswordHashingConfig = DEFAULT_CONFIG,
) -> PasswordAuthenticationOutcome:
    """Check a login only for an attempt that the rate limiter allows.

    See the module text. directory_connect and auth_connect are passed to
    authenticate_password unchanged.
    """
    # A wrong configuration is refused before any work, for every input.
    if type(config) is not PasswordHashingConfig:
        raise PasswordConfigError(CONFIG_ERROR)

    valid = True
    if type(source) is not TrustedSourceContext:
        valid = False
    elif type(limiter) is not DistributedRateLimiter:
        valid = False
    elif limiter.purpose != PURPOSE_PASSWORD_LOGIN:
        valid = False
    if not valid:
        raise TypeError(GATE_ERROR)

    account_key = get_account_limit_key(identifier)
    if account_key is None:
        # The same rejection as SEC-16 gives, and no work is done.
        return PasswordAuthenticationOutcome(REASON_INVALID_INPUT, None)

    pool = get_capacity_pool(config)
    decision = limiter.admit(account_key=account_key, source=source, pool=pool)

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
        outcome = authenticate_password(
            identifier, password, directory_connect, auth_connect, config
        )
        # Judged right after the operation, before the release call can
        # take more time.
        live = limiter.lease_is_live(lease)
    finally:
        # The slot is given back after a result and after an error.
        limiter.release(lease)

    if not live:
        raise AuthenticationRefusedError(UNAVAILABLE_LEASE_EXPIRED, EVENT_LEASE_EXPIRED)
    return outcome
