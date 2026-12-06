"""Policy values of multi-factor authentication (SEC-25).

All values are chosen by the server. A client can never choose a lifetime, a
number of codes or a step size. The time limits are DEVELOPMENT values that stay
inside the approved ceilings; the production values are an open decision of the
production phase (like the session policy of SEC-17).

The approved TOTP profile (RFC 6238, HMAC-SHA256, 32 byte seed, six digits,
30 seconds, at most one step of clock difference) is in carelog.security.totp.
"""

from datetime import timedelta

from carelog.security.rate_limit_policy import CapacityRule
from carelog.security.rate_limit_policy import DIMENSION_ACCOUNT
from carelog.security.rate_limit_policy import DIMENSION_ACCOUNT_SOURCE
from carelog.security.rate_limit_policy import DIMENSION_GLOBAL
from carelog.security.rate_limit_policy import DIMENSION_SOURCE
from carelog.security.rate_limit_policy import LimitRule
from carelog.security.rate_limit_policy import POOL_ARGON2ID_STANDARD
from carelog.security.rate_limit_policy import POOL_ARGON2ID_STRONG
from carelog.security.rate_limit_policy import PURPOSE_ACCOUNT_RECOVERY
from carelog.security.rate_limit_policy import PURPOSE_MFA_VERIFY
from carelog.security.rate_limit_policy import RateLimitPolicy
from carelog.security.session_policy import MAX_EVIDENCE_LIFETIME

# Purposes of a row in mfa_challenges. They match the CHECK constraint.
CHALLENGE_PURPOSE_MFA_LOGIN = "mfa-login"
CHALLENGE_PURPOSE_RECOVERY_PROOF = "recovery-proof"

# The age limit of a login challenge counts from issued_at. It is the five
# minute limit of SEC-17 (MAX_EVIDENCE_LIFETIME), which is not weakened.
CHALLENGE_LIFETIME = MAX_EVIDENCE_LIFETIME
# At most this many open challenges per account, so the stored rows stay
# bounded even when the password step is repeated.
MAX_OPEN_CHALLENGES = 5

# Replacing or revoking an authenticator, and creating recovery codes, needs a
# session that was issued (after a password AND a second factor) at most this
# long ago.
STEP_UP_FRESHNESS = timedelta(minutes=5)
# A pending enrollment ends after this time and is then useless. It is not
# longer than the freshness, so the session that started an enrollment is still
# fresh when the first code is confirmed.
ENROLLMENT_LIFETIME = STEP_UP_FRESHNESS
# At most this many pending enrollments per account.
MAX_PENDING_ENROLLMENTS = 3

# The evidence object that the MFA service makes after a correct code is used
# at once. Its expiry is this short, far below MAX_EVIDENCE_LIFETIME.
VERIFIED_EVIDENCE_LIFETIME = timedelta(seconds=60)

# Recovery codes: independent 16 byte draws (128 bits) each, 22 Base64url
# characters. The number per set is bounded.
RECOVERY_CODE_COUNT = 10
MAX_RECOVERY_CODE_COUNT = 20
RECOVERY_CODE_BYTE_LENGTH = 16
RECOVERY_CODE_TEXT_LENGTH = 22
# The proof of a used recovery code is NOT a session. It lives this long and
# can be consumed once by a later account recovery phase.
RECOVERY_PROOF_LIFETIME = timedelta(minutes=10)

# Retention of ended records. The maintenance account removes a record only
# after this grace time.
MFA_RETENTION_GRACE = timedelta(hours=1)
MAX_PURGE_BATCH = 1000

# At most this many attempts to choose an unused authenticator id.
MAX_ID_ATTEMPTS = 3
# The id of an authenticator is a random positive number below this limit
# (it must fit the AAD, which allows ids up to 2**63 - 1).
AUTHENTICATOR_ID_LIMIT = 2**62

# DEVELOPMENT rate limits of the second step. They are stricter than the
# password limits because a six digit code can be guessed much easier than a
# password. They are not the production policy.
DEVELOPMENT_MFA_VERIFY_POLICY = RateLimitPolicy(
    purpose=PURPOSE_MFA_VERIFY,
    rules=(
        LimitRule(DIMENSION_ACCOUNT, 60, 5),
        LimitRule(DIMENSION_ACCOUNT, 3600, 10),
        LimitRule(DIMENSION_SOURCE, 60, 20),
        LimitRule(DIMENSION_SOURCE, 3600, 100),
        LimitRule(DIMENSION_ACCOUNT_SOURCE, 60, 3),
        LimitRule(DIMENSION_ACCOUNT_SOURCE, 3600, 8),
        LimitRule(DIMENSION_GLOBAL, 60, 200),
        LimitRule(DIMENSION_GLOBAL, 3600, 3000),
    ),
    capacity=(
        CapacityRule(POOL_ARGON2ID_STANDARD, 4),
        CapacityRule(POOL_ARGON2ID_STRONG, 2),
    ),
    lease_seconds=30,
    max_store_attempts=3,
    backoff_base_seconds=0.02,
    backoff_cap_seconds=0.2,
    retention_grace_seconds=300,
)

# A recovery code has 128 bits, but its use is a high risk step, so the
# limits are the strictest.
DEVELOPMENT_ACCOUNT_RECOVERY_POLICY = RateLimitPolicy(
    purpose=PURPOSE_ACCOUNT_RECOVERY,
    rules=(
        LimitRule(DIMENSION_ACCOUNT, 60, 3),
        LimitRule(DIMENSION_ACCOUNT, 3600, 5),
        LimitRule(DIMENSION_SOURCE, 60, 10),
        LimitRule(DIMENSION_SOURCE, 3600, 50),
        LimitRule(DIMENSION_ACCOUNT_SOURCE, 60, 2),
        LimitRule(DIMENSION_ACCOUNT_SOURCE, 3600, 5),
        LimitRule(DIMENSION_GLOBAL, 60, 100),
        LimitRule(DIMENSION_GLOBAL, 3600, 1500),
    ),
    capacity=(
        CapacityRule(POOL_ARGON2ID_STANDARD, 4),
        CapacityRule(POOL_ARGON2ID_STRONG, 2),
    ),
    lease_seconds=30,
    max_store_attempts=3,
    backoff_base_seconds=0.02,
    backoff_cap_seconds=0.2,
    retention_grace_seconds=300,
)
