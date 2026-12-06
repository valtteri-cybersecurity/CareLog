"""Rate limit policy (SEC-19).

The policy is immutable and is chosen by the server. A client can never set a
limit, a window or a capacity. A policy that would leave a protection out
cannot be created: every one of the four dimensions needs a short window
(a burst limit) and a long window (a sustained attack limit), and every
capacity pool needs a limit.

The numbers of DEVELOPMENT_PASSWORD_LOGIN_POLICY are a bounded DEVELOPMENT
profile. The roadmap has no approved production limits, so they are an open
decision and production use stays blocked until the numbers are approved and
measured (false lockout rate, Argon2id capacity of the real runtime).

Dimensions. Each one is counted independently and an attempt is allowed only
if ALL of them have room:

- account: the login identifier (login_rate_limit_key, the same for every
  letter case). Unknown identifiers are counted exactly like known ones.
- source: the trusted network source of the request.
- account_source: the pair of both.
- global: all attempts of one purpose, so a flood of random identifiers from
  many sources is still bounded.

Windows are fixed windows. Their edges allow up to twice the limit across two
neighbouring windows. This is accepted for a bounded and simple state.

The purposes keep MFA and account recovery apart from the password login: the
same infrastructure is used, but with separate counters and limits.
"""

from dataclasses import dataclass

PURPOSE_PASSWORD_LOGIN = "password_login"
PURPOSE_MFA_VERIFY = "mfa_verify"
PURPOSE_ACCOUNT_RECOVERY = "account_recovery"
PURPOSES = (
    PURPOSE_PASSWORD_LOGIN,
    PURPOSE_MFA_VERIFY,
    PURPOSE_ACCOUNT_RECOVERY,
)

DIMENSION_ACCOUNT = "account"
DIMENSION_SOURCE = "source"
DIMENSION_ACCOUNT_SOURCE = "account_source"
DIMENSION_GLOBAL = "global"
DIMENSIONS = (
    DIMENSION_ACCOUNT,
    DIMENSION_SOURCE,
    DIMENSION_ACCOUNT_SOURCE,
    DIMENSION_GLOBAL,
)

# Capacity pools of heavy operations. They match the pools of migration 19.
POOL_ARGON2ID_STANDARD = "argon2id_standard"
POOL_ARGON2ID_STRONG = "argon2id_strong"
CAPACITY_POOLS = (
    POOL_ARGON2ID_STANDARD,
    POOL_ARGON2ID_STRONG,
)

# System limits. A policy outside them is refused.
MAX_RULES = 16
MIN_WINDOW_SECONDS = 1
MAX_WINDOW_SECONDS = 86400
# A window up to this long is a burst window, from this long is a sustained
# window. A policy needs one of each for every dimension.
MAX_BURST_WINDOW_SECONDS = 300
MIN_SUSTAINED_WINDOW_SECONDS = 3600
MAX_ATTEMPT_LIMIT = 100000
MAX_CAPACITY_SLOTS = 32
MIN_LEASE_SECONDS = 5
MAX_LEASE_SECONDS = 300
MAX_STORE_ATTEMPTS_LIMIT = 5
MAX_BACKOFF_SECONDS = 2.0
MIN_RETENTION_GRACE_SECONDS = 60
MAX_RETENTION_GRACE_SECONDS = 3600

POLICY_ERROR = "invalid rate limit policy"


def _is_plain_int(value: object) -> bool:
    # bool is a subclass of int and is not accepted.
    return type(value) is int


def _is_plain_number(value: object) -> bool:
    return type(value) is int or type(value) is float


@dataclass(frozen=True, slots=True)
class LimitRule:
    """At most max_attempts attempts per window of one dimension."""

    dimension: str
    window_seconds: int
    max_attempts: int

    def __post_init__(self) -> None:
        valid = True
        if self.dimension not in DIMENSIONS:
            valid = False
        elif not _is_plain_int(self.window_seconds):
            valid = False
        elif self.window_seconds < MIN_WINDOW_SECONDS:
            valid = False
        elif self.window_seconds > MAX_WINDOW_SECONDS:
            valid = False
        elif not _is_plain_int(self.max_attempts):
            valid = False
        elif self.max_attempts < 1:
            valid = False
        elif self.max_attempts > MAX_ATTEMPT_LIMIT:
            valid = False

        # Raise here, outside of any except block.
        if not valid:
            raise ValueError(POLICY_ERROR)


@dataclass(frozen=True, slots=True)
class CapacityRule:
    """At most slots heavy operations at the same time in one pool."""

    pool: str
    slots: int

    def __post_init__(self) -> None:
        valid = True
        if self.pool not in CAPACITY_POOLS:
            valid = False
        elif not _is_plain_int(self.slots):
            valid = False
        elif self.slots < 1:
            valid = False
        elif self.slots > MAX_CAPACITY_SLOTS:
            valid = False

        if not valid:
            raise ValueError(POLICY_ERROR)


@dataclass(frozen=True, slots=True)
class RateLimitPolicy:
    """The complete rules of one purpose. See the module text."""

    purpose: str
    rules: tuple
    capacity: tuple
    lease_seconds: int
    max_store_attempts: int
    backoff_base_seconds: float
    backoff_cap_seconds: float
    retention_grace_seconds: int

    def __post_init__(self) -> None:
        valid = self._is_valid()

        # Raise here, outside of any except block.
        if not valid:
            raise ValueError(POLICY_ERROR)

    def _is_valid(self) -> bool:
        if self.purpose not in PURPOSES:
            return False
        if not self._rules_are_valid():
            return False
        if not self._capacity_is_valid():
            return False
        if not _is_plain_int(self.lease_seconds):
            return False
        if self.lease_seconds < MIN_LEASE_SECONDS:
            return False
        if self.lease_seconds > MAX_LEASE_SECONDS:
            return False
        if not _is_plain_int(self.max_store_attempts):
            return False
        if self.max_store_attempts < 1:
            return False
        if self.max_store_attempts > MAX_STORE_ATTEMPTS_LIMIT:
            return False
        if not _is_plain_number(self.backoff_base_seconds):
            return False
        if not _is_plain_number(self.backoff_cap_seconds):
            return False
        if self.backoff_base_seconds <= 0:
            return False
        if self.backoff_cap_seconds < self.backoff_base_seconds:
            return False
        if self.backoff_cap_seconds > MAX_BACKOFF_SECONDS:
            return False
        if not _is_plain_int(self.retention_grace_seconds):
            return False
        if self.retention_grace_seconds < MIN_RETENTION_GRACE_SECONDS:
            return False
        if self.retention_grace_seconds > MAX_RETENTION_GRACE_SECONDS:
            return False
        return True

    def _rules_are_valid(self) -> bool:
        if type(self.rules) is not tuple:
            return False
        if len(self.rules) > MAX_RULES:
            return False

        seen = []
        burst_dimensions = []
        sustained_dimensions = []

        for rule in self.rules:
            if type(rule) is not LimitRule:
                return False
            key = (rule.dimension, rule.window_seconds)
            if key in seen:
                return False
            seen.append(key)

            if rule.window_seconds <= MAX_BURST_WINDOW_SECONDS:
                burst_dimensions.append(rule.dimension)
            if rule.window_seconds >= MIN_SUSTAINED_WINDOW_SECONDS:
                sustained_dimensions.append(rule.dimension)

        # Every dimension needs a burst rule and a sustained rule.
        for dimension in DIMENSIONS:
            if dimension not in burst_dimensions:
                return False
            if dimension not in sustained_dimensions:
                return False
        return True

    def _capacity_is_valid(self) -> bool:
        if type(self.capacity) is not tuple:
            return False

        pools = []
        for rule in self.capacity:
            if type(rule) is not CapacityRule:
                return False
            if rule.pool in pools:
                return False
            pools.append(rule.pool)

        # Every pool needs a limit, so no heavy operation is unlimited.
        for pool in CAPACITY_POOLS:
            if pool not in pools:
                return False
        return True

    def get_capacity_slots(self, pool: str) -> int | None:
        """Return the slot limit of a pool, or None for an unknown pool."""
        for rule in self.capacity:
            if rule.pool == pool:
                return rule.slots
        return None


# A bounded DEVELOPMENT profile for the password login. It is not the
# production policy: the production limits are an open decision. The capacity
# of the standard pool (m=19456 KiB, about 19 MiB each) and of the strong pool
# (m=65536 KiB, p=4) must be fitted to the memory and the CPU of the real
# runtime by measurement.
DEVELOPMENT_PASSWORD_LOGIN_POLICY = RateLimitPolicy(
    purpose=PURPOSE_PASSWORD_LOGIN,
    rules=(
        LimitRule(DIMENSION_ACCOUNT, 60, 5),
        LimitRule(DIMENSION_ACCOUNT, 3600, 20),
        LimitRule(DIMENSION_SOURCE, 60, 20),
        LimitRule(DIMENSION_SOURCE, 3600, 100),
        LimitRule(DIMENSION_ACCOUNT_SOURCE, 60, 3),
        LimitRule(DIMENSION_ACCOUNT_SOURCE, 3600, 10),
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
