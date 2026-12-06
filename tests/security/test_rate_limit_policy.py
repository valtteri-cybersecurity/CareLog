import dataclasses

import pytest

from carelog.database.postgres_migrations import v019_rate_limiting
from carelog.security import rate_limit_policy as policy
from carelog.security.rate_limit_policy import CapacityRule
from carelog.security.rate_limit_policy import DEVELOPMENT_PASSWORD_LOGIN_POLICY
from carelog.security.rate_limit_policy import LimitRule
from carelog.security.rate_limit_policy import RateLimitPolicy


def valid_rules():
    # Every dimension has a burst rule (up to 300 s) and a sustained rule (1 h)
    return (
        LimitRule(policy.DIMENSION_ACCOUNT, 60, 5),
        LimitRule(policy.DIMENSION_ACCOUNT, 3600, 20),
        LimitRule(policy.DIMENSION_SOURCE, 60, 20),
        LimitRule(policy.DIMENSION_SOURCE, 3600, 100),
        LimitRule(policy.DIMENSION_ACCOUNT_SOURCE, 60, 3),
        LimitRule(policy.DIMENSION_ACCOUNT_SOURCE, 3600, 10),
        LimitRule(policy.DIMENSION_GLOBAL, 60, 200),
        LimitRule(policy.DIMENSION_GLOBAL, 3600, 3000),
    )


def valid_capacity():
    return (
        CapacityRule(policy.POOL_ARGON2ID_STANDARD, 4),
        CapacityRule(policy.POOL_ARGON2ID_STRONG, 2),
    )


def make_policy(**changes):
    values = {
        "purpose": policy.PURPOSE_PASSWORD_LOGIN,
        "rules": valid_rules(),
        "capacity": valid_capacity(),
        "lease_seconds": 30,
        "max_store_attempts": 3,
        "backoff_base_seconds": 0.02,
        "backoff_cap_seconds": 0.2,
        "retention_grace_seconds": 300,
    }
    values.update(changes)
    return RateLimitPolicy(**values)


def assert_invalid_policy(error_info):
    assert str(error_info.value) == policy.POLICY_ERROR


# A valid base policy is accepted, so the rejections below test one change each.


def test_valid_policy_is_accepted():
    make_policy()


@pytest.mark.parametrize("dimension", policy.DIMENSIONS)
def test_every_dimension_needs_a_burst_rule(dimension):
    rules = []
    for rule in valid_rules():
        if rule.dimension == dimension and rule.window_seconds <= policy.MAX_BURST_WINDOW_SECONDS:
            continue
        rules.append(rule)

    with pytest.raises(ValueError) as error:
        make_policy(rules=tuple(rules))
    assert_invalid_policy(error)


@pytest.mark.parametrize("dimension", policy.DIMENSIONS)
def test_every_dimension_needs_a_sustained_rule(dimension):
    rules = []
    for rule in valid_rules():
        if rule.dimension == dimension and rule.window_seconds >= policy.MIN_SUSTAINED_WINDOW_SECONDS:
            continue
        rules.append(rule)

    with pytest.raises(ValueError) as error:
        make_policy(rules=tuple(rules))
    assert_invalid_policy(error)


def test_duplicate_rule_is_rejected():
    rules = valid_rules() + (LimitRule(policy.DIMENSION_ACCOUNT, 60, 9),)

    with pytest.raises(ValueError) as error:
        make_policy(rules=rules)
    assert_invalid_policy(error)


def test_more_than_the_maximum_number_of_rules_is_rejected():
    rules = []
    for window in range(120, 120 + policy.MAX_RULES + 1):
        rules.append(LimitRule(policy.DIMENSION_GLOBAL, window, 1))
    rules = valid_rules() + tuple(rules)

    with pytest.raises(ValueError) as error:
        make_policy(rules=rules)
    assert_invalid_policy(error)


def test_rules_must_be_a_tuple_of_limit_rules():
    with pytest.raises(ValueError) as error:
        make_policy(rules=list(valid_rules()))
    assert_invalid_policy(error)

    with pytest.raises(ValueError) as error:
        make_policy(rules=valid_rules()[:-1] + (("global", 3600, 3000),))
    assert_invalid_policy(error)


@pytest.mark.parametrize(
    "dimension, window, attempts",
    [
        ("unknown", 60, 5),
        (policy.DIMENSION_ACCOUNT, 0, 5),
        (policy.DIMENSION_ACCOUNT, policy.MAX_WINDOW_SECONDS + 1, 5),
        (policy.DIMENSION_ACCOUNT, True, 5),
        (policy.DIMENSION_ACCOUNT, 60.0, 5),
        (policy.DIMENSION_ACCOUNT, 60, 0),
        (policy.DIMENSION_ACCOUNT, 60, policy.MAX_ATTEMPT_LIMIT + 1),
        (policy.DIMENSION_ACCOUNT, 60, True),
        (policy.DIMENSION_ACCOUNT, 60, 5.0),
    ],
)
def test_limit_rule_bounds_are_enforced(dimension, window, attempts):
    with pytest.raises(ValueError) as error:
        LimitRule(dimension, window, attempts)
    assert_invalid_policy(error)


def test_limit_rule_accepts_the_bounds():
    LimitRule(policy.DIMENSION_ACCOUNT, policy.MIN_WINDOW_SECONDS, 1)
    LimitRule(policy.DIMENSION_ACCOUNT, policy.MAX_WINDOW_SECONDS, policy.MAX_ATTEMPT_LIMIT)


@pytest.mark.parametrize(
    "pool, slots",
    [
        ("argon2id_unknown", 1),
        (policy.POOL_ARGON2ID_STANDARD, 0),
        (policy.POOL_ARGON2ID_STANDARD, policy.MAX_CAPACITY_SLOTS + 1),
        (policy.POOL_ARGON2ID_STANDARD, True),
        (policy.POOL_ARGON2ID_STANDARD, 2.0),
    ],
)
def test_capacity_rule_bounds_are_enforced(pool, slots):
    with pytest.raises(ValueError) as error:
        CapacityRule(pool, slots)
    assert_invalid_policy(error)


def test_capacity_rule_accepts_the_bounds():
    CapacityRule(policy.POOL_ARGON2ID_STANDARD, 1)
    CapacityRule(policy.POOL_ARGON2ID_STRONG, policy.MAX_CAPACITY_SLOTS)


def test_missing_pool_is_rejected():
    with pytest.raises(ValueError) as error:
        make_policy(capacity=(CapacityRule(policy.POOL_ARGON2ID_STANDARD, 4),))
    assert_invalid_policy(error)


def test_duplicate_pool_is_rejected():
    capacity = (
        CapacityRule(policy.POOL_ARGON2ID_STANDARD, 4),
        CapacityRule(policy.POOL_ARGON2ID_STANDARD, 2),
    )

    with pytest.raises(ValueError) as error:
        make_policy(capacity=capacity)
    assert_invalid_policy(error)


@pytest.mark.parametrize(
    "changes",
    [
        {"purpose": "unknown_purpose"},
        {"lease_seconds": policy.MIN_LEASE_SECONDS - 1},
        {"lease_seconds": policy.MAX_LEASE_SECONDS + 1},
        {"lease_seconds": 30.0},
        {"lease_seconds": True},
        {"max_store_attempts": 0},
        {"max_store_attempts": policy.MAX_STORE_ATTEMPTS_LIMIT + 1},
        {"max_store_attempts": 2.0},
        {"backoff_base_seconds": 0},
        {"backoff_base_seconds": -0.1},
        {"backoff_base_seconds": True},
        {"backoff_base_seconds": "0.02"},
        {"backoff_cap_seconds": 0.01},
        {"backoff_cap_seconds": policy.MAX_BACKOFF_SECONDS + 0.1},
        {"retention_grace_seconds": policy.MIN_RETENTION_GRACE_SECONDS - 1},
        {"retention_grace_seconds": policy.MAX_RETENTION_GRACE_SECONDS + 1},
        {"retention_grace_seconds": 300.0},
    ],
)
def test_policy_bounds_are_enforced(changes):
    with pytest.raises(ValueError) as error:
        make_policy(**changes)
    assert_invalid_policy(error)


@pytest.mark.parametrize(
    "changes",
    [
        {"lease_seconds": policy.MIN_LEASE_SECONDS},
        {"lease_seconds": policy.MAX_LEASE_SECONDS},
        {"max_store_attempts": policy.MAX_STORE_ATTEMPTS_LIMIT},
        {"backoff_cap_seconds": policy.MAX_BACKOFF_SECONDS},
        {"retention_grace_seconds": policy.MIN_RETENTION_GRACE_SECONDS},
        {"retention_grace_seconds": policy.MAX_RETENTION_GRACE_SECONDS},
    ],
)
def test_policy_bounds_accept_the_limits(changes):
    make_policy(**changes)


def test_each_purpose_is_accepted():
    for purpose in policy.PURPOSES:
        make_policy(purpose=purpose)


def test_rules_and_capacity_must_be_tuples():
    with pytest.raises(ValueError) as error:
        make_policy(capacity=list(valid_capacity()))
    assert_invalid_policy(error)


def test_development_policy_is_a_valid_password_login_policy():
    assert type(DEVELOPMENT_PASSWORD_LOGIN_POLICY) is RateLimitPolicy
    assert DEVELOPMENT_PASSWORD_LOGIN_POLICY.purpose == policy.PURPOSE_PASSWORD_LOGIN
    assert DEVELOPMENT_PASSWORD_LOGIN_POLICY.lease_seconds == 30
    assert DEVELOPMENT_PASSWORD_LOGIN_POLICY.retention_grace_seconds == 300


def test_development_policy_capacity_per_pool():
    capacity = DEVELOPMENT_PASSWORD_LOGIN_POLICY.get_capacity_slots
    assert capacity(policy.POOL_ARGON2ID_STANDARD) == 4
    assert capacity(policy.POOL_ARGON2ID_STRONG) == 2
    assert capacity("argon2id_unknown") is None


def test_development_policy_is_immutable():
    with pytest.raises(dataclasses.FrozenInstanceError):
        DEVELOPMENT_PASSWORD_LOGIN_POLICY.lease_seconds = 1000

    with pytest.raises(AttributeError):
        DEVELOPMENT_PASSWORD_LOGIN_POLICY.rules = ()


def test_policy_rule_and_capacity_objects_are_immutable():
    rule = LimitRule(policy.DIMENSION_ACCOUNT, 60, 5)
    capacity = CapacityRule(policy.POOL_ARGON2ID_STANDARD, 4)

    with pytest.raises(dataclasses.FrozenInstanceError):
        rule.max_attempts = 1000

    with pytest.raises(dataclasses.FrozenInstanceError):
        capacity.slots = 32


def test_pools_and_purposes_match_the_migration_pools():
    assert policy.CAPACITY_POOLS == v019_rate_limiting.CAPACITY_POOLS
    assert policy.MAX_CAPACITY_SLOTS == v019_rate_limiting.MAX_CAPACITY_SLOTS
    assert policy.POOL_ARGON2ID_STANDARD == "argon2id_standard"
    assert policy.POOL_ARGON2ID_STRONG == "argon2id_strong"


def test_purposes_keep_mfa_and_recovery_apart_from_password_login():
    assert policy.PURPOSES == (
        "password_login",
        "mfa_verify",
        "account_recovery",
    )
    assert len(set(policy.PURPOSES)) == len(policy.PURPOSES)


def test_dimensions_are_the_four_documented_ones():
    assert policy.DIMENSIONS == ("account", "source", "account_source", "global")
