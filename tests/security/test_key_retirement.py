"""Tests for the destruction and exposure rules of keys (SEC-11).

They cover carelog.security.key_retirement. The tests use only synthetic
registries and inventories. Nothing is destroyed, disabled or deleted, and the
tests do not use the database, the network or any cloud service.
"""

import pytest

from carelog.security import key_management as km
from carelog.security import key_registry as kr
from carelog.security import key_retirement as ret
from carelog.security.key_lifecycle import KEY_STATE_ACTIVE
from carelog.security.key_lifecycle import KEY_STATE_DECRYPT_ONLY
from carelog.security.key_lifecycle import KEY_STATE_DESTROYED
from carelog.security.key_lifecycle import KEY_STATE_DISABLED
from carelog.security.key_lifecycle import KEY_STATE_QUARANTINED

BUSINESS = km.KEY_PURPOSE_BUSINESS_FIELD
MFA = km.KEY_PURPOSE_AUTHENTICATOR_SEED
PROVIDER_ID = "fake-kms"
KEK_ID = "retire-kek"
MFA_KEK_ID = "retire-mfa-kek"
OTHER_KEK_ID = "retire-other-kek"
PROFILE = "kms-context-v1"
ENVIRONMENT = "production"
OTHER_ENVIRONMENT = "staging"
TARGET_VERSION = 1
ACTIVE_VERSION = 2
ALL_CATEGORIES = [
    "accepted-records",
    "history-versions",
    "old-wrappers",
    "data-exports",
    "retained-backups",
]


def make_entry(
    *,
    kek_id=KEK_ID,
    kek_version=TARGET_VERSION,
    key_state=KEY_STATE_DISABLED,
    key_purpose=BUSINESS,
    provider_id=PROVIDER_ID,
):
    return kr.KeyEntry(
        provider_id=provider_id,
        kek_id=kek_id,
        kek_version=kek_version,
        key_purpose=key_purpose,
        backend_reference="fake-ref-" + kek_id + "-" + str(kek_version),
        context_profile=PROFILE,
        key_state=key_state,
        owner_role="security-operations",
        backup_dependency="database-backups",
    )


def registry_with_target(target_state):
    """Return (registry, target). The target is the old key, unless it is active."""
    mfa_entry = make_entry(
        kek_id=MFA_KEK_ID, key_purpose=MFA, key_state=KEY_STATE_ACTIVE
    )
    if target_state == KEY_STATE_ACTIVE:
        target = make_entry(kek_version=ACTIVE_VERSION, key_state=KEY_STATE_ACTIVE)
        entries = [target, mfa_entry]
    else:
        target = make_entry(key_state=target_state)
        entries = [
            make_entry(kek_version=ACTIVE_VERSION, key_state=KEY_STATE_ACTIVE),
            target,
            mfa_entry,
        ]
    return kr.KeyRegistry(environment="production", entries=entries), target


def make_counts(**overrides):
    """Return a complete clean inventory of all five categories.

    The overrides map a category to a (count, is_complete) pair.
    """
    counts = []
    for category in ALL_CATEGORIES:
        count = 0
        is_complete = True
        if category in overrides:
            count = overrides[category][0]
            is_complete = overrides[category][1]
        counts.append(
            ret.ReferenceCount(category=category, count=count, is_complete=is_complete)
        )
    return tuple(counts)


def inventory_for(
    entry,
    counts=None,
    *,
    environment=ENVIRONMENT,
    observed_key_state=KEY_STATE_DISABLED,
):
    if counts is None:
        counts = make_counts()
    return ret.ReferenceInventory(
        environment=environment,
        backend_reference=entry.backend_reference,
        observed_key_state=observed_key_state,
        provider_id=entry.provider_id,
        kek_id=entry.kek_id,
        kek_version=entry.kek_version,
        counts=counts,
    )


def clean_destruction_case():
    registry, target = registry_with_target(KEY_STATE_DISABLED)
    return registry, target, inventory_for(target)


# Allowed destruction


def test_disabled_key_with_complete_zero_inventory_may_be_destroyed():
    registry, target, inventory = clean_destruction_case()

    blockers = ret.find_destruction_blockers(
        registry=registry, entry=target, inventory=inventory
    )

    assert blockers == ()
    ret.require_destruction_allowed(
        registry=registry, entry=target, inventory=inventory
    )


# Blocked by references in each category


@pytest.mark.parametrize("category", ALL_CATEGORIES)
def test_each_category_with_references_blocks_destruction(category):
    registry, target = registry_with_target(KEY_STATE_DISABLED)
    inventory = inventory_for(target, make_counts(**{category: (1, True)}))

    blockers = ret.find_destruction_blockers(
        registry=registry, entry=target, inventory=inventory
    )

    assert blockers == (ret.BLOCKER_REFERENCES,)
    with pytest.raises(ret.KeyDestructionBlockedError) as excinfo:
        ret.require_destruction_allowed(
            registry=registry, entry=target, inventory=inventory
        )
    assert str(excinfo.value) == ret.DESTRUCTION_BLOCKED_ERROR


# Blocked by an unknown, incomplete, negative or non-integer count


@pytest.mark.parametrize(
    ("count", "is_complete"),
    [(None, True), (0, False), (-1, True), (True, True), (False, True)],
    ids=["unknown", "incomplete", "negative", "bool-true", "bool-false"],
)
def test_unknown_count_blocks_destruction(count, is_complete):
    registry, target = registry_with_target(KEY_STATE_DISABLED)
    inventory = inventory_for(
        target, make_counts(**{"old-wrappers": (count, is_complete)})
    )

    blockers = ret.find_destruction_blockers(
        registry=registry, entry=target, inventory=inventory
    )

    assert blockers == (ret.BLOCKER_UNKNOWN_COUNT,)


def test_missing_category_blocks_destruction():
    registry, target = registry_with_target(KEY_STATE_DISABLED)
    partial = []
    for item in make_counts():
        if item.category != "data-exports":
            partial.append(item)
    inventory = inventory_for(target, tuple(partial))

    blockers = ret.find_destruction_blockers(
        registry=registry, entry=target, inventory=inventory
    )

    assert blockers == (ret.BLOCKER_MISSING_CATEGORY,)


def test_duplicate_category_with_references_blocks_destruction():
    registry, target = registry_with_target(KEY_STATE_DISABLED)
    counts = make_counts() + (
        ret.ReferenceCount(category="data-exports", count=2, is_complete=True),
    )
    inventory = inventory_for(target, counts)

    blockers = ret.find_destruction_blockers(
        registry=registry, entry=target, inventory=inventory
    )

    assert blockers == (ret.BLOCKER_REFERENCES,)


def test_extra_category_blocks_destruction():
    registry, target = registry_with_target(KEY_STATE_DISABLED)
    counts = make_counts() + (
        ret.ReferenceCount(category="unknown-source", count=0, is_complete=True),
    )
    inventory = inventory_for(target, counts)

    blockers = ret.find_destruction_blockers(
        registry=registry, entry=target, inventory=inventory
    )

    assert blockers == (ret.BLOCKER_UNEXPECTED_CATEGORY,)


# Blocked by the inventory itself


def test_missing_inventory_blocks_destruction():
    registry, target = registry_with_target(KEY_STATE_DISABLED)

    blockers = ret.find_destruction_blockers(
        registry=registry, entry=target, inventory=None
    )

    assert blockers == (ret.BLOCKER_NO_INVENTORY,)


@pytest.mark.parametrize(
    "changes",
    [
        {"kek_version": ACTIVE_VERSION},
        {"kek_id": OTHER_KEK_ID},
        {"provider_id": "other-kms"},
        {"environment": OTHER_ENVIRONMENT},
        {"backend_reference": "fake-ref-other-environment-key"},
    ],
    ids=[
        "other-version",
        "other-kek",
        "other-provider",
        "other-environment",
        "other-backend-reference",
    ],
)
def test_inventory_of_another_key_blocks_destruction(changes):
    registry, target = registry_with_target(KEY_STATE_DISABLED)
    values = {
        "environment": registry.environment,
        "backend_reference": target.backend_reference,
        "observed_key_state": KEY_STATE_DISABLED,
        "provider_id": target.provider_id,
        "kek_id": target.kek_id,
        "kek_version": target.kek_version,
    }
    values.update(changes)
    inventory = ret.ReferenceInventory(counts=make_counts(), **values)

    blockers = ret.find_destruction_blockers(
        registry=registry, entry=target, inventory=inventory
    )

    assert blockers == (ret.BLOCKER_OTHER_KEY,)


def test_inventory_repr_hides_the_backend_reference():
    registry, target = registry_with_target(KEY_STATE_DISABLED)
    inventory = inventory_for(target)

    assert inventory.backend_reference == target.backend_reference
    assert target.backend_reference not in repr(inventory)


# Blocked by the key state and registration


@pytest.mark.parametrize(
    "key_state",
    [
        KEY_STATE_ACTIVE,
        KEY_STATE_DECRYPT_ONLY,
        KEY_STATE_QUARANTINED,
        KEY_STATE_DESTROYED,
    ],
)
def test_any_state_other_than_disabled_blocks_destruction(key_state):
    registry, target = registry_with_target(key_state)

    blockers = ret.find_destruction_blockers(
        registry=registry, entry=target, inventory=inventory_for(target)
    )

    assert blockers == (ret.BLOCKER_NOT_DISABLED,)


@pytest.mark.parametrize(
    "observed_key_state",
    [
        KEY_STATE_ACTIVE,
        KEY_STATE_DECRYPT_ONLY,
        KEY_STATE_QUARANTINED,
        KEY_STATE_DESTROYED,
    ],
)
def test_inventory_taken_before_the_key_was_disabled_blocks_destruction(observed_key_state):
    registry, target = registry_with_target(KEY_STATE_DISABLED)
    inventory = inventory_for(target, observed_key_state=observed_key_state)

    blockers = ret.find_destruction_blockers(
        registry=registry, entry=target, inventory=inventory
    )

    assert blockers == (ret.BLOCKER_STALE_INVENTORY,)


def test_entry_outside_the_registry_blocks_destruction():
    registry, _ = registry_with_target(KEY_STATE_DISABLED)
    copied = make_entry(key_state=KEY_STATE_DISABLED)

    blockers = ret.find_destruction_blockers(
        registry=registry, entry=copied, inventory=inventory_for(copied)
    )

    assert blockers == (ret.BLOCKER_NOT_REGISTERED,)


def test_every_reason_is_reported_together():
    registry, target = registry_with_target(KEY_STATE_ACTIVE)

    blockers = ret.find_destruction_blockers(
        registry=registry, entry=target, inventory=None
    )

    assert blockers == (ret.BLOCKER_NOT_DISABLED, ret.BLOCKER_NO_INVENTORY)


def test_blocked_destruction_raises_without_detail():
    registry, target = registry_with_target(KEY_STATE_DECRYPT_ONLY)

    with pytest.raises(ret.KeyDestructionBlockedError) as excinfo:
        ret.require_destruction_allowed(
            registry=registry, entry=target, inventory=None
        )

    assert str(excinfo.value) == ret.DESTRUCTION_BLOCKED_ERROR


# Remediation of an exposed data key


@pytest.mark.parametrize(
    ("action", "is_dek_exposed", "expected"),
    [
        (ret.ACTION_KEK_REWRAP, True, False),
        (ret.ACTION_KEK_REWRAP, False, True),
        (ret.ACTION_DEK_RESEAL, True, True),
        (ret.ACTION_DEK_RESEAL, False, True),
        (ret.ACTION_APPROVED_DELETION, True, True),
    ],
)
def test_remediation_sufficiency(action, is_dek_exposed, expected):
    result = ret.is_sufficient_remediation(action, is_dek_exposed=is_dek_exposed)

    assert result is expected


def test_rewrap_is_not_enough_when_the_data_key_is_exposed():
    assert ret.is_sufficient_remediation(
        ret.ACTION_KEK_REWRAP, is_dek_exposed=True
    ) is False
    assert ret.is_sufficient_remediation(
        ret.ACTION_DEK_RESEAL, is_dek_exposed=True
    ) is True


@pytest.mark.parametrize("action", ["rewrap", "", None])
def test_unknown_remediation_action_is_refused(action):
    with pytest.raises(ValueError) as excinfo:
        ret.is_sufficient_remediation(action, is_dek_exposed=True)

    assert str(excinfo.value) == "unsupported remediation action"


@pytest.mark.parametrize("is_dek_exposed", ["yes", 1, 0, None])
def test_exposure_flag_must_be_a_bool(is_dek_exposed):
    with pytest.raises(TypeError) as excinfo:
        ret.is_sufficient_remediation(
            ret.ACTION_DEK_RESEAL, is_dek_exposed=is_dek_exposed
        )

    assert str(excinfo.value) == "is_dek_exposed must be bool"
