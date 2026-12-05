"""Tests for the key states, key replacement and quarantine rules (SEC-11).

They cover carelog.security.key_lifecycle and the rules that the registry, the
policy, the KMS adapters (with the fake client of test_kms_key_provider) and the
development providers apply to each state. All keys, ARNs and identifiers are
synthetic. The tests do not use the database, the network or a cloud service.
"""

import dataclasses

import pytest

from carelog.security import dev_keyring as dkr
from carelog.security import key_lifecycle as lc
from carelog.security import key_maintenance as maint
from carelog.security import key_maintenance_policy as privileged
from carelog.security import key_management as km
from carelog.security import key_registry as kr
from carelog.security import kms_key_provider as kms
from carelog.security.dev_key_maintenance import DevMaintenanceKeyProvider
from carelog.security.dev_key_provider import DevKeyProvider
from carelog.security.dev_keyring import DevKey
from carelog.security.dev_keyring import DevKeyring
from carelog.security.errors import EncryptedDataError
from carelog.security.errors import KeyUnavailableError
from tests.security.test_kms_key_provider import ERROR_TYPES
from tests.security.test_kms_key_provider import FakeClock
from tests.security.test_kms_key_provider import FakeKmsClient
from tests.security.test_kms_key_provider import FakeSleep

BUSINESS = km.KEY_PURPOSE_BUSINESS_FIELD
MFA = km.KEY_PURPOSE_AUTHENTICATOR_SEED
PROVIDER_ID = "fake-kms"
PROFILE = "kms-context-v1"
KEK_ID = "life-kek"
SCOPE_ID = bytes(range(0xA0, 0xB0))
CONTEXT = km.KeyContext(scope_id=SCOPE_ID, key_purpose=BUSINESS)
MFA_CONTEXT = km.KeyContext(scope_id=SCOPE_ID, key_purpose=MFA)
DATA_KEY = bytes(range(161, 193))
ACTIVE_KEY = bytes(range(1, 33))
TARGET_KEY = bytes(range(33, 65))
MFA_KEY = bytes(range(65, 97))
OLD_KEY = bytes(range(97, 129))
NEW_KEY = bytes(range(129, 161))
THIRD_KEY = bytes(range(193, 225))
ARN_PREFIX = "arn:aws:kms:eu-north-1:000000000000:key/LIFE-"
ARN_ACTIVE = ARN_PREFIX + "active-2"
ARN_TARGET = ARN_PREFIX + "target-1"
ARN_MFA = ARN_PREFIX + "mfa-1"
ARN_MFA_ACTIVE = ARN_PREFIX + "mfa-active-2"
ARN_OLD = ARN_PREFIX + "old-1"
ARN_NEW = ARN_PREFIX + "new-1"
ARN_THIRD = ARN_PREFIX + "third-1"
ARN_OTHER_EPOCH = ARN_PREFIX + "other-epoch-3"
ARN_OTHER_KEK = ARN_PREFIX + "other-kek-1"

STATE_ACTIVE = lc.KEY_STATE_ACTIVE
STATE_DECRYPT_ONLY = lc.KEY_STATE_DECRYPT_ONLY
STATE_QUARANTINED = lc.KEY_STATE_QUARANTINED
STATE_DISABLED = lc.KEY_STATE_DISABLED
STATE_DESTROYED = lc.KEY_STATE_DESTROYED
STATES = [
    STATE_ACTIVE,
    STATE_DECRYPT_ONLY,
    STATE_QUARANTINED,
    STATE_DISABLED,
    STATE_DESTROYED,
]
USABLE_STATES = [STATE_ACTIVE, STATE_DECRYPT_ONLY]

REFERENCE_MESSAGE = "key reference is not available"
NOT_APPROVED_MESSAGE = "key provider is not approved for production"
KEY_NOT_AVAILABLE_MESSAGE = "key is not available"
QUARANTINE_MESSAGE = "invalid quarantine authorization"
REPLACEMENT_MESSAGE = "invalid key replacement"
OTHER_VAULT = "other-vault"


# Registry and KMS entries


def kms_entry(
    *,
    kek_id,
    kek_version,
    key_state,
    backend_reference,
    key_purpose=BUSINESS,
):
    return kr.KeyEntry(
        provider_id=PROVIDER_ID,
        kek_id=kek_id,
        kek_version=kek_version,
        key_purpose=key_purpose,
        backend_reference=backend_reference,
        context_profile=PROFILE,
        key_state=key_state,
        owner_role="security-operations",
        backup_dependency="database-backups",
    )


def make_registry(entries):
    """Return a registry; an active MFA key is added when the entries lack one."""
    entries_list = list(entries)
    has_mfa = False
    for entry in entries_list:
        if entry.key_purpose == MFA:
            has_mfa = True
    if not has_mfa:
        entries_list.append(mfa_active_entry())
    return kr.KeyRegistry(environment="test", entries=entries_list)


def mfa_active_entry():
    return kms_entry(
        kek_id="life-mfa",
        kek_version=1,
        key_state=STATE_ACTIVE,
        backend_reference=ARN_MFA,
        key_purpose=MFA,
    )


def state_entries(state):
    """Return (entries, target) for one state.

    Version 2 of KEK_ID is always active. The target is version 1 of KEK_ID in
    the given state, or the active key itself when the state is active.
    """
    active = kms_entry(
        kek_id=KEK_ID,
        kek_version=2,
        key_state=STATE_ACTIVE,
        backend_reference=ARN_ACTIVE,
    )
    if state == STATE_ACTIVE:
        return [active], active
    target = kms_entry(
        kek_id=KEK_ID,
        kek_version=1,
        key_state=state,
        backend_reference=ARN_TARGET,
    )
    return [active, target], target


def dev_keys(state):
    """Return (keys, target) for the development keyring, with the same layout."""
    active = DevKey(
        key_purpose=BUSINESS,
        kek_id=KEK_ID,
        kek_version=2,
        key_bytes=ACTIVE_KEY,
        key_state=STATE_ACTIVE,
    )
    if state == STATE_ACTIVE:
        return (active,), active
    target = DevKey(
        key_purpose=BUSINESS,
        kek_id=KEK_ID,
        kek_version=1,
        key_bytes=TARGET_KEY,
        key_state=state,
    )
    return (active, target), target


def make_keyring(keys):
    return DevKeyring(environment="test", keys=tuple(keys))


class KmsWorld:
    """One fake KMS with its clock and the adapters built on it."""

    def __init__(self):
        self.clock = FakeClock()
        self.sleep = FakeSleep(self.clock)
        self.client = FakeKmsClient(self.clock)

    def runtime(self, entries):
        return kms.KmsKeyProvider(
            client=self.client,
            registry=make_registry(entries),
            provider_id=PROVIDER_ID,
            capability=kr.CAPABILITY_BUSINESS_RUNTIME,
            error_types=ERROR_TYPES,
            clock=self.clock.read,
            sleep=self.sleep,
        )

    def maintenance(
        self, entries, *, approved=None, quarantine=(), replacements=()
    ):
        if approved is None:
            approved = entries
        policy = privileged.PrivilegedKeyPolicy(
            registry=make_registry(entries),
            reencrypt_approved_entries=list(approved),
            quarantine_source_entries=list(quarantine),
            approved_replacements=list(replacements),
        )
        return kms.KmsMaintenanceKeyProvider(
            client=self.client,
            policy=policy,
            provider_id=PROVIDER_ID,
            error_types=ERROR_TYPES,
            clock=self.clock.read,
            sleep=self.sleep,
        )


def wrapped_under(world, entry):
    """Create a wrapped key under one entry, then clear the recorded calls."""
    only_active = kms_entry(
        kek_id=entry.kek_id,
        kek_version=entry.kek_version,
        key_state=STATE_ACTIVE,
        backend_reference=entry.backend_reference,
    )
    generated = world.runtime([only_active]).create_data_key(context=CONTEXT)
    world.client.calls.clear()
    return generated


def operation_names(client):
    names = []
    for name, _request in client.calls:
        names.append(name)
    return names


def used_key_arns(client):
    arns = []
    for _name, request in client.calls:
        for field_name in ["KeyId", "SourceKeyId", "DestinationKeyId"]:
            if field_name in request:
                arns.append(request[field_name])
    return arns


def stored_reference(entry, *, context_profile=PROFILE, key_purpose=BUSINESS):
    return {
        "provider_id": entry.provider_id,
        "kek_id": entry.kek_id,
        "kek_version": entry.kek_version,
        "key_purpose": key_purpose,
        "context_profile": context_profile,
    }


# The state table itself


@pytest.mark.parametrize(
    ("state", "authorized", "expected"),
    [
        (STATE_ACTIVE, False, True),
        (STATE_DECRYPT_ONLY, False, True),
        (STATE_QUARANTINED, False, False),
        (STATE_QUARANTINED, True, True),
        (STATE_DISABLED, False, False),
        (STATE_DISABLED, True, False),
        (STATE_DESTROYED, False, False),
        (STATE_DESTROYED, True, False),
    ],
)
def test_rewrap_source_state_table(state, authorized, expected):
    result = lc.is_rewrap_source_state(state, is_quarantine_authorized=authorized)

    assert result is expected


def test_only_active_is_a_rewrap_destination_and_runtime_state_table_is_fixed():
    assert lc.USABLE_KEY_STATES == frozenset({STATE_ACTIVE, STATE_DECRYPT_ONLY})
    assert kr.RUNTIME_OPERATION_STATES["GenerateDataKey"] == frozenset({STATE_ACTIVE})
    assert kr.RUNTIME_OPERATION_STATES["Decrypt"] == lc.USABLE_KEY_STATES
    assert "retired" not in lc.APPROVED_KEY_STATES


# Registry: create, runtime unwrap, rewrap source and destination


@pytest.mark.parametrize("state", STATES)
def test_registry_create_uses_only_the_active_key(state):
    entries, target = state_entries(state)
    registry = make_registry(entries)

    selected = registry.select_active_entry(key_purpose=BUSINESS)

    assert (selected is target) is (state == STATE_ACTIVE)


@pytest.mark.parametrize("state", STATES)
def test_registry_runtime_operations_follow_the_state_table(state):
    entries, target = state_entries(state)
    registry = make_registry(entries)

    decrypt = kr.is_runtime_operation_allowed(
        registry=registry,
        capability=kr.CAPABILITY_BUSINESS_RUNTIME,
        operation=kr.OPERATION_DECRYPT,
        entry=target,
    )
    generate = kr.is_runtime_operation_allowed(
        registry=registry,
        capability=kr.CAPABILITY_BUSINESS_RUNTIME,
        operation=kr.OPERATION_GENERATE_DATA_KEY,
        entry=target,
    )

    assert decrypt is (state in USABLE_STATES)
    assert generate is (state == STATE_ACTIVE)
    if state in USABLE_STATES:
        resolved = registry.resolve_stored_reference(
            **stored_reference(target, key_purpose=BUSINESS)
        )
        assert resolved is target
    else:
        with pytest.raises(KeyUnavailableError) as excinfo:
            registry.resolve_stored_reference(
                **stored_reference(target, key_purpose=BUSINESS)
            )
        assert str(excinfo.value) == REFERENCE_MESSAGE


@pytest.mark.parametrize("state", STATES)
def test_policy_rewrap_source_and_destination_follow_the_state_table(state):
    entries, target = state_entries(state)
    policy = privileged.PrivilegedKeyPolicy(
        registry=make_registry(entries), reencrypt_approved_entries=entries
    )

    source = policy.is_operation_allowed(
        capability=privileged.CAPABILITY_MAINTENANCE,
        operation=privileged.OPERATION_REENCRYPT_FROM,
        entry=target,
    )
    destination = policy.is_operation_allowed(
        capability=privileged.CAPABILITY_MAINTENANCE,
        operation=privileged.OPERATION_REENCRYPT_TO,
        entry=target,
    )

    assert source is (state in USABLE_STATES)
    assert destination is (state == STATE_ACTIVE)


def test_quarantined_source_needs_a_separate_authorization_in_the_policy():
    entries, target = state_entries(STATE_QUARANTINED)
    registry = make_registry(entries)
    unauthorized = privileged.PrivilegedKeyPolicy(
        registry=registry, reencrypt_approved_entries=entries
    )
    authorized = privileged.PrivilegedKeyPolicy(
        registry=registry,
        reencrypt_approved_entries=entries,
        quarantine_source_entries=[target],
    )

    assert unauthorized.is_operation_allowed(
        capability=privileged.CAPABILITY_MAINTENANCE,
        operation=privileged.OPERATION_REENCRYPT_FROM,
        entry=target,
    ) is False
    assert authorized.is_operation_allowed(
        capability=privileged.CAPABILITY_MAINTENANCE,
        operation=privileged.OPERATION_REENCRYPT_FROM,
        entry=target,
    ) is True
    assert authorized.is_operation_allowed(
        capability=privileged.CAPABILITY_MAINTENANCE,
        operation=privileged.OPERATION_REENCRYPT_TO,
        entry=target,
    ) is False


# KMS adapters: no KMS call when a state denies the operation


@pytest.mark.parametrize("state", STATES)
def test_kms_create_uses_only_the_active_key(state):
    world = KmsWorld()
    entries, _target = state_entries(state)

    generated = world.runtime(entries).create_data_key(context=CONTEXT)

    assert used_key_arns(world.client) == [ARN_ACTIVE]
    assert generated.wrapped.kek_version == 2


@pytest.mark.parametrize("state", STATES)
def test_kms_runtime_unwrap_follows_the_state_table(state):
    world = KmsWorld()
    entries, target = state_entries(state)
    generated = wrapped_under(world, target)
    provider = world.runtime(entries)

    if state in USABLE_STATES:
        data_key = provider.unwrap_data_key(generated.wrapped, context=CONTEXT)
        assert data_key == generated.plaintext_key
        assert operation_names(world.client) == ["Decrypt"]
    else:
        with pytest.raises(KeyUnavailableError) as excinfo:
            provider.unwrap_data_key(generated.wrapped, context=CONTEXT)
        assert str(excinfo.value) == REFERENCE_MESSAGE
        assert world.client.calls == []


@pytest.mark.parametrize("state", STATES)
def test_kms_rewrap_source_follows_the_state_table(state):
    world = KmsWorld()
    entries, target = state_entries(state)
    generated = wrapped_under(world, target)
    maintenance = world.maintenance(entries)

    if state in USABLE_STATES:
        rewrapped = maintenance.rewrap_data_key(generated.wrapped, context=CONTEXT)
        assert rewrapped.kek_version == 2
        assert operation_names(world.client) == ["ReEncrypt"]
        assert world.client.calls[0][1]["DestinationKeyId"] == ARN_ACTIVE
        restored = world.runtime(entries).unwrap_data_key(rewrapped, context=CONTEXT)
        assert restored == generated.plaintext_key
    else:
        with pytest.raises(KeyUnavailableError) as excinfo:
            maintenance.rewrap_data_key(generated.wrapped, context=CONTEXT)
        assert str(excinfo.value) == REFERENCE_MESSAGE
        assert world.client.calls == []


def test_kms_quarantined_source_is_refused_without_authorization_and_no_call_is_made():
    world = KmsWorld()
    entries, target = state_entries(STATE_QUARANTINED)
    generated = wrapped_under(world, target)

    with pytest.raises(KeyUnavailableError) as excinfo:
        world.maintenance(entries).rewrap_data_key(generated.wrapped, context=CONTEXT)

    assert str(excinfo.value) == REFERENCE_MESSAGE
    assert world.client.calls == []


# Development providers


@pytest.mark.parametrize("state", STATES)
def test_dev_create_uses_only_the_active_key(state):
    keys, _target = dev_keys(state)

    generated = DevKeyProvider(keyring=make_keyring(keys)).create_data_key(
        context=CONTEXT
    )

    assert generated.wrapped.kek_version == 2


@pytest.mark.parametrize("state", STATES)
def test_dev_runtime_unwrap_follows_the_state_table(state):
    keys, target = dev_keys(state)
    provider = DevKeyProvider(keyring=make_keyring(keys))
    wrapped = dkr.wrap_with_key(target, DATA_KEY, CONTEXT)

    if state in USABLE_STATES:
        assert km.unwrap_checked_data_key(provider, wrapped, context=CONTEXT) == DATA_KEY
    else:
        with pytest.raises(KeyUnavailableError) as excinfo:
            km.unwrap_checked_data_key(provider, wrapped, context=CONTEXT)
        assert str(excinfo.value) == KEY_NOT_AVAILABLE_MESSAGE


@pytest.mark.parametrize("state", STATES)
def test_dev_rewrap_source_follows_the_state_table(state):
    keys, target = dev_keys(state)
    keyring = make_keyring(keys)
    wrapped = dkr.wrap_with_key(target, DATA_KEY, CONTEXT)
    maintenance = DevMaintenanceKeyProvider(keyring=keyring)

    if state in USABLE_STATES:
        rewrapped = maint.rewrap_checked_data_key(maintenance, wrapped, context=CONTEXT)
        assert rewrapped.kek_version == 2
        restored = km.unwrap_checked_data_key(
            DevKeyProvider(keyring=keyring), rewrapped, context=CONTEXT
        )
        assert restored == DATA_KEY
    else:
        with pytest.raises(KeyUnavailableError) as excinfo:
            maint.rewrap_checked_data_key(maintenance, wrapped, context=CONTEXT)
        assert str(excinfo.value) == KEY_NOT_AVAILABLE_MESSAGE


# Several kek_ids and epochs for one purpose


def test_registry_accepts_several_kek_ids_and_epochs_with_one_active_key():
    entries = [
        kms_entry(kek_id="life-a", kek_version=1, key_state=STATE_DECRYPT_ONLY, backend_reference=ARN_OLD),
        kms_entry(kek_id="life-a", kek_version=2, key_state=STATE_ACTIVE, backend_reference=ARN_NEW),
        kms_entry(kek_id="life-b", kek_version=1, key_state=STATE_DECRYPT_ONLY, backend_reference=ARN_THIRD),
        kms_entry(kek_id="life-c", kek_version=3, key_state=STATE_QUARANTINED, backend_reference=ARN_OTHER_EPOCH),
        kms_entry(kek_id="life-d", kek_version=1, key_state=STATE_DISABLED, backend_reference=ARN_OTHER_KEK),
        kms_entry(kek_id="life-mfa", kek_version=1, key_state=STATE_ACTIVE, backend_reference=ARN_MFA, key_purpose=MFA),
    ]
    registry = make_registry(entries)

    assert registry.select_active_entry(key_purpose=BUSINESS) is entries[1]
    assert registry.select_active_entry(key_purpose=MFA) is entries[5]
    assert registry.resolve_stored_reference(**stored_reference(entries[0])) is entries[0]
    assert registry.resolve_stored_reference(**stored_reference(entries[2])) is entries[2]
    with pytest.raises(KeyUnavailableError):
        registry.resolve_stored_reference(**stored_reference(entries[3]))


@pytest.mark.parametrize(
    ("entries_builder", "message"),
    [
        (
            "two-actives-on-two-keks",
            "each key purpose needs exactly one active entry",
        ),
        ("no-active", "each key purpose needs exactly one active entry"),
        ("epoch-above-active", "kek_version above the active version"),
        ("kek-of-other-purpose", "kek_id is used for more than one purpose"),
    ],
)
def test_registry_rejects_bad_epoch_and_active_layouts(entries_builder, message):
    active = kms_entry(kek_id="life-a", kek_version=2, key_state=STATE_ACTIVE, backend_reference=ARN_NEW)
    old = kms_entry(kek_id="life-a", kek_version=1, key_state=STATE_DECRYPT_ONLY, backend_reference=ARN_OLD)
    if entries_builder == "two-actives-on-two-keks":
        entries = [
            active,
            kms_entry(kek_id="life-b", kek_version=1, key_state=STATE_ACTIVE, backend_reference=ARN_THIRD),
            kms_entry(key_purpose=MFA, kek_id="life-mfa", kek_version=1, key_state=STATE_ACTIVE, backend_reference=ARN_MFA),
        ]
    elif entries_builder == "no-active":
        entries = [old, kms_entry(key_purpose=MFA, kek_id="life-mfa", kek_version=1, key_state=STATE_ACTIVE, backend_reference=ARN_MFA)]
    elif entries_builder == "epoch-above-active":
        entries = [
            active,
            old,
            kms_entry(kek_id="life-a", kek_version=3, key_state=STATE_DECRYPT_ONLY, backend_reference=ARN_OTHER_EPOCH),
            kms_entry(key_purpose=MFA, kek_id="life-mfa", kek_version=1, key_state=STATE_ACTIVE, backend_reference=ARN_MFA),
        ]
    else:
        entries = [
            active,
            old,
            kms_entry(key_purpose=MFA, kek_id="life-a", kek_version=1, key_state=STATE_ACTIVE, backend_reference=ARN_MFA),
        ]

    with pytest.raises(ValueError) as excinfo:
        make_registry(entries)

    assert str(excinfo.value) == message


def test_dev_keyring_accepts_several_kek_ids_and_epochs():
    keyring = make_keyring(
        (
            DevKey(key_purpose=BUSINESS, kek_id="life-a", kek_version=1, key_bytes=OLD_KEY, key_state=STATE_DECRYPT_ONLY),
            DevKey(key_purpose=BUSINESS, kek_id="life-a", kek_version=2, key_bytes=NEW_KEY),
            DevKey(key_purpose=BUSINESS, kek_id="life-b", kek_version=1, key_bytes=THIRD_KEY, key_state=STATE_DECRYPT_ONLY),
        )
    )

    created = DevKeyProvider(keyring=keyring).create_data_key(context=CONTEXT)

    assert created.wrapped.kek_id == "life-a"
    assert created.wrapped.kek_version == 2


def test_dev_keyring_rejects_two_actives_and_epoch_above_active():
    with pytest.raises(ValueError):
        make_keyring(
            (
                DevKey(key_purpose=BUSINESS, kek_id="life-a", kek_version=1, key_bytes=OLD_KEY),
                DevKey(key_purpose=BUSINESS, kek_id="life-b", kek_version=1, key_bytes=THIRD_KEY),
            )
        )
    with pytest.raises(ValueError):
        make_keyring(
            (
                DevKey(key_purpose=BUSINESS, kek_id="life-a", kek_version=2, key_bytes=NEW_KEY),
                DevKey(key_purpose=BUSINESS, kek_id="life-a", kek_version=3, key_bytes=OLD_KEY, key_state=STATE_DECRYPT_ONLY),
            )
        )


def test_dev_purpose_without_active_key_does_not_fall_back_to_an_older_key():
    keyring = make_keyring(
        (
            DevKey(key_purpose=BUSINESS, kek_id="life-a", kek_version=1, key_bytes=OLD_KEY, key_state=STATE_DECRYPT_ONLY),
            DevKey(key_purpose=BUSINESS, kek_id="life-a", kek_version=2, key_bytes=NEW_KEY, key_state=STATE_DISABLED),
        )
    )
    old_wrapped = dkr.wrap_with_key(keyring.keys[0], DATA_KEY, CONTEXT)

    with pytest.raises(KeyUnavailableError):
        DevKeyProvider(keyring=keyring).create_data_key(context=CONTEXT)
    assert km.unwrap_checked_data_key(
        DevKeyProvider(keyring=keyring), old_wrapped, context=CONTEXT
    ) == DATA_KEY


# Quarantine: runtime refused, maintenance needs separate authorization


def test_kms_quarantine_is_refused_then_migrated_by_authorized_maintenance():
    world = KmsWorld()
    entries, target = state_entries(STATE_QUARANTINED)
    generated = wrapped_under(world, target)

    with pytest.raises(KeyUnavailableError):
        world.runtime(entries).unwrap_data_key(generated.wrapped, context=CONTEXT)
    assert world.client.calls == []

    authorized = world.maintenance(entries, quarantine=[target])
    rewrapped = authorized.rewrap_data_key(generated.wrapped, context=CONTEXT)

    assert rewrapped.kek_version == 2
    assert world.runtime(entries).unwrap_data_key(rewrapped, context=CONTEXT) == (
        generated.plaintext_key
    )
    with pytest.raises(KeyUnavailableError):
        world.runtime(entries).unwrap_data_key(generated.wrapped, context=CONTEXT)


def test_dev_quarantine_is_refused_then_migrated_by_authorized_maintenance():
    keys, target = dev_keys(STATE_QUARANTINED)
    keyring = make_keyring(keys)
    wrapped = dkr.wrap_with_key(target, DATA_KEY, CONTEXT)

    with pytest.raises(KeyUnavailableError):
        DevKeyProvider(keyring=keyring).unwrap_data_key(wrapped, context=CONTEXT)
    with pytest.raises(KeyUnavailableError):
        maint.rewrap_checked_data_key(
            DevMaintenanceKeyProvider(keyring=keyring), wrapped, context=CONTEXT
        )

    authorized = DevMaintenanceKeyProvider(
        keyring=keyring, quarantine_sources=((KEK_ID, 1),)
    )
    rewrapped = maint.rewrap_checked_data_key(authorized, wrapped, context=CONTEXT)

    assert km.unwrap_checked_data_key(
        DevKeyProvider(keyring=keyring), rewrapped, context=CONTEXT
    ) == DATA_KEY


@pytest.mark.parametrize("state", [STATE_ACTIVE, STATE_DECRYPT_ONLY, STATE_DISABLED, STATE_DESTROYED])
def test_quarantine_authorization_for_a_non_quarantined_key_is_rejected(state):
    entries, target = state_entries(state)

    with pytest.raises(ValueError) as excinfo:
        privileged.PrivilegedKeyPolicy(
            registry=make_registry(entries),
            reencrypt_approved_entries=entries,
            quarantine_source_entries=[target],
        )

    assert str(excinfo.value) == QUARANTINE_MESSAGE


def test_quarantine_authorization_needs_an_approved_entry():
    entries, target = state_entries(STATE_QUARANTINED)
    active = entries[0]

    with pytest.raises(ValueError) as excinfo:
        privileged.PrivilegedKeyPolicy(
            registry=make_registry(entries),
            reencrypt_approved_entries=[active],
            quarantine_source_entries=[target],
        )
    assert str(excinfo.value) == QUARANTINE_MESSAGE


def test_quarantine_authorization_of_a_key_outside_the_registry_is_rejected():
    entries, target = state_entries(STATE_QUARANTINED)
    copied = kms_entry(
        kek_id=KEK_ID,
        kek_version=1,
        key_state=STATE_QUARANTINED,
        backend_reference=ARN_TARGET,
    )

    with pytest.raises(ValueError) as excinfo:
        privileged.PrivilegedKeyPolicy(
            registry=make_registry(entries),
            reencrypt_approved_entries=[entries[0], copied],
            quarantine_source_entries=[copied],
        )
    assert str(excinfo.value) == "entry is not part of the registry"


@pytest.mark.parametrize(
    ("quarantine", "error_type"),
    [(None, TypeError), ({}, TypeError)],
    ids=["none", "dict"],
)
def test_quarantine_authorization_must_be_a_list_or_tuple(quarantine, error_type):
    entries, _target = state_entries(STATE_QUARANTINED)

    with pytest.raises(error_type):
        privileged.PrivilegedKeyPolicy(
            registry=make_registry(entries),
            reencrypt_approved_entries=entries,
            quarantine_source_entries=quarantine,
        )


# Key replacement: an approved move to another logical key


OLD_STATES = [STATE_DECRYPT_ONLY, STATE_QUARANTINED]


def replacement_entries(old_state):
    old = kms_entry(kek_id="repl-old", kek_version=1, key_state=old_state, backend_reference=ARN_OLD)
    new = kms_entry(kek_id="repl-new", kek_version=1, key_state=STATE_ACTIVE, backend_reference=ARN_NEW)
    third = kms_entry(kek_id="repl-third", kek_version=1, key_state=STATE_DECRYPT_ONLY, backend_reference=ARN_THIRD)
    return old, new, third


def replacement_policy_inputs(old_state):
    """Return (entries, old, new, third, quarantine) for a replacement."""
    old, new, third = replacement_entries(old_state)
    quarantine = []
    if old_state == STATE_QUARANTINED:
        quarantine = [old]
    return [old, new, third], old, new, third, quarantine


@pytest.mark.parametrize("old_state", OLD_STATES)
def test_approved_replacement_works_end_to_end_with_the_kms_fake(old_state):
    world = KmsWorld()
    entries, old, new, third, quarantine = replacement_policy_inputs(old_state)
    generated = wrapped_under(world, old)
    maintenance = world.maintenance(
        entries,
        approved=[old, new],
        quarantine=quarantine,
        replacements=[_replacement(old, new)],
    )

    replaced = maint.replace_checked_data_key(
        maintenance,
        generated.wrapped,
        context=CONTEXT,
        destination_kek_id="repl-new",
        destination_kek_version=1,
    )

    assert replaced.kek_id == "repl-new"
    assert replaced.kek_version == 1
    assert operation_names(world.client) == ["ReEncrypt"]
    assert used_key_arns(world.client) == [ARN_OLD, ARN_NEW]
    assert world.runtime(entries).unwrap_data_key(replaced, context=CONTEXT) == (
        generated.plaintext_key
    )


def _replacement(source, destination):
    return privileged.KeyReplacement(source=source, destination=destination)


@pytest.mark.parametrize("old_state", OLD_STATES)
def test_approved_replacement_works_end_to_end_with_the_dev_providers(old_state):
    old_key = DevKey(key_purpose=BUSINESS, kek_id="repl-old", kek_version=1, key_bytes=OLD_KEY, key_state=old_state)
    new_key = DevKey(key_purpose=BUSINESS, kek_id="repl-new", kek_version=1, key_bytes=NEW_KEY)
    third_key = DevKey(key_purpose=BUSINESS, kek_id="repl-third", kek_version=1, key_bytes=THIRD_KEY, key_state=STATE_DECRYPT_ONLY)
    keyring = make_keyring((old_key, new_key, third_key))
    quarantine = ()
    if old_state == STATE_QUARANTINED:
        quarantine = (("repl-old", 1),)
    maintenance = DevMaintenanceKeyProvider(
        keyring=keyring,
        quarantine_sources=quarantine,
        approved_replacements=((("repl-old", 1), ("repl-new", 1)),),
    )
    wrapped = dkr.wrap_with_key(old_key, DATA_KEY, CONTEXT)

    replaced = maint.replace_checked_data_key(
        maintenance,
        wrapped,
        context=CONTEXT,
        destination_kek_id="repl-new",
        destination_kek_version=1,
    )

    assert replaced.kek_id == "repl-new"
    assert km.unwrap_checked_data_key(
        DevKeyProvider(keyring=keyring), replaced, context=CONTEXT
    ) == DATA_KEY


@pytest.mark.parametrize(
    "case",
    [
        "unapproved-destination",
        "wrong-version",
        "other-purpose",
        "other-provider",
        "non-active-destination",
        "disabled-source",
        "reverse-direction",
        "plain-rewrap-across-keks",
        "same-kek",
    ],
)
def test_kms_replacement_refusals_make_no_reencrypt_call(case):
    world = KmsWorld()
    old, new, third = replacement_entries(STATE_DECRYPT_ONLY)
    entries = [old, new, third]
    approved = [old, new]
    replacements = [_replacement(old, new)]
    source_entry = old
    purpose_context = CONTEXT
    destination_kek_id = "repl-new"
    destination_version = 1
    if case == "unapproved-destination":
        replacements = []
    if case == "wrong-version":
        destination_version = 2
    if case == "non-active-destination":
        destination_kek_id = "repl-third"
    if case == "disabled-source":
        disabled_old = kms_entry(kek_id="repl-old", kek_version=1, key_state=STATE_DISABLED, backend_reference=ARN_OLD)
        entries = [disabled_old, new, third]
        approved = [disabled_old, new]
        replacements = []
        source_entry = disabled_old
    if case == "reverse-direction":
        source_entry = new
        destination_kek_id = "repl-old"
        replacements = [_replacement(old, new)]
    if case == "same-kek":
        destination_kek_id = "repl-old"

    generated = wrapped_under(world, source_entry)
    wrapped = generated.wrapped
    if case == "other-purpose":
        purpose_context = MFA_CONTEXT
    if case == "other-provider":
        wrapped = dataclasses.replace(wrapped, provider_id=OTHER_VAULT)
    if case == "plain-rewrap-across-keks":
        maintenance = world.maintenance(entries, approved=approved, replacements=replacements)
        with pytest.raises(KeyUnavailableError):
            maint.rewrap_checked_data_key(maintenance, wrapped, context=CONTEXT)
        assert world.client.calls == []
        return

    maintenance = world.maintenance(
        entries, approved=approved, replacements=replacements
    )
    expected = KeyUnavailableError
    if case == "other-provider":
        expected = EncryptedDataError
    if case == "same-kek":
        expected = ValueError
    with pytest.raises(expected):
        maint.replace_checked_data_key(
            maintenance,
            wrapped,
            context=purpose_context,
            destination_kek_id=destination_kek_id,
            destination_kek_version=destination_version,
        )
    assert world.client.calls == []


def test_kms_unapproved_destination_gives_the_not_approved_error():
    world = KmsWorld()
    old, new, third = replacement_entries(STATE_DECRYPT_ONLY)
    generated = wrapped_under(world, old)
    maintenance = world.maintenance([old, new, third], approved=[old, new])

    with pytest.raises(KeyUnavailableError) as excinfo:
        maint.replace_checked_data_key(
            maintenance,
            generated.wrapped,
            context=CONTEXT,
            destination_kek_id="repl-new",
            destination_kek_version=1,
        )

    assert str(excinfo.value) == NOT_APPROVED_MESSAGE
    assert world.client.calls == []


@pytest.mark.parametrize(
    "case",
    [
        "unapproved-destination",
        "wrong-version",
        "other-purpose",
        "other-provider",
        "non-active-destination",
        "disabled-source",
        "reverse-direction",
        "plain-rewrap-across-keks",
        "same-kek",
    ],
)
def test_dev_replacement_refusals(case):
    old_key = DevKey(key_purpose=BUSINESS, kek_id="repl-old", kek_version=1, key_bytes=OLD_KEY, key_state=STATE_DECRYPT_ONLY)
    new_key = DevKey(key_purpose=BUSINESS, kek_id="repl-new", kek_version=1, key_bytes=NEW_KEY)
    third_key = DevKey(key_purpose=BUSINESS, kek_id="repl-third", kek_version=1, key_bytes=THIRD_KEY, key_state=STATE_DECRYPT_ONLY)
    approvals = ((("repl-old", 1), ("repl-new", 1)),)
    source_key = old_key
    old_in_keyring = old_key
    destination_kek_id = "repl-new"
    destination_version = 1
    purpose_context = CONTEXT
    if case == "unapproved-destination":
        approvals = ()
    if case == "wrong-version":
        destination_version = 2
    if case == "non-active-destination":
        destination_kek_id = "repl-third"
    if case == "disabled-source":
        old_in_keyring = DevKey(key_purpose=BUSINESS, kek_id="repl-old", kek_version=1, key_bytes=OLD_KEY, key_state=STATE_DISABLED)
        source_key = old_in_keyring
    if case == "reverse-direction":
        source_key = new_key
        destination_kek_id = "repl-old"
    if case == "same-kek":
        destination_kek_id = "repl-old"
    if case == "other-purpose":
        purpose_context = MFA_CONTEXT
    keyring = make_keyring((old_in_keyring, new_key, third_key))
    maintenance = DevMaintenanceKeyProvider(keyring=keyring, approved_replacements=approvals)
    wrapped = dkr.wrap_with_key(source_key, DATA_KEY, CONTEXT)
    if case == "other-provider":
        wrapped = dataclasses.replace(wrapped, provider_id=OTHER_VAULT)
    if case == "plain-rewrap-across-keks":
        with pytest.raises(KeyUnavailableError):
            maint.rewrap_checked_data_key(maintenance, wrapped, context=CONTEXT)
        return

    expected = KeyUnavailableError
    if case == "other-provider":
        expected = EncryptedDataError
    if case == "same-kek":
        expected = ValueError
    with pytest.raises(expected):
        maint.replace_checked_data_key(
            maintenance,
            wrapped,
            context=purpose_context,
            destination_kek_id=destination_kek_id,
            destination_kek_version=destination_version,
        )


@pytest.mark.parametrize(
    ("case", "kwargs"),
    [
        ("reverse", {"source": "new", "destination": "old"}),
        ("non-active-destination", {"source": "old", "destination": "third"}),
        ("disabled-source", {"source": "old-disabled", "destination": "new"}),
        ("destroyed-source", {"source": "old-destroyed", "destination": "new"}),
        ("other-purpose", {"source": "mfa", "destination": "new"}),
        ("unknown-source", {"source": "unlisted", "destination": "new"}),
    ],
)
def test_policy_rejects_invalid_replacement_pairs(case, kwargs):
    old, new, third = replacement_entries(STATE_DECRYPT_ONLY)
    disabled = kms_entry(kek_id="repl-old", kek_version=1, key_state=STATE_DISABLED, backend_reference=ARN_OLD)
    destroyed = kms_entry(kek_id="repl-old", kek_version=1, key_state=STATE_DESTROYED, backend_reference=ARN_OLD)
    mfa = kms_entry(key_purpose=MFA, kek_id="life-mfa", kek_version=1, key_state=STATE_DECRYPT_ONLY, backend_reference=ARN_MFA)
    mfa_active = kms_entry(key_purpose=MFA, kek_id="life-mfa-active", kek_version=2, key_state=STATE_ACTIVE, backend_reference=ARN_MFA_ACTIVE)
    unlisted = kms_entry(kek_id="repl-unlisted", kek_version=1, key_state=STATE_DECRYPT_ONLY, backend_reference=ARN_OTHER_KEK)
    named = {
        "old": old,
        "new": new,
        "third": third,
        "old-disabled": disabled,
        "old-destroyed": destroyed,
        "mfa": mfa,
        "unlisted": unlisted,
    }
    entries = [old, new, third, mfa, mfa_active]
    if kwargs["source"] == "old-disabled":
        entries = [disabled, new, third, mfa_active]
    if kwargs["source"] == "old-destroyed":
        entries = [destroyed, new, third, mfa_active]
    source = named[kwargs["source"]]
    destination = named[kwargs["destination"]]
    approved = list(entries)
    if kwargs["source"] == "unlisted":
        entries = [old, new, third, mfa, mfa_active, unlisted]
        approved = [old, new]

    with pytest.raises(ValueError) as excinfo:
        privileged.PrivilegedKeyPolicy(
            registry=make_registry(entries),
            reencrypt_approved_entries=approved,
            quarantine_source_entries=[],
            approved_replacements=[_replacement(source, destination)],
        )

    assert str(excinfo.value) == REPLACEMENT_MESSAGE


def test_replacement_source_must_be_quarantined_or_decrypt_only_and_destination_active():
    old, new, third = replacement_entries(STATE_DECRYPT_ONLY)

    with pytest.raises(ValueError):
        privileged.PrivilegedKeyPolicy(
            registry=make_registry([old, new, third]),
            reencrypt_approved_entries=[old, new, third],
            approved_replacements=[_replacement(old, third)],
        )


def test_other_context_profile_is_refused_when_resolving_a_stored_key():
    old, new, third = replacement_entries(STATE_DECRYPT_ONLY)
    policy = privileged.PrivilegedKeyPolicy(
        registry=make_registry([old, new, third]),
        reencrypt_approved_entries=[old, new, third],
    )

    with pytest.raises(KeyUnavailableError) as excinfo:
        policy.resolve_rewrap_source(
            **stored_reference(old, context_profile="kms-context-v2")
        )
    assert str(excinfo.value) == REFERENCE_MESSAGE
    with pytest.raises(ValueError):
        kr.KeyEntry(
            provider_id=PROVIDER_ID,
            kek_id="repl-old",
            kek_version=1,
            key_purpose=BUSINESS,
            backend_reference=ARN_OLD,
            context_profile="kms-context-v2",
            key_state=STATE_DECRYPT_ONLY,
            owner_role="security-operations",
            backup_dependency="database-backups",
        )


class ScriptedReplacement:
    """A maintenance provider whose replacement answer is chosen by the test."""

    provider_id = PROVIDER_ID

    def __init__(self, answer):
        self.answer = answer
        self.calls = 0

    def rewrap_data_key(self, wrapped, *, context):
        raise AssertionError("rewrap is not expected here")

    def replace_data_key(
        self, wrapped, *, context, destination_kek_id, destination_kek_version
    ):
        self.calls = self.calls + 1
        return self.answer


def scripted_source():
    return km.WrappedDataKey(
        provider_id=PROVIDER_ID,
        kek_id="repl-old",
        kek_version=1,
        wrapped_key=b"synthetic-wrapped-bytes",
    )


@pytest.mark.parametrize(
    "answer",
    [
        km.WrappedDataKey(provider_id=OTHER_VAULT, kek_id="repl-new", kek_version=1, wrapped_key=b"x"),
        km.WrappedDataKey(provider_id=PROVIDER_ID, kek_id="repl-third", kek_version=1, wrapped_key=b"x"),
        km.WrappedDataKey(provider_id=PROVIDER_ID, kek_id="repl-new", kek_version=2, wrapped_key=b"x"),
        None,
    ],
    ids=["other-provider", "other-kek", "other-version", "none"],
)
def test_replace_checked_rejects_a_wrong_provider_answer(answer):
    provider = ScriptedReplacement(answer)

    with pytest.raises(KeyUnavailableError) as excinfo:
        maint.replace_checked_data_key(
            provider,
            scripted_source(),
            context=CONTEXT,
            destination_kek_id="repl-new",
            destination_kek_version=1,
        )

    assert str(excinfo.value) == "key provider returned an unusable response"


def test_replace_checked_rejects_the_same_kek_before_calling_the_provider():
    provider = ScriptedReplacement(None)

    with pytest.raises(ValueError):
        maint.replace_checked_data_key(
            provider,
            scripted_source(),
            context=CONTEXT,
            destination_kek_id="repl-old",
            destination_kek_version=1,
        )

    assert provider.calls == 0


# Rewrap never returns plaintext and never decrypts or generates


class SpyMaintenance:
    """Records every call and forwards rewrap to a real maintenance provider."""

    def __init__(self, inner):
        self.inner = inner
        self.calls = []

    @property
    def provider_id(self):
        return self.inner.provider_id

    def create_data_key(self, *, context):
        self.calls.append("create")

    def unwrap_data_key(self, wrapped, *, context):
        self.calls.append("unwrap")

    def rewrap_data_key(self, wrapped, *, context):
        self.calls.append("rewrap")
        return self.inner.rewrap_data_key(wrapped, context=context)


def test_dev_rewrap_returns_a_wrapped_key_only_and_makes_no_key_calls():
    keys, target = dev_keys(STATE_DECRYPT_ONLY)
    keyring = make_keyring(keys)
    spy = SpyMaintenance(DevMaintenanceKeyProvider(keyring=keyring))
    wrapped = dkr.wrap_with_key(target, DATA_KEY, CONTEXT)

    rewrapped = maint.rewrap_checked_data_key(spy, wrapped, context=CONTEXT)

    assert spy.calls == ["rewrap"]
    assert type(rewrapped) is km.WrappedDataKey
    assert hasattr(rewrapped, "plaintext_key") is False
    assert rewrapped.kek_version == 2


def test_kms_rewrap_returns_a_wrapped_key_only_and_makes_only_reencrypt_calls():
    world = KmsWorld()
    entries, target = state_entries(STATE_DECRYPT_ONLY)
    generated = wrapped_under(world, target)

    rewrapped = world.maintenance(entries).rewrap_data_key(
        generated.wrapped, context=CONTEXT
    )

    assert type(rewrapped) is km.WrappedDataKey
    assert hasattr(rewrapped, "plaintext_key") is False
    assert operation_names(world.client) == ["ReEncrypt"]
    assert hasattr(kms.KmsMaintenanceKeyProvider, "create_data_key") is False
    assert hasattr(kms.KmsMaintenanceKeyProvider, "unwrap_data_key") is False
