"""Tests for the key inventory and key policy (SEC-08).

They cover carelog.security.key_registry and
carelog.security.key_maintenance_policy. All keys, references and identifiers
are synthetic. The backend references are obviously fake placeholders. The tests
do not use the database, the network or any cloud service.
"""

import copy
import json
import pickle
import subprocess
import sys
import traceback
from pathlib import Path

import pytest

from carelog.security import key_maintenance_policy as privileged
from carelog.security import key_management as km
from carelog.security import key_registry as kr
from carelog.security.errors import EncryptedDataError
from carelog.security.errors import KeyUnavailableError

PROJECT_ROOT = Path(__file__).resolve().parents[2]

BUSINESS = km.KEY_PURPOSE_BUSINESS_FIELD
MFA = km.KEY_PURPOSE_AUTHENTICATOR_SEED
PROVIDER_ID = "fake-kms"
BUSINESS_KEK_ID = "business-kek"
MFA_KEK_ID = "mfa-kek"
QUARANTINE_BUSINESS_KEK_ID = "business-quarantine-kek"
QUARANTINE_MFA_KEK_ID = "mfa-quarantine-kek"
PROFILE = "kms-context-v1"
SCOPE_ID = bytes(range(0xA0, 0xB0))

# The canary is a synthetic backend reference that is easy to search for.
CANARY_MARKER = "backendcanary-5f1d2b"
CANARY_REFERENCE = "arn:fake:kms:placeholder:key/" + CANARY_MARKER

REJECTED_MESSAGE = "wrapped key data was rejected"
UNAVAILABLE_MESSAGE = "key reference is not available"
CHANGE_MESSAGE = "key registry objects cannot be changed"
COPY_MESSAGE = "key registry objects cannot be pickled or copied"

ENTRY_FIELDS = [
    "provider_id",
    "kek_id",
    "kek_version",
    "key_purpose",
    "backend_reference",
    "context_profile",
    "key_state",
    "owner_role",
    "backup_dependency",
]


class TextSubclass(str):
    pass


class SubclassKeyEntry(kr.KeyEntry):
    pass


class SubclassKeyRegistry(kr.KeyRegistry):
    pass


class SubclassPolicy(privileged.PrivilegedKeyPolicy):
    pass


# Helpers


def entry_values(
    *,
    key_purpose=BUSINESS,
    kek_version=4,
    key_state="active",
    kek_id=None,
    provider_id=PROVIDER_ID,
    backend_reference=None,
):
    """Return the constructor values of a synthetic key entry."""
    if kek_id is None:
        if key_purpose == MFA:
            kek_id = MFA_KEK_ID
        else:
            kek_id = BUSINESS_KEK_ID
    if backend_reference is None:
        backend_reference = (
            "arn:fake:kms:placeholder:key/FAKE-"
            + provider_id
            + "-"
            + kek_id
            + "-"
            + str(kek_version)
        )
    return {
        "provider_id": provider_id,
        "kek_id": kek_id,
        "kek_version": kek_version,
        "key_purpose": key_purpose,
        "backend_reference": backend_reference,
        "context_profile": PROFILE,
        "key_state": key_state,
        "owner_role": "security-operations",
        "backup_dependency": "database-backups",
    }


def make_entry(**changes):
    return kr.KeyEntry(**entry_values(**changes))


def active_entries():
    return [make_entry(), make_entry(key_purpose=MFA)]


def full_entries():
    """Return one entry for every purpose and key state.

    The quarantined entry has its own kek_id, because the versions of the
    main kek_id are all used by the other states.
    """
    entries = []
    for key_purpose in [BUSINESS, MFA]:
        entries.append(make_entry(key_purpose=key_purpose, kek_version=4))
        entries.append(
            make_entry(
                key_purpose=key_purpose, kek_version=3, key_state="decrypt-only"
            )
        )
        entries.append(
            make_entry(
                key_purpose=key_purpose, kek_version=2, key_state="disabled"
            )
        )
        entries.append(
            make_entry(
                key_purpose=key_purpose, kek_version=1, key_state="destroyed"
            )
        )
        quarantine_kek_id = QUARANTINE_BUSINESS_KEK_ID
        if key_purpose == MFA:
            quarantine_kek_id = QUARANTINE_MFA_KEK_ID
        entries.append(
            make_entry(
                key_purpose=key_purpose,
                kek_id=quarantine_kek_id,
                kek_version=1,
                key_state="quarantined",
            )
        )
    return entries


def make_registry(entries=None, environment="test"):
    if entries is None:
        entries = full_entries()
    return kr.KeyRegistry(environment=environment, entries=entries)


def find_entry(registry, key_purpose, key_state):
    for entry in registry.entries:
        if entry.key_purpose == key_purpose and entry.key_state == key_state:
            return entry
    raise AssertionError("no such synthetic entry")


def stored_reference(**changes):
    values = {
        "provider_id": PROVIDER_ID,
        "kek_id": BUSINESS_KEK_ID,
        "kek_version": 4,
        "key_purpose": BUSINESS,
        "context_profile": PROFILE,
    }
    values.update(changes)
    return values


def bypass_entry(values):
    """Build a KeyEntry from only the given values, without checks."""
    entry = object.__new__(kr.KeyEntry)
    for name in values:
        object.__setattr__(entry, "_" + name, values[name])
    return entry


def render_error(error):
    parts = [
        str(error),
        repr(error),
        repr(error.args),
        repr(error.__cause__),
        repr(error.__context__),
    ]
    parts.append("".join(traceback.format_exception(error)))
    return "\n".join(parts)


# Key entries


INVALID_ENTRY_VALUES = [
    ("provider-id-grammar", "provider_id", "Fake_KMS", ValueError),
    ("provider-id-type", "provider_id", None, TypeError),
    ("kek-id-arn", "kek_id", "arn:fake:kms:key", ValueError),
    ("kek-version-zero", "kek_version", 0, ValueError),
    ("kek-version-bool", "kek_version", True, TypeError),
    ("unknown-purpose", "key_purpose", "recovery", ValueError),
    ("reference-type", "backend_reference", b"fake", TypeError),
    ("reference-subclass", "backend_reference", TextSubclass("fake"), TypeError),
    ("reference-empty", "backend_reference", "", ValueError),
    ("reference-space", "backend_reference", "fake key", ValueError),
    ("reference-newline", "backend_reference", "fake\n", ValueError),
    ("reference-non-ascii", "backend_reference", "fake-ä", ValueError),
    ("reference-delete", "backend_reference", "fake\x7f", ValueError),
    ("reference-too-long", "backend_reference", "a" * 2049, ValueError),
    ("unknown-profile", "context_profile", "kms-context-v2", ValueError),
    ("profile-type", "context_profile", None, TypeError),
    ("unknown-state", "key_state", "pending", ValueError),
    ("state-type", "key_state", 1, TypeError),
    ("owner-empty", "owner_role", "", ValueError),
    ("owner-email", "owner_role", "person@example.invalid", ValueError),
    ("owner-too-long", "owner_role", "a" * 65, ValueError),
    ("owner-type", "owner_role", None, TypeError),
    ("backup-empty", "backup_dependency", "", ValueError),
    ("backup-text", "backup_dependency", "Some backups", ValueError),
    ("backup-type", "backup_dependency", None, TypeError),
]


@pytest.mark.parametrize(
    ("case", "name", "value", "error_type"), INVALID_ENTRY_VALUES
)
def test_entry_rejects_invalid_value(case, name, value, error_type):
    values = entry_values()
    values[name] = value

    with pytest.raises(error_type):
        kr.KeyEntry(**values)


@pytest.mark.parametrize("name", ENTRY_FIELDS)
def test_every_entry_field_is_required(name):
    values = entry_values()
    del values[name]

    with pytest.raises(TypeError):
        kr.KeyEntry(**values)


def test_entry_returns_the_configured_values():
    values = entry_values()

    entry = kr.KeyEntry(**values)

    for name in ENTRY_FIELDS:
        assert getattr(entry, name) == values[name]


def test_longest_backend_reference_is_accepted():
    entry = make_entry(backend_reference="a" * 2048)

    assert len(entry.backend_reference) == 2048


# Registry acceptance


@pytest.mark.parametrize(
    "environment", ["development", "test", "staging", "production"]
)
def test_registry_with_one_active_entry_per_purpose_is_accepted(environment):
    registry = make_registry(active_entries(), environment)

    assert registry.environment == environment
    assert len(registry.entries) == 2


@pytest.mark.parametrize(
    ("environment", "error_type"),
    [("prod", ValueError), ("", ValueError), (None, TypeError)],
)
def test_registry_rejects_unknown_environment(environment, error_type):
    with pytest.raises(error_type):
        kr.KeyRegistry(environment=environment, entries=active_entries())


@pytest.mark.parametrize("provider_id", ["dev-in-memory", "test-kms"])
def test_production_registry_rejects_non_production_providers(provider_id):
    entries = active_entries()
    entries.append(
        make_entry(
            provider_id=provider_id, kek_version=1, key_state="decrypt-only"
        )
    )

    with pytest.raises(ValueError, match="not allowed in production"):
        make_registry(entries, "production")
    assert len(make_registry(entries, "test").entries) == 3


@pytest.mark.parametrize(
    ("entries", "error_type"),
    [
        ([], ValueError),
        ((), ValueError),
        (None, TypeError),
        ({}, TypeError),
        (set(), TypeError),
        ("entries", TypeError),
        ([None], TypeError),
        ([entry_values()], TypeError),
    ],
)
def test_registry_rejects_unusable_entry_collections(entries, error_type):
    with pytest.raises(error_type):
        kr.KeyRegistry(environment="test", entries=entries)


def test_registry_rejects_subclass_of_entry():
    entries = [SubclassKeyEntry(**entry_values()), make_entry(key_purpose=MFA)]

    with pytest.raises(TypeError):
        make_registry(entries)


@pytest.mark.parametrize(
    "values",
    [{}, {"provider_id": PROVIDER_ID}],
    ids=["no-values", "partial-values"],
)
def test_registry_rejects_entry_built_without_init(values):
    entries = [bypass_entry(values), make_entry(key_purpose=MFA)]

    with pytest.raises(ValueError, match="incomplete key entry"):
        make_registry(entries)


def test_registry_rejects_bypassed_entry_with_invalid_value():
    values = entry_values()
    values["key_state"] = "pending"
    entries = [bypass_entry(values), make_entry(key_purpose=MFA)]

    with pytest.raises(ValueError):
        make_registry(entries)


def test_registry_rejects_duplicate_reference():
    entries = active_entries()
    entries.append(
        make_entry(
            key_state="decrypt-only",
            backend_reference="arn:fake:kms:placeholder:key/FAKE-other",
        )
    )

    with pytest.raises(ValueError, match="duplicate key entry"):
        make_registry(entries)


def test_registry_rejects_the_same_entry_twice():
    entries = active_entries()
    entries.append(entries[0])

    with pytest.raises(ValueError, match="duplicate key entry"):
        make_registry(entries)


@pytest.mark.parametrize("key_purpose", [BUSINESS, MFA])
def test_registry_rejects_shared_backend_reference(key_purpose):
    entries = active_entries()
    entries.append(
        make_entry(
            key_purpose=key_purpose,
            kek_version=1,
            key_state="decrypt-only",
            backend_reference=entries[0].backend_reference,
        )
    )

    with pytest.raises(ValueError, match="duplicate backend_reference"):
        make_registry(entries)


@pytest.mark.parametrize("provider_id", [PROVIDER_ID, "other-kms"])
def test_registry_rejects_kek_id_for_two_purposes(provider_id):
    entries = active_entries()
    entries.append(
        make_entry(
            key_purpose=MFA,
            kek_id=BUSINESS_KEK_ID,
            provider_id=provider_id,
            kek_version=1,
            key_state="decrypt-only",
        )
    )

    with pytest.raises(ValueError, match="more than one purpose"):
        make_registry(entries)


@pytest.mark.parametrize("key_purpose", [BUSINESS, MFA])
def test_registry_rejects_two_active_entries(key_purpose):
    entries = active_entries()
    entries.append(make_entry(key_purpose=key_purpose, kek_version=5))

    with pytest.raises(ValueError, match="exactly one active"):
        make_registry(entries)


@pytest.mark.parametrize(
    "key_state", ["decrypt-only", "quarantined", "disabled", "destroyed"]
)
def test_registry_rejects_purpose_without_active_entry(key_state):
    entries = [make_entry(), make_entry(key_purpose=MFA, key_state=key_state)]

    with pytest.raises(ValueError, match="exactly one active"):
        make_registry(entries)


@pytest.mark.parametrize("key_purpose", [BUSINESS, MFA])
def test_registry_rejects_missing_purpose(key_purpose):
    with pytest.raises(ValueError, match="exactly one active"):
        make_registry([make_entry(key_purpose=key_purpose)])


@pytest.mark.parametrize(
    "key_state", ["decrypt-only", "quarantined", "disabled", "destroyed"]
)
def test_registry_rejects_version_above_the_active_one(key_state):
    entries = active_entries()
    entries.append(make_entry(kek_version=5, key_state=key_state))

    with pytest.raises(ValueError, match="above the active version"):
        make_registry(entries)


def test_replaced_key_with_another_kek_id_may_have_a_higher_version():
    entries = active_entries()
    entries.append(
        make_entry(
            kek_id="old-business-kek", kek_version=9, key_state="decrypt-only"
        )
    )

    assert len(make_registry(entries).entries) == 3


# Selection of the active entry


@pytest.mark.parametrize("key_purpose", [BUSINESS, MFA])
def test_active_entry_is_selected_for_its_purpose(key_purpose):
    registry = make_registry()

    entry = registry.select_active_entry(key_purpose=key_purpose)

    assert entry is find_entry(registry, key_purpose, "active")


@pytest.mark.parametrize(
    ("key_purpose", "error_type"),
    [("recovery", ValueError), ("", ValueError), (None, TypeError)],
)
def test_active_selection_rejects_unknown_purpose(key_purpose, error_type):
    registry = make_registry()

    with pytest.raises(error_type):
        registry.select_active_entry(key_purpose=key_purpose)


# Resolution of stored references


@pytest.mark.parametrize(
    ("kek_version", "key_state"), [(4, "active"), (3, "decrypt-only")]
)
def test_usable_stored_reference_resolves_to_the_approved_entry(
    kek_version, key_state
):
    registry = make_registry()

    entry = registry.resolve_stored_reference(
        **stored_reference(kek_version=kek_version)
    )

    assert entry is find_entry(registry, BUSINESS, key_state)


UNAVAILABLE_REFERENCES = [
    ("unknown-provider", {"provider_id": "other-kms"}),
    ("unknown-kek", {"kek_id": "other-kek"}),
    ("unknown-epoch", {"kek_version": 5}),
    ("disabled-epoch", {"kek_version": 2}),
    ("destroyed-epoch", {"kek_version": 1}),
    ("kek-of-other-purpose", {"kek_id": MFA_KEK_ID}),
    ("purpose-of-other-kek", {"key_purpose": MFA}),
    ("unknown-profile", {"context_profile": "kms-context-v2"}),
]


@pytest.mark.parametrize(("case", "changes"), UNAVAILABLE_REFERENCES)
def test_unknown_or_unusable_reference_fails_without_fallback(case, changes):
    registry = make_registry()

    with pytest.raises(KeyUnavailableError) as excinfo:
        registry.resolve_stored_reference(**stored_reference(**changes))

    assert str(excinfo.value) == UNAVAILABLE_MESSAGE
    assert excinfo.value.__context__ is None


MALFORMED_REFERENCES = [
    ("provider-none", {"provider_id": None}),
    ("provider-url", {"provider_id": "https://fake.invalid"}),
    ("kek-arn", {"kek_id": CANARY_REFERENCE}),
    ("kek-subclass", {"kek_id": TextSubclass(BUSINESS_KEK_ID)}),
    ("version-text", {"kek_version": "4"}),
    ("version-bool", {"kek_version": True}),
    ("version-zero", {"kek_version": 0}),
    ("version-too-large", {"kek_version": 2**31}),
    ("profile-none", {"context_profile": None}),
    ("profile-arn", {"context_profile": CANARY_REFERENCE}),
    ("profile-empty", {"context_profile": ""}),
]


@pytest.mark.parametrize(("case", "changes"), MALFORMED_REFERENCES)
def test_malformed_stored_metadata_is_rejected_without_echo(case, changes):
    registry = make_registry()

    with pytest.raises(EncryptedDataError) as excinfo:
        registry.resolve_stored_reference(**stored_reference(**changes))

    assert str(excinfo.value) == REJECTED_MESSAGE
    assert excinfo.value.__context__ is None
    assert CANARY_MARKER not in render_error(excinfo.value)


@pytest.mark.parametrize(
    ("key_purpose", "error_type"),
    [("recovery", ValueError), (None, TypeError)],
)
def test_resolution_rejects_unknown_trusted_purpose(key_purpose, error_type):
    registry = make_registry()

    with pytest.raises(error_type):
        registry.resolve_stored_reference(
            **stored_reference(key_purpose=key_purpose)
        )


# Immutability


def test_changing_the_input_list_does_not_change_the_registry():
    entries = active_entries()
    original = tuple(entries)
    registry = make_registry(entries)

    entries.append(make_entry(kek_version=9))
    entries[0] = make_entry(kek_version=8)

    assert registry.entries == original
    assert type(registry.entries) is tuple


def test_changing_the_approval_list_does_not_change_the_policy():
    registry = make_registry()
    approved = []
    policy = privileged.PrivilegedKeyPolicy(
        registry=registry, reencrypt_approved_entries=approved
    )

    approved.append(find_entry(registry, BUSINESS, "active"))

    assert policy.reencrypt_approved_entries == ()


def immutable_objects():
    registry = make_registry()
    entry = registry.entries[0]
    policy = privileged.PrivilegedKeyPolicy(
        registry=registry, reencrypt_approved_entries=[entry]
    )
    return [
        (entry, "_key_state"),
        (entry, "key_state"),
        (registry, "_entries"),
        (registry, "environment"),
        (policy, "_reencrypt_approved_entries"),
        (policy, "registry"),
    ]


def test_attributes_cannot_be_set_or_deleted():
    for target, name in immutable_objects():
        with pytest.raises(AttributeError, match=CHANGE_MESSAGE):
            setattr(target, name, "changed")
        with pytest.raises(AttributeError, match=CHANGE_MESSAGE):
            delattr(target, name)
        assert not hasattr(target, "__dict__")


def test_init_cannot_be_called_a_second_time():
    registry = make_registry()
    entry = registry.entries[0]
    policy = privileged.PrivilegedKeyPolicy(
        registry=registry, reencrypt_approved_entries=[]
    )

    with pytest.raises(AttributeError, match=CHANGE_MESSAGE):
        entry.__init__(**entry_values(key_state="destroyed"))
    with pytest.raises(AttributeError, match=CHANGE_MESSAGE):
        registry.__init__(environment="production", entries=active_entries())
    with pytest.raises(AttributeError, match=CHANGE_MESSAGE):
        policy.__init__(registry=registry, reencrypt_approved_entries=[entry])

    assert entry.key_state == "active"
    assert registry.environment == "test"
    assert policy.reencrypt_approved_entries == ()


def test_objects_cannot_be_copied_or_pickled():
    for target, name in immutable_objects():
        with pytest.raises(TypeError, match=COPY_MESSAGE):
            copy.copy(target)
        with pytest.raises(TypeError, match=COPY_MESSAGE):
            copy.deepcopy(target)
        with pytest.raises(TypeError, match=COPY_MESSAGE):
            pickle.dumps(target)


def test_registry_built_without_init_is_unusable():
    registry = object.__new__(kr.KeyRegistry)

    with pytest.raises(ValueError, match="incomplete key registry"):
        registry.select_active_entry(key_purpose=BUSINESS)
    with pytest.raises(ValueError, match="incomplete key registry"):
        registry.resolve_stored_reference(**stored_reference())
    with pytest.raises(ValueError, match="incomplete key registry"):
        privileged.PrivilegedKeyPolicy(
            registry=registry, reencrypt_approved_entries=[]
        )


def test_policy_built_without_init_is_unusable():
    policy = object.__new__(privileged.PrivilegedKeyPolicy)
    entry = make_entry()

    with pytest.raises(ValueError, match="incomplete key policy"):
        policy.is_operation_allowed(
            capability="maintenance", operation="ReEncryptFrom", entry=entry
        )


def test_subclasses_of_registry_and_policy_are_refused():
    subclass_registry = SubclassKeyRegistry(
        environment="test", entries=active_entries()
    )

    with pytest.raises(TypeError):
        subclass_registry.select_active_entry(key_purpose=BUSINESS)

    registry = make_registry()
    subclass_policy = SubclassPolicy(
        registry=registry, reencrypt_approved_entries=[]
    )
    with pytest.raises(TypeError):
        subclass_policy.is_operation_allowed(
            capability="maintenance",
            operation="ReEncryptFrom",
            entry=registry.entries[0],
        )


def test_forced_change_to_an_invalid_value_is_noticed_at_selection():
    registry = make_registry()
    object.__setattr__(registry.entries[1], "_key_state", "pending")

    with pytest.raises(ValueError):
        registry.select_active_entry(key_purpose=BUSINESS)


def test_forced_second_active_entry_is_noticed_at_selection():
    registry = make_registry()
    object.__setattr__(registry.entries[1], "_key_state", "active")

    with pytest.raises(ValueError, match="exactly one active"):
        registry.select_active_entry(key_purpose=BUSINESS)


# The backend reference stays out of text output and errors


def test_backend_reference_is_not_in_repr():
    entry = make_entry(backend_reference=CANARY_REFERENCE)
    registry = make_registry([entry, make_entry(key_purpose=MFA)])
    policy = privileged.PrivilegedKeyPolicy(
        registry=registry, reencrypt_approved_entries=[entry]
    )
    text = " ".join(
        [
            repr(entry),
            str(entry),
            repr(registry),
            repr(registry.entries),
            repr(policy),
            repr(policy.reencrypt_approved_entries),
        ]
    )

    assert CANARY_MARKER not in text
    with pytest.raises(TypeError):
        vars(entry)
    with pytest.raises(TypeError):
        json.dumps(entry)


@pytest.mark.parametrize(
    "backend_reference",
    [CANARY_REFERENCE + " ", CANARY_REFERENCE + "a" * 2048],
    ids=["space", "too-long"],
)
def test_invalid_backend_reference_is_not_in_the_error(backend_reference):
    with pytest.raises(ValueError) as excinfo:
        make_entry(backend_reference=backend_reference)

    assert CANARY_MARKER not in render_error(excinfo.value)


def test_duplicate_backend_reference_is_not_in_the_error():
    entries = [
        make_entry(backend_reference=CANARY_REFERENCE),
        make_entry(key_purpose=MFA, backend_reference=CANARY_REFERENCE),
    ]

    with pytest.raises(ValueError) as excinfo:
        make_registry(entries)

    assert CANARY_MARKER not in render_error(excinfo.value)


# KMS encryption context


def test_encryption_context_matches_the_golden_value():
    registry = make_registry()
    context = km.KeyContext(scope_id=SCOPE_ID, key_purpose=BUSINESS)
    entry = registry.select_active_entry(key_purpose=BUSINESS)

    result = registry.build_encryption_context(context=context, entry=entry)

    assert dict(result) == {
        "app": "CareLog",
        "scope": "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
        "purpose": "business-field",
        "profile": "kms-context-v1",
    }


def test_encryption_context_of_the_mfa_key_matches_the_golden_value():
    registry = make_registry()
    context = km.KeyContext(scope_id=bytes(range(1, 17)), key_purpose=MFA)
    entry = find_entry(registry, MFA, "decrypt-only")

    result = registry.build_encryption_context(context=context, entry=entry)

    assert dict(result) == {
        "app": "CareLog",
        "scope": "0102030405060708090a0b0c0d0e0f10",
        "purpose": "authenticator-seed",
        "profile": "kms-context-v1",
    }


def test_encryption_context_is_read_only_and_fresh():
    registry = make_registry()
    context = km.KeyContext(scope_id=SCOPE_ID, key_purpose=BUSINESS)
    entry = registry.select_active_entry(key_purpose=BUSINESS)
    first = registry.build_encryption_context(context=context, entry=entry)
    second = registry.build_encryption_context(context=context, entry=entry)

    with pytest.raises(TypeError):
        first["scope"] = "changed"
    with pytest.raises(TypeError):
        del first["app"]
    assert first is not second
    assert dict(first) == dict(second)


def test_encryption_context_rejects_other_purpose():
    registry = make_registry()
    context = km.KeyContext(scope_id=SCOPE_ID, key_purpose=MFA)
    entry = registry.select_active_entry(key_purpose=BUSINESS)

    with pytest.raises(ValueError, match="does not match"):
        registry.build_encryption_context(context=context, entry=entry)


def test_encryption_context_rejects_unregistered_entry():
    registry = make_registry()
    context = km.KeyContext(scope_id=SCOPE_ID, key_purpose=BUSINESS)

    # The values equal those of an approved entry, but the object is not it.
    with pytest.raises(ValueError, match="not part of the registry"):
        registry.build_encryption_context(context=context, entry=make_entry())


@pytest.mark.parametrize("key_state", ["disabled", "destroyed", "quarantined"])
def test_encryption_context_rejects_unusable_entry(key_state):
    registry = make_registry()
    context = km.KeyContext(scope_id=SCOPE_ID, key_purpose=BUSINESS)
    entry = find_entry(registry, BUSINESS, key_state)

    with pytest.raises(KeyUnavailableError):
        registry.build_encryption_context(context=context, entry=entry)


@pytest.mark.parametrize(
    ("context", "error_type"),
    [
        (None, TypeError),
        ({"scope_id": SCOPE_ID, "key_purpose": BUSINESS}, TypeError),
        (object.__new__(km.KeyContext), ValueError),
    ],
    ids=["none", "dict", "without-init"],
)
def test_encryption_context_requires_a_complete_key_context(
    context, error_type
):
    registry = make_registry()
    entry = registry.select_active_entry(key_purpose=BUSINESS)

    with pytest.raises(error_type):
        registry.build_encryption_context(context=context, entry=entry)


# Permission matrix


CAPABILITIES = [
    "business-runtime",
    "mfa-runtime",
    "maintenance",
    "reseal",
    "key-administration",
    "test-unknown-capability",
    "",
]
ADMINISTRATION_OPERATIONS = [
    "DescribeKey",
    "PutKeyPolicy",
    "EnableKey",
    "DisableKey",
    "ScheduleKeyDeletion",
]
OPERATIONS = [
    "GenerateDataKey",
    "Decrypt",
    "ReEncryptFrom",
    "ReEncryptTo",
    "Encrypt",
    "CreateGrant",
    "ExportKey",
    "*",
    "",
] + ADMINISTRATION_OPERATIONS
PURPOSES = [BUSINESS, MFA]
STATES = ["active", "decrypt-only", "quarantined", "disabled", "destroyed"]

# Every allowed combination is written out. All other combinations are denied.
EXPECTED_RUNTIME = [
    ("business-runtime", "GenerateDataKey", "business-field", "active"),
    ("business-runtime", "Decrypt", "business-field", "active"),
    ("business-runtime", "Decrypt", "business-field", "decrypt-only"),
    ("mfa-runtime", "GenerateDataKey", "authenticator-seed", "active"),
    ("mfa-runtime", "Decrypt", "authenticator-seed", "active"),
    ("mfa-runtime", "Decrypt", "authenticator-seed", "decrypt-only"),
]
EXPECTED_MAINTENANCE = [
    ("maintenance", "ReEncryptFrom", "business-field", "active"),
    ("maintenance", "ReEncryptFrom", "business-field", "decrypt-only"),
    ("maintenance", "ReEncryptTo", "business-field", "active"),
    ("maintenance", "ReEncryptFrom", "authenticator-seed", "active"),
    ("maintenance", "ReEncryptFrom", "authenticator-seed", "decrypt-only"),
    ("maintenance", "ReEncryptTo", "authenticator-seed", "active"),
]


def expected_administration():
    expected = []
    for operation in ADMINISTRATION_OPERATIONS:
        for key_purpose in PURPOSES:
            for key_state in STATES:
                expected.append(
                    ("key-administration", operation, key_purpose, key_state)
                )
    return expected


@pytest.mark.parametrize("capability", CAPABILITIES)
def test_permission_matrix(capability):
    registry = make_registry()
    policy = privileged.PrivilegedKeyPolicy(
        registry=registry, reencrypt_approved_entries=registry.entries
    )
    privileged_expected = EXPECTED_MAINTENANCE + expected_administration()
    mismatches = []

    for operation in OPERATIONS:
        for key_purpose in PURPOSES:
            for key_state in STATES:
                entry = find_entry(registry, key_purpose, key_state)
                combination = (capability, operation, key_purpose, key_state)
                runtime_result = kr.is_runtime_operation_allowed(
                    registry=registry,
                    capability=capability,
                    operation=operation,
                    entry=entry,
                )
                privileged_result = policy.is_operation_allowed(
                    capability=capability, operation=operation, entry=entry
                )
                if runtime_result is not (combination in EXPECTED_RUNTIME):
                    mismatches.append(("runtime", combination))
                if privileged_result is not (combination in privileged_expected):
                    mismatches.append(("privileged", combination))

    assert mismatches == []


def test_maintenance_is_denied_without_explicit_approval():
    registry = make_registry()
    approved = find_entry(registry, BUSINESS, "active")
    policy = privileged.PrivilegedKeyPolicy(
        registry=registry, reencrypt_approved_entries=[approved]
    )

    for entry in registry.entries:
        for operation in ["ReEncryptFrom", "ReEncryptTo"]:
            result = policy.is_operation_allowed(
                capability="maintenance", operation=operation, entry=entry
            )
            assert result is (entry is approved)


@pytest.mark.parametrize("environment", ["test", "production"])
def test_entry_of_another_registry_is_always_denied(environment):
    registry = make_registry(environment=environment)
    policy = privileged.PrivilegedKeyPolicy(
        registry=registry, reencrypt_approved_entries=registry.entries
    )
    foreign_entry = make_entry()

    assert (
        kr.is_runtime_operation_allowed(
            registry=registry,
            capability="business-runtime",
            operation="Decrypt",
            entry=foreign_entry,
        )
        is False
    )
    for capability in ["maintenance", "key-administration"]:
        for operation in ["ReEncryptFrom", "DescribeKey"]:
            result = policy.is_operation_allowed(
                capability=capability, operation=operation, entry=foreign_entry
            )
            assert result is False


@pytest.mark.parametrize(
    ("capability", "operation"),
    [
        (None, "Decrypt"),
        ("business-runtime", None),
        (TextSubclass("business-runtime"), "Decrypt"),
        ("business-runtime", TextSubclass("Decrypt")),
    ],
)
def test_policy_rejects_names_that_are_not_text(capability, operation):
    registry = make_registry()
    policy = privileged.PrivilegedKeyPolicy(
        registry=registry, reencrypt_approved_entries=[]
    )
    entry = registry.entries[0]

    with pytest.raises(TypeError):
        kr.is_runtime_operation_allowed(
            registry=registry,
            capability=capability,
            operation=operation,
            entry=entry,
        )
    with pytest.raises(TypeError):
        policy.is_operation_allowed(
            capability=capability, operation=operation, entry=entry
        )


@pytest.mark.parametrize(
    ("approved", "error_type"),
    [
        (None, TypeError),
        (set(), TypeError),
        ([None], TypeError),
        ([make_entry()], ValueError),
    ],
    ids=["none", "set", "not-an-entry", "unregistered"],
)
def test_policy_rejects_invalid_approvals(approved, error_type):
    registry = make_registry()

    with pytest.raises(error_type):
        privileged.PrivilegedKeyPolicy(
            registry=registry, reencrypt_approved_entries=approved
        )


def test_policy_rejects_duplicate_approval():
    registry = make_registry()
    entry = registry.entries[0]

    with pytest.raises(ValueError, match="duplicate approved entry"):
        privileged.PrivilegedKeyPolicy(
            registry=registry, reencrypt_approved_entries=[entry, entry]
        )


def test_runtime_policy_data_cannot_be_changed():
    with pytest.raises(AttributeError):
        kr.RUNTIME_GRANTS.add(("reseal", "Decrypt", BUSINESS))
    with pytest.raises(TypeError):
        kr.RUNTIME_OPERATION_STATES["Decrypt"] = frozenset({"destroyed"})


# Runtime and maintenance capabilities are separate


def test_runtime_module_exposes_no_privileged_capability():
    forbidden_texts = [
        "maintenance",
        "reseal",
        "key-administration",
        "ReEncryptFrom",
        "ReEncryptTo",
        "PutKeyPolicy",
        "ScheduleKeyDeletion",
    ]
    values = list(vars(kr).values())

    for forbidden in forbidden_texts:
        assert forbidden not in values
    assert not hasattr(kr, "PrivilegedKeyPolicy")
    for capability, operation, key_purpose in kr.RUNTIME_GRANTS:
        assert capability in ["business-runtime", "mfa-runtime"]
        assert operation in ["GenerateDataKey", "Decrypt"]


PROBE = """
import json
import sys

import carelog.security.key_registry

loaded = []
for name in sys.modules:
    if name.startswith("carelog.security.key_maintenance"):
        loaded.append(name)
    if name.startswith("carelog.security.dev_"):
        loaded.append(name)
print(json.dumps(loaded))
"""


def test_fresh_import_of_the_registry_loads_no_privileged_module():
    completed = subprocess.run(
        [sys.executable, "-B", "-c", PROBE],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout) == []
