"""Tests for the development key providers (SEC-07).

The tests cover carelog.security.dev_keyring, dev_key_provider and
dev_key_maintenance. The development providers are for development and tests
only. The tests use synthetic keys and check the keyring lifecycle, wrap
integrity, scope and purpose binding, the environment gate and structure. They
do not use the database or the network. The structure tests only read the
project source files.
"""

import ast
import dataclasses
import threading
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from carelog.security import aead
from carelog.security import dev_keyring as dkr
from carelog.security import key_maintenance as maint
from carelog.security import key_management as km
from carelog.security.dev_key_maintenance import DevMaintenanceKeyProvider
from carelog.security.dev_key_provider import DevKeyProvider
from carelog.security.dev_keyring import DevKey
from carelog.security.dev_keyring import DevKeyring
from carelog.security.dev_keyring import generate_dev_key
from carelog.security.errors import EncryptedDataError
from carelog.security.errors import KeyUnavailableError

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PACKAGE_ROOT = PROJECT_ROOT / "carelog"
SECURITY_ROOT = PACKAGE_ROOT / "security"

PURPOSE = km.KEY_PURPOSE_BUSINESS_FIELD
OTHER_PURPOSE = km.KEY_PURPOSE_AUTHENTICATOR_SEED
KEK_ID = "biz-kek"
AUTH_KEK_ID = "auth-kek"
KEY_ONE = bytes(range(1, 33))
KEY_TWO = bytes(range(33, 65))
AUTH_KEY = bytes(range(97, 129))
SCOPE_ID = bytes(range(1, 17))
OTHER_SCOPE_ID = bytes(range(17, 33))
PIPE_SCOPE_ID = b"|a|" + bytes(range(65, 78))
CONTEXT = km.KeyContext(scope_id=SCOPE_ID, key_purpose=PURPOSE)

REJECTED_MESSAGE = "wrapped key data was rejected"
UNAVAILABLE_MESSAGE = "key is not available"
ENVIRONMENT_MESSAGE = "development key provider is not allowed here"
DEV_PROVIDER_ID = "dev-in-memory"

THREAD_COUNT = 16
ROUNDS_PER_THREAD = 25


class SubclassDevKey(DevKey):
    pass


class SubclassDevKeyring(DevKeyring):
    pass


def make_context(*, scope_id=SCOPE_ID, key_purpose=PURPOSE):
    return km.KeyContext(scope_id=scope_id, key_purpose=key_purpose)


def dev_key(
    kek_version,
    key_bytes=KEY_ONE,
    key_state="active",
    key_purpose=PURPOSE,
    kek_id=KEK_ID,
):
    return DevKey(
        key_purpose=key_purpose,
        kek_id=kek_id,
        kek_version=kek_version,
        key_bytes=key_bytes,
        key_state=key_state,
    )


def make_keyring(*keys):
    return DevKeyring(environment="test", keys=tuple(keys))


def make_provider(*keys):
    return DevKeyProvider(keyring=make_keyring(*keys))


def make_maintenance(*keys):
    return DevMaintenanceKeyProvider(keyring=make_keyring(*keys))


def is_rejected_wrap(provider, wrapped, context=CONTEXT):
    """Return True if unwrapping gives the fixed data error, False otherwise."""
    try:
        km.unwrap_checked_data_key(provider, wrapped, context=context)
    except EncryptedDataError as error:
        assert str(error) == REJECTED_MESSAGE
        return True
    return False


def build_wrap(label, scope_id, *, key_bytes=KEY_ONE, plaintext=KEY_TWO):
    """Build a wrapped key by hand with the given AAD label.

    This shows the exact AAD layout that the development keyring uses, and it
    lets a test give the old label to the same data.
    """
    aad_text = "|".join(
        [
            label,
            DEV_PROVIDER_ID,
            KEK_ID,
            "1",
            PURPOSE,
            scope_id.hex(),
        ]
    )
    nonce = bytes(range(50, 62))
    sealed = AESGCM(key_bytes).encrypt(nonce, plaintext, aad_text.encode("ascii"))
    return km.WrappedDataKey(
        provider_id=DEV_PROVIDER_ID,
        kek_id=KEK_ID,
        kek_version=1,
        wrapped_key=nonce + sealed,
    )


# DevKey and keyring limits


DEV_KEY_BAD_ARGUMENTS = [
    ("short-key", {"key_bytes": KEY_ONE[:31]}, ValueError),
    ("long-key", {"key_bytes": KEY_ONE + b"x"}, ValueError),
    ("bytearray-key", {"key_bytes": bytearray(KEY_ONE)}, TypeError),
    ("unknown-purpose", {"key_purpose": "other"}, ValueError),
    ("bad-kek-id", {"kek_id": "Bad"}, ValueError),
    ("version-zero", {"kek_version": 0}, ValueError),
    ("version-bool", {"kek_version": True}, TypeError),
    ("state-int", {"key_state": 0}, TypeError),
    ("state-none", {"key_state": None}, TypeError),
    ("state-retired", {"key_state": "retired"}, ValueError),
]


def case_items(cases, index):
    """Return one item of every case, for parametrize."""
    items = []
    for case in cases:
        items.append(case[index])
    return items


@pytest.mark.parametrize(
    "case",
    DEV_KEY_BAD_ARGUMENTS,
    ids=case_items(DEV_KEY_BAD_ARGUMENTS, 0),
)
def test_dev_key_rejects_bad_arguments(case):
    overrides = case[1]
    error_type = case[2]
    kwargs = {
        "key_purpose": PURPOSE,
        "kek_id": KEK_ID,
        "kek_version": 1,
        "key_bytes": KEY_ONE,
    }
    kwargs.update(overrides)

    with pytest.raises(error_type):
        DevKey(**kwargs)


def test_dev_key_is_keyword_only_and_defaults_to_active():
    with pytest.raises(TypeError):
        DevKey(PURPOSE, KEK_ID, 1, KEY_ONE)

    key = dev_key(1)

    assert key.key_state == "active"
    assert key.key_purpose == PURPOSE
    assert key.kek_id == KEK_ID
    assert key.kek_version == 1


@pytest.mark.parametrize("environment", ["development", "test"])
def test_allowed_environment_is_stored(environment):
    keyring = DevKeyring(environment=environment, keys=(dev_key(1),))

    assert keyring.environment == environment


@pytest.mark.parametrize(
    "environment",
    ["production", "Development", "TEST", "dev", "development ", "", "staging"],
)
def test_other_environment_names_are_refused(environment):
    with pytest.raises(ValueError) as excinfo:
        DevKeyring(environment=environment, keys=(dev_key(1),))

    assert str(excinfo.value) == ENVIRONMENT_MESSAGE


@pytest.mark.parametrize("environment", [None, b"test", 1])
def test_environment_of_wrong_type_is_refused(environment):
    with pytest.raises(TypeError) as excinfo:
        DevKeyring(environment=environment, keys=(dev_key(1),))

    assert str(excinfo.value) == "environment must be str"


def test_environment_has_no_default():
    with pytest.raises(TypeError):
        DevKeyring(keys=(dev_key(1),))


def test_keyring_is_keyword_only():
    with pytest.raises(TypeError):
        DevKeyring("test", (dev_key(1),))


def test_keyring_keys_must_be_a_tuple_of_dev_keys():
    with pytest.raises(TypeError):
        DevKeyring(environment="test", keys=[dev_key(1)])
    with pytest.raises(TypeError):
        DevKeyring(environment="test", keys=(object(),))
    with pytest.raises(TypeError):
        DevKeyring(environment="test", keys=(SubclassDevKey(
            key_purpose=PURPOSE, kek_id=KEK_ID, kek_version=1, key_bytes=KEY_ONE
        ),))
    with pytest.raises(ValueError):
        DevKeyring(environment="test", keys=())


def test_provider_id_is_fixed_and_cannot_be_given():
    provider = make_provider(dev_key(1))
    maintenance = make_maintenance(dev_key(1))

    assert provider.provider_id == DEV_PROVIDER_ID
    assert maintenance.provider_id == DEV_PROVIDER_ID
    with pytest.raises(TypeError):
        DevKeyProvider(keyring=make_keyring(dev_key(1)), provider_id="x")
    with pytest.raises(TypeError):
        DevMaintenanceKeyProvider(keyring=make_keyring(dev_key(1)), provider_id="x")


def test_runtime_and_maintenance_share_one_keyring_and_environment():
    keyring = make_keyring(dev_key(1))
    runtime = DevKeyProvider(keyring=keyring)
    maintenance = DevMaintenanceKeyProvider(keyring=keyring)

    assert runtime.environment == "test"
    assert maintenance.environment == "test"
    generated = km.create_checked_data_key(runtime, context=CONTEXT)
    rewrapped = maint.rewrap_checked_data_key(maintenance, generated.wrapped, context=CONTEXT)
    assert km.unwrap_checked_data_key(runtime, rewrapped, context=CONTEXT) == (
        generated.plaintext_key
    )


@pytest.mark.parametrize("keyring", [None, object(), (dev_key(1),)], ids=["none", "object", "tuple"])
def test_providers_require_a_dev_keyring(keyring):
    with pytest.raises(TypeError) as runtime_excinfo:
        DevKeyProvider(keyring=keyring)
    with pytest.raises(TypeError) as maintenance_excinfo:
        DevMaintenanceKeyProvider(keyring=keyring)

    assert str(runtime_excinfo.value) == "keyring must be DevKeyring"
    assert str(maintenance_excinfo.value) == "keyring must be DevKeyring"


def test_keyring_subclass_is_refused_by_providers():
    subclass_keyring = SubclassDevKeyring(environment="test", keys=(dev_key(1),))

    with pytest.raises(TypeError):
        DevKeyProvider(keyring=subclass_keyring)
    with pytest.raises(TypeError):
        DevMaintenanceKeyProvider(keyring=subclass_keyring)


# Lifecycle: rotation, retirement and removal


def test_create_uses_the_highest_active_version():
    provider = make_provider(dev_key(1, KEY_ONE, key_state="decrypt-only"), dev_key(2, KEY_TWO))

    generated = km.create_checked_data_key(provider, context=CONTEXT)

    assert generated.wrapped.kek_version == 2
    assert (
        km.unwrap_checked_data_key(provider, generated.wrapped, context=CONTEXT)
        == generated.plaintext_key
    )


def test_old_version_still_unwraps_and_rewrap_moves_to_active_version():
    old_provider = make_provider(dev_key(1, KEY_ONE))
    generated = km.create_checked_data_key(old_provider, context=CONTEXT)
    rotated_keys = (dev_key(1, KEY_ONE, key_state="decrypt-only"), dev_key(2, KEY_TWO))
    rotated = make_provider(*rotated_keys)
    rotated_maintenance = make_maintenance(*rotated_keys)

    old_data_key = km.unwrap_checked_data_key(rotated, generated.wrapped, context=CONTEXT)
    moved = maint.rewrap_checked_data_key(rotated_maintenance, generated.wrapped, context=CONTEXT)
    moved_again = maint.rewrap_checked_data_key(rotated_maintenance, moved, context=CONTEXT)

    assert old_data_key == generated.plaintext_key
    assert moved.kek_version == 2
    assert moved_again.kek_version == 2
    assert (
        km.unwrap_checked_data_key(rotated, moved, context=CONTEXT)
        == generated.plaintext_key
    )


def test_retired_old_version_fails_closed():
    old_provider = make_provider(dev_key(1, KEY_ONE))
    generated = km.create_checked_data_key(old_provider, context=CONTEXT)
    keys = (dev_key(1, KEY_ONE, key_state="disabled"), dev_key(2, KEY_TWO))
    provider = make_provider(*keys)
    maintenance = make_maintenance(*keys)

    with pytest.raises(KeyUnavailableError) as unwrap_excinfo:
        km.unwrap_checked_data_key(provider, generated.wrapped, context=CONTEXT)
    with pytest.raises(KeyUnavailableError) as rewrap_excinfo:
        maint.rewrap_checked_data_key(maintenance, generated.wrapped, context=CONTEXT)

    assert str(unwrap_excinfo.value) == UNAVAILABLE_MESSAGE
    assert str(rewrap_excinfo.value) == UNAVAILABLE_MESSAGE
    fresh = km.create_checked_data_key(provider, context=CONTEXT)
    assert fresh.wrapped.kek_version == 2


def test_retired_highest_version_has_no_fallback_for_create_or_rewrap():
    old_provider = make_provider(dev_key(1, KEY_ONE))
    old_wrapped = km.create_checked_data_key(old_provider, context=CONTEXT).wrapped
    new_provider = make_provider(dev_key(2, KEY_TWO))
    new_wrapped = km.create_checked_data_key(new_provider, context=CONTEXT).wrapped
    keys = (
        dev_key(1, KEY_ONE, key_state="decrypt-only"),
        dev_key(2, KEY_TWO, key_state="disabled"),
    )
    provider = make_provider(*keys)
    maintenance = make_maintenance(*keys)

    with pytest.raises(KeyUnavailableError) as create_excinfo:
        km.create_checked_data_key(provider, context=CONTEXT)
    with pytest.raises(KeyUnavailableError) as rewrap_excinfo:
        maint.rewrap_checked_data_key(maintenance, old_wrapped, context=CONTEXT)
    with pytest.raises(KeyUnavailableError) as unwrap_excinfo:
        km.unwrap_checked_data_key(provider, new_wrapped, context=CONTEXT)

    assert str(create_excinfo.value) == UNAVAILABLE_MESSAGE
    assert str(rewrap_excinfo.value) == UNAVAILABLE_MESSAGE
    assert str(unwrap_excinfo.value) == UNAVAILABLE_MESSAGE


def test_removed_version_is_unavailable_for_unwrap_and_rewrap():
    wrapped = km.create_checked_data_key(
        make_provider(dev_key(1, KEY_ONE, key_state="decrypt-only"), dev_key(2, KEY_TWO)),
        context=CONTEXT,
    ).wrapped
    provider = make_provider(dev_key(1, KEY_ONE))
    maintenance = make_maintenance(dev_key(1, KEY_ONE))

    with pytest.raises(KeyUnavailableError) as unwrap_excinfo:
        km.unwrap_checked_data_key(provider, wrapped, context=CONTEXT)
    with pytest.raises(KeyUnavailableError) as rewrap_excinfo:
        maint.rewrap_checked_data_key(maintenance, wrapped, context=CONTEXT)

    assert str(unwrap_excinfo.value) == UNAVAILABLE_MESSAGE
    assert str(rewrap_excinfo.value) == UNAVAILABLE_MESSAGE


def test_purpose_without_any_key_cannot_create():
    provider = make_provider(dev_key(1, KEY_ONE, key_purpose=PURPOSE))

    with pytest.raises(KeyUnavailableError) as excinfo:
        km.create_checked_data_key(provider, context=make_context(key_purpose=OTHER_PURPOSE))

    assert str(excinfo.value) == UNAVAILABLE_MESSAGE


def test_each_purpose_uses_only_its_own_key():
    provider = make_provider(
        dev_key(1, KEY_ONE, key_purpose=PURPOSE, kek_id=KEK_ID),
        dev_key(1, AUTH_KEY, key_purpose=OTHER_PURPOSE, kek_id=AUTH_KEK_ID),
    )
    other_context = make_context(key_purpose=OTHER_PURPOSE)

    business = km.create_checked_data_key(provider, context=CONTEXT)
    seed = km.create_checked_data_key(provider, context=other_context)

    assert business.wrapped.kek_id == KEK_ID
    assert seed.wrapped.kek_id == AUTH_KEK_ID
    with pytest.raises(EncryptedDataError) as excinfo:
        km.unwrap_checked_data_key(provider, business.wrapped, context=other_context)
    assert str(excinfo.value) == REJECTED_MESSAGE


def test_keyring_keeps_several_versions_of_one_key():
    keyring = make_keyring(dev_key(1, KEY_ONE, key_state="decrypt-only"), dev_key(2, KEY_TWO))

    assert len(keyring.keys) == 2
    assert keyring.keys[0].kek_version == 1
    assert keyring.keys[1].kek_version == 2


KEYRING_CONFLICTS = [
    (
        "duplicate-version",
        (
            dev_key(1, KEY_ONE),
            dev_key(1, KEY_TWO, key_state="decrypt-only"),
        ),
    ),
    (
        "reused-key-bytes",
        (
            dev_key(1, KEY_ONE, key_state="decrypt-only"),
            dev_key(2, KEY_ONE),
        ),
    ),
    (
        "reused-bytes-other-purpose",
        (
            dev_key(1, KEY_ONE),
            dev_key(1, KEY_ONE, kek_id=AUTH_KEK_ID, key_purpose=OTHER_PURPOSE),
        ),
    ),
    (
        "same-id-other-purpose",
        (dev_key(1, KEY_ONE), dev_key(1, KEY_TWO, key_purpose=OTHER_PURPOSE)),
    ),
    (
        "two-active-kek-ids",
        (dev_key(1, KEY_ONE), dev_key(1, KEY_TWO, kek_id=AUTH_KEK_ID)),
    ),
]


@pytest.mark.parametrize(
    "keys",
    case_items(KEYRING_CONFLICTS, 1),
    ids=case_items(KEYRING_CONFLICTS, 0),
)
def test_conflicting_keyring_is_refused(keys):
    with pytest.raises(ValueError) as excinfo:
        DevKeyring(environment="test", keys=keys)

    assert str(excinfo.value) == "invalid development keys"


def test_two_kek_ids_with_one_decrypt_only_key_are_accepted():
    keyring = make_keyring(
        dev_key(1, KEY_ONE, key_state="decrypt-only"),
        dev_key(1, KEY_TWO, kek_id=AUTH_KEK_ID),
    )

    assert len(keyring.keys) == 2
    assert keyring.find_active_key(PURPOSE).kek_id == AUTH_KEK_ID


# Scope and purpose binding


def test_wrong_scope_prevents_unwrap_and_dev_rewrap():
    provider = make_provider(dev_key(1, KEY_ONE))
    maintenance = make_maintenance(dev_key(1, KEY_ONE))
    generated = km.create_checked_data_key(provider, context=CONTEXT)
    other_scope = make_context(scope_id=OTHER_SCOPE_ID)

    with pytest.raises(EncryptedDataError) as unwrap_excinfo:
        km.unwrap_checked_data_key(provider, generated.wrapped, context=other_scope)
    with pytest.raises(EncryptedDataError) as rewrap_excinfo:
        maint.rewrap_checked_data_key(maintenance, generated.wrapped, context=other_scope)

    assert str(unwrap_excinfo.value) == REJECTED_MESSAGE
    assert str(rewrap_excinfo.value) == REJECTED_MESSAGE


def test_wrong_purpose_prevents_unwrap_and_dev_rewrap():
    provider = make_provider(dev_key(1, KEY_ONE))
    maintenance = make_maintenance(dev_key(1, KEY_ONE))
    generated = km.create_checked_data_key(provider, context=CONTEXT)
    other_purpose = make_context(key_purpose=OTHER_PURPOSE)

    with pytest.raises(EncryptedDataError) as unwrap_excinfo:
        km.unwrap_checked_data_key(provider, generated.wrapped, context=other_purpose)
    with pytest.raises(EncryptedDataError) as rewrap_excinfo:
        maint.rewrap_checked_data_key(maintenance, generated.wrapped, context=other_purpose)

    assert str(unwrap_excinfo.value) == REJECTED_MESSAGE
    assert str(rewrap_excinfo.value) == REJECTED_MESSAGE


def test_scope_containing_the_pipe_byte_works():
    provider = make_provider(dev_key(1, KEY_ONE))
    maintenance = make_maintenance(dev_key(1, KEY_ONE))
    pipe_context = make_context(scope_id=PIPE_SCOPE_ID)

    generated = km.create_checked_data_key(provider, context=pipe_context)
    rewrapped = maint.rewrap_checked_data_key(maintenance, generated.wrapped, context=pipe_context)

    assert km.unwrap_checked_data_key(provider, rewrapped, context=pipe_context) == (
        generated.plaintext_key
    )
    assert is_rejected_wrap(provider, generated.wrapped, context=CONTEXT)


def test_pipe_scopes_that_differ_in_one_byte_are_not_mixed():
    provider = make_provider(dev_key(1, KEY_ONE))
    pipe_context = make_context(scope_id=PIPE_SCOPE_ID)
    generated = km.create_checked_data_key(provider, context=pipe_context)
    # Only the last byte differs, from "M" to the pipe byte.
    changed_scope = PIPE_SCOPE_ID[:-1] + b"|"

    assert is_rejected_wrap(provider, generated.wrapped, context=make_context(scope_id=changed_scope))


def test_every_bit_of_the_scope_matters():
    provider = make_provider(dev_key(1, KEY_ONE))
    generated = km.create_checked_data_key(provider, context=CONTEXT)
    accepted = []

    for index in range(len(SCOPE_ID)):
        for bit in range(8):
            changed = bytearray(SCOPE_ID)
            changed[index] ^= 1 << bit
            context = make_context(scope_id=bytes(changed))
            if not is_rejected_wrap(provider, generated.wrapped, context=context):
                accepted.append((index, bit))

    assert accepted == []


def test_wrap_label_is_the_v2_label():
    assert dkr.WRAP_AAD_LABEL == "carelog-dev-key-wrap-v2"


def test_wrap_built_with_the_v2_label_is_accepted():
    provider = make_provider(dev_key(1, KEY_ONE))
    wrapped = build_wrap("carelog-dev-key-wrap-v2", SCOPE_ID)

    assert km.unwrap_checked_data_key(provider, wrapped, context=CONTEXT) == KEY_TWO


def test_wrap_labelled_with_v1_is_rejected():
    provider = make_provider(dev_key(1, KEY_ONE))
    wrapped = build_wrap("carelog-dev-key-wrap-v1", SCOPE_ID)

    assert is_rejected_wrap(provider, wrapped, context=CONTEXT)


def test_v2_wrap_of_another_scope_is_rejected():
    provider = make_provider(dev_key(1, KEY_ONE))
    wrapped = build_wrap("carelog-dev-key-wrap-v2", OTHER_SCOPE_ID)

    assert is_rejected_wrap(provider, wrapped, context=CONTEXT)


# Wrap integrity


def wrap_once():
    provider = make_provider(dev_key(1, KEY_ONE))
    generated = km.create_checked_data_key(provider, context=CONTEXT)
    return provider, generated


def test_every_bit_flip_of_the_wrapped_key_is_rejected():
    provider, generated = wrap_once()
    wrapped_key = generated.wrapped.wrapped_key
    accepted = []

    for index in range(len(wrapped_key)):
        for bit in range(8):
            changed = bytearray(wrapped_key)
            changed[index] ^= 1 << bit
            wrapped = dataclasses.replace(generated.wrapped, wrapped_key=bytes(changed))
            if not is_rejected_wrap(provider, wrapped):
                accepted.append((index, bit))

    assert len(wrapped_key) == dkr.WRAPPED_KEY_BYTE_LENGTH
    assert accepted == []


def test_every_truncation_of_the_wrapped_key_is_rejected():
    provider, generated = wrap_once()
    wrapped_key = generated.wrapped.wrapped_key
    accepted = []

    for length in range(1, len(wrapped_key)):
        wrapped = dataclasses.replace(generated.wrapped, wrapped_key=wrapped_key[:length])
        if not is_rejected_wrap(provider, wrapped):
            accepted.append(length)

    assert accepted == []


def test_every_extension_of_the_wrapped_key_is_rejected():
    provider, generated = wrap_once()
    wrapped_key = generated.wrapped.wrapped_key
    accepted = []

    for extra in range(1, 41):
        extended = wrapped_key + bytes(extra)
        wrapped = dataclasses.replace(generated.wrapped, wrapped_key=extended)
        if not is_rejected_wrap(provider, wrapped):
            accepted.append(extra)
    doubled = dataclasses.replace(generated.wrapped, wrapped_key=wrapped_key * 2)
    if not is_rejected_wrap(provider, doubled):
        accepted.append("doubled")

    assert accepted == []


def test_changed_key_version_is_rejected_when_the_version_exists():
    provider = make_provider(dev_key(1, KEY_ONE, key_state="decrypt-only"), dev_key(2, KEY_TWO))
    generated = km.create_checked_data_key(
        make_provider(dev_key(1, KEY_ONE)), context=CONTEXT
    )
    changed = dataclasses.replace(generated.wrapped, kek_version=2)

    assert is_rejected_wrap(provider, changed)


def test_changed_key_version_or_kek_id_that_is_missing_is_unavailable():
    provider = make_provider(dev_key(1, KEY_ONE))
    generated = km.create_checked_data_key(provider, context=CONTEXT)
    missing_version = dataclasses.replace(generated.wrapped, kek_version=3)
    missing_kek = dataclasses.replace(generated.wrapped, kek_id="other-kek")

    with pytest.raises(KeyUnavailableError) as version_excinfo:
        km.unwrap_checked_data_key(provider, missing_version, context=CONTEXT)
    with pytest.raises(KeyUnavailableError) as kek_excinfo:
        km.unwrap_checked_data_key(provider, missing_kek, context=CONTEXT)

    assert str(version_excinfo.value) == UNAVAILABLE_MESSAGE
    assert str(kek_excinfo.value) == UNAVAILABLE_MESSAGE


def test_changed_purpose_or_provider_id_is_rejected():
    provider, generated = wrap_once()
    other_provider_id = dataclasses.replace(generated.wrapped, provider_id="other-vault")

    with pytest.raises(EncryptedDataError) as purpose_excinfo:
        km.unwrap_checked_data_key(
            provider, generated.wrapped, context=make_context(key_purpose=OTHER_PURPOSE)
        )
    with pytest.raises(EncryptedDataError) as provider_excinfo:
        km.unwrap_checked_data_key(provider, other_provider_id, context=CONTEXT)

    assert str(purpose_excinfo.value) == REJECTED_MESSAGE
    assert str(provider_excinfo.value) == REJECTED_MESSAGE


def test_same_keys_interoperate_between_provider_instances():
    key = dev_key(1, KEY_ONE)
    writer = make_provider(key)
    reader = make_provider(key)

    generated = km.create_checked_data_key(writer, context=CONTEXT)

    assert (
        km.unwrap_checked_data_key(reader, generated.wrapped, context=CONTEXT)
        == generated.plaintext_key
    )


def test_different_random_keys_do_not_interoperate():
    first = generate_dev_key(key_purpose=PURPOSE, kek_id=KEK_ID, kek_version=1)
    second = generate_dev_key(key_purpose=PURPOSE, kek_id=KEK_ID, kek_version=1)
    writer = make_provider(first)
    reader = make_provider(second)

    generated = km.create_checked_data_key(writer, context=CONTEXT)

    assert first.key_bytes != second.key_bytes
    assert is_rejected_wrap(reader, generated.wrapped)


def test_every_wrap_uses_a_fresh_nonce():
    keys = (dev_key(1, KEY_ONE),)
    provider = make_provider(*keys)
    maintenance = make_maintenance(*keys)
    generated = km.create_checked_data_key(provider, context=CONTEXT)
    wrapped_keys = set()
    nonces = set()
    current = generated.wrapped

    for _ in range(50):
        current = maint.rewrap_checked_data_key(maintenance, current, context=CONTEXT)
        wrapped_keys.add(current.wrapped_key)
        nonces.add(current.wrapped_key[: aead.NONCE_BYTE_LENGTH])
        assert len(current.wrapped_key) == dkr.WRAPPED_KEY_BYTE_LENGTH

    assert len(wrapped_keys) == 50
    assert len(nonces) == 50


# Concurrency


def test_one_provider_pair_serves_many_threads():
    keys = (dev_key(1, KEY_ONE, key_state="decrypt-only"), dev_key(2, KEY_TWO))
    provider = make_provider(*keys)
    maintenance = make_maintenance(*keys)
    failures = []
    failures_lock = threading.Lock()
    start = threading.Barrier(THREAD_COUNT)

    def worker():
        start.wait()
        for _ in range(ROUNDS_PER_THREAD):
            try:
                generated = km.create_checked_data_key(provider, context=CONTEXT)
                data_key = km.unwrap_checked_data_key(
                    provider, generated.wrapped, context=CONTEXT
                )
                rewrapped = maint.rewrap_checked_data_key(
                    maintenance, generated.wrapped, context=CONTEXT
                )
                again = km.unwrap_checked_data_key(provider, rewrapped, context=CONTEXT)
                if data_key != generated.plaintext_key or again != generated.plaintext_key:
                    with failures_lock:
                        failures.append("mismatch")
            except Exception as error:
                with failures_lock:
                    failures.append(type(error).__name__)

    threads = []
    for _ in range(THREAD_COUNT):
        threads.append(threading.Thread(target=worker))
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)
    for thread in threads:
        assert not thread.is_alive()

    assert failures == []


# Guarded attributes: no setting, deleting or adding after construction


GUARDED_ATTRIBUTES = [
    ("generated", "_plaintext_key"),
    ("generated", "_wrapped"),
    ("generated", "plaintext_key"),
    ("generated", "wrapped"),
    ("dev-key", "_key_purpose"),
    ("dev-key", "_kek_id"),
    ("dev-key", "_kek_version"),
    ("dev-key", "_key_bytes"),
    ("dev-key", "_key_state"),
    ("dev-key", "key_purpose"),
    ("dev-key", "kek_id"),
    ("dev-key", "kek_version"),
    ("dev-key", "key_bytes"),
    ("dev-key", "key_state"),
    ("keyring", "_environment"),
    ("keyring", "_keys"),
    ("keyring", "environment"),
    ("keyring", "keys"),
    ("dev-provider", "_keyring"),
    ("dev-provider", "provider_id"),
    ("dev-provider", "environment"),
    ("dev-maintenance", "_keyring"),
    ("dev-maintenance", "provider_id"),
    ("dev-maintenance", "environment"),
]
GUARD_CHANGED = object()
GUARDED_KINDS = ["generated", "dev-key", "keyring", "dev-provider", "dev-maintenance"]


def guard_key():
    return DevKey(
        key_purpose=PURPOSE,
        kek_id=KEK_ID,
        kek_version=1,
        key_bytes=bytes(range(1, 33)),
    )


def guarded_object(kind):
    if kind == "generated":
        wrapped = km.WrappedDataKey(
            provider_id=DEV_PROVIDER_ID,
            kek_id="guard-kek",
            kek_version=1,
            wrapped_key=b"guard-wrapped",
        )
        return km.GeneratedDataKey(plaintext_key=bytes(range(1, 33)), wrapped=wrapped)
    if kind == "dev-key":
        return guard_key()
    keyring = DevKeyring(environment="test", keys=(guard_key(),))
    if kind == "keyring":
        return keyring
    if kind == "dev-provider":
        return DevKeyProvider(keyring=keyring)
    if kind == "dev-maintenance":
        return DevMaintenanceKeyProvider(keyring=keyring)
    raise AssertionError("unknown guarded object")


def guard_ids():
    names = []
    for case in GUARDED_ATTRIBUTES:
        names.append(case[0] + "-" + case[1])
    return names


@pytest.mark.parametrize(("kind", "name"), GUARDED_ATTRIBUTES, ids=guard_ids())
def test_setting_an_attribute_is_refused_and_value_is_kept(kind, name):
    obj = guarded_object(kind)
    before = getattr(obj, name)

    with pytest.raises(AttributeError):
        setattr(obj, name, GUARD_CHANGED)

    assert getattr(obj, name) is before


@pytest.mark.parametrize(("kind", "name"), GUARDED_ATTRIBUTES, ids=guard_ids())
def test_deleting_an_attribute_is_refused_and_value_is_kept(kind, name):
    obj = guarded_object(kind)
    before = getattr(obj, name)

    with pytest.raises(AttributeError):
        delattr(obj, name)

    assert getattr(obj, name) is before


@pytest.mark.parametrize("kind", GUARDED_KINDS)
def test_adding_a_new_attribute_is_refused(kind):
    obj = guarded_object(kind)

    with pytest.raises(AttributeError):
        setattr(obj, "extra_field", GUARD_CHANGED)

    assert hasattr(obj, "extra_field") is False


# Structure: import scans and forbidden dependencies


FORBIDDEN_IMPORT_PREFIXES = [
    "os",
    "pathlib",
    "io",
    "shutil",
    "tempfile",
    "subprocess",
    "socket",
    "urllib",
    "http",
    "sqlite3",
    "importlib",
    "fastapi",
    "starlette",
    "psycopg",
    "sqlalchemy",
    "carelog.api",
    "carelog.services",
    "carelog.database",
]
FORBIDDEN_CALLS = ["open", "__import__", "eval", "exec"]
FORBIDDEN_ATTRIBUTES = ["environ", "getenv"]


def parse_module(path):
    return ast.parse(path.read_text(encoding="utf-8"))


def resolved_module(node, package_parts):
    """Return the absolute module name of an ImportFrom node, or None."""
    parts = []
    if node.level > 0:
        # Each dot above the first one goes up one package level.
        parts = package_parts[: len(package_parts) - node.level + 1]
    if node.module is not None:
        parts = parts + node.module.split(".")
    if len(parts) == 0:
        return None
    return ".".join(parts)


def imported_names(tree, package_parts):
    """Return the absolute module names that a tree imports, in the common forms."""
    names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.append(alias.name)
        if isinstance(node, ast.ImportFrom):
            module = resolved_module(node, package_parts)
            if module is not None:
                names.append(module)
                for alias in node.names:
                    names.append(module + "." + alias.name)
    return names


def is_forbidden_name(name):
    for prefix in FORBIDDEN_IMPORT_PREFIXES:
        if name == prefix or name.startswith(prefix + "."):
            return True
    return False


def io_and_environment_uses(tree):
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in FORBIDDEN_CALLS:
                found.append(node.func.id)
        if isinstance(node, ast.Attribute):
            if node.attr in FORBIDDEN_ATTRIBUTES:
                found.append(node.attr)
    return found


def test_import_scan_recognises_each_forbidden_form():
    source = (
        "import os\n"
        "from carelog.services import x\n"
        "import psycopg.rows\n"
        "from . import dev_key_provider\n"
        "from .dev_key_provider import DevKeyProvider\n"
        "from ..services import y\n"
    )
    names = imported_names(ast.parse(source), ["carelog", "security"])

    assert is_forbidden_name("os")
    assert is_forbidden_name("os.environ")
    assert is_forbidden_name("carelog.services")
    assert is_forbidden_name("psycopg.rows")
    assert is_forbidden_name("secrets") is False
    assert "carelog.services.x" in names
    assert "carelog.security.dev_key_provider" in names
    assert "carelog.security.dev_key_provider.DevKeyProvider" in names
    assert "carelog.services.y" in names


def test_import_scan_finds_environment_and_file_access():
    tree = ast.parse("value = open('x').read()\nkey = os.environ['K']\n")

    assert sorted(io_and_environment_uses(tree)) == ["environ", "open"]


@pytest.mark.parametrize(
    "path",
    [
        SECURITY_ROOT / "key_management.py",
        SECURITY_ROOT / "key_maintenance.py",
        SECURITY_ROOT / "dev_keyring.py",
        SECURITY_ROOT / "dev_key_provider.py",
        SECURITY_ROOT / "dev_key_maintenance.py",
        SECURITY_ROOT / "key_registry.py",
        SECURITY_ROOT / "key_maintenance_policy.py",
        SECURITY_ROOT / "envelope.py",
        SECURITY_ROOT / "kms_key_provider.py",
        SECURITY_ROOT / "key_lifecycle.py",
        SECURITY_ROOT / "envelope_verifier.py",
        SECURITY_ROOT / "key_rotation.py",
        SECURITY_ROOT / "envelope_reseal.py",
        SECURITY_ROOT / "key_retirement.py",
    ],
    ids=[
        "key-management",
        "key-maintenance",
        "dev-keyring",
        "dev-key-provider",
        "dev-key-maintenance",
        "key-registry",
        "key-maintenance-policy",
        "envelope",
        "kms-key-provider",
        "key-lifecycle",
        "envelope-verifier",
        "key-rotation",
        "envelope-reseal",
        "key-retirement",
    ],
)
def test_key_management_modules_have_no_io_or_application_dependencies(path):
    tree = parse_module(path)
    package_parts = list(path.relative_to(PROJECT_ROOT).parent.parts)
    violations = []

    for name in imported_names(tree, package_parts):
        if is_forbidden_name(name):
            violations.append(name)
    for found in io_and_environment_uses(tree):
        violations.append(found)

    assert violations == []
