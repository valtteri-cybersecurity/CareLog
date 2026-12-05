"""Tests for the development key provider (SEC-07), carelog.security.dev_key_provider.

The development provider is for development and tests only. The tests use
synthetic keys and check its lifecycle, wrap integrity, environment gate and
structure. They do not use the database or the network. The structure tests
only read the project source files.
"""

import ast
import dataclasses
import threading
from pathlib import Path

import pytest

from carelog.security import dev_key_provider as dkp
from carelog.security import key_management as km
from carelog.security.dev_key_provider import DevKey
from carelog.security.dev_key_provider import DevKeyProvider
from carelog.security.dev_key_provider import generate_dev_key
from carelog.security.errors import EncryptedDataError
from carelog.security.errors import KeyUnavailableError

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PACKAGE_ROOT = PROJECT_ROOT / "carelog"
SECURITY_ROOT = PACKAGE_ROOT / "security"
DEV_MODULE = "carelog.security.dev_key_provider"
DEV_PATH = SECURITY_ROOT / "dev_key_provider.py"

PURPOSE = km.KEY_PURPOSE_BUSINESS_FIELD
OTHER_PURPOSE = km.KEY_PURPOSE_AUTHENTICATOR_SEED
KEK_ID = "biz-kek"
AUTH_KEK_ID = "auth-kek"
KEY_ONE = bytes(range(1, 33))
KEY_TWO = bytes(range(33, 65))
AUTH_KEY = bytes(range(97, 129))

REJECTED_MESSAGE = "wrapped key data was rejected"
UNAVAILABLE_MESSAGE = "key is not available"
ENVIRONMENT_MESSAGE = "development key provider is not allowed here"

THREAD_COUNT = 16
ROUNDS_PER_THREAD = 25


class SubclassDevKey(DevKey):
    pass


def dev_key(
    kek_version,
    key_bytes=KEY_ONE,
    retired=False,
    key_purpose=PURPOSE,
    kek_id=KEK_ID,
):
    return DevKey(
        key_purpose=key_purpose,
        kek_id=kek_id,
        kek_version=kek_version,
        key_bytes=key_bytes,
        retired=retired,
    )


def make_provider(*keys):
    return DevKeyProvider(environment="test", keys=tuple(keys))


def is_rejected_wrap(provider, wrapped):
    """Return True if unwrapping gives the fixed data error, False otherwise."""
    try:
        km.unwrap_checked_data_key(provider, wrapped, key_purpose=PURPOSE)
    except EncryptedDataError as error:
        assert str(error) == REJECTED_MESSAGE
        return True
    return False


# DevKey and provider limits


DEV_KEY_BAD_ARGUMENTS = [
    ("short-key", {"key_bytes": KEY_ONE[:31]}, ValueError),
    ("long-key", {"key_bytes": KEY_ONE + b"x"}, ValueError),
    ("bytearray-key", {"key_bytes": bytearray(KEY_ONE)}, TypeError),
    ("unknown-purpose", {"key_purpose": "other"}, ValueError),
    ("bad-kek-id", {"kek_id": "Bad"}, ValueError),
    ("version-zero", {"kek_version": 0}, ValueError),
    ("version-bool", {"kek_version": True}, TypeError),
    ("retired-int", {"retired": 0}, TypeError),
    ("retired-none", {"retired": None}, TypeError),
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

    assert key.retired is False
    assert key.key_purpose == PURPOSE
    assert key.kek_id == KEK_ID
    assert key.kek_version == 1


def test_provider_id_is_fixed_and_cannot_be_given():
    provider = make_provider(dev_key(1))

    assert provider.provider_id == "dev-in-memory"
    with pytest.raises(TypeError):
        DevKeyProvider(environment="test", keys=(dev_key(1),), provider_id="x")


@pytest.mark.parametrize("environment", ["development", "test"])
def test_allowed_environment_is_stored(environment):
    provider = DevKeyProvider(environment=environment, keys=(dev_key(1),))

    assert provider.environment == environment


@pytest.mark.parametrize(
    "environment",
    ["production", "Development", "TEST", "dev", "development ", "", "staging"],
)
def test_other_environment_names_are_refused(environment):
    with pytest.raises(ValueError) as excinfo:
        DevKeyProvider(environment=environment, keys=(dev_key(1),))

    assert str(excinfo.value) == ENVIRONMENT_MESSAGE


@pytest.mark.parametrize("environment", [None, b"test", 1])
def test_environment_of_wrong_type_is_refused(environment):
    with pytest.raises(TypeError) as excinfo:
        DevKeyProvider(environment=environment, keys=(dev_key(1),))

    assert str(excinfo.value) == "environment must be str"


def test_environment_has_no_default():
    with pytest.raises(TypeError):
        DevKeyProvider(keys=(dev_key(1),))


# Lifecycle: rotation, retirement and removal


def test_create_uses_the_highest_active_version():
    provider = make_provider(dev_key(1, KEY_ONE), dev_key(2, KEY_TWO))

    generated = km.create_checked_data_key(provider, key_purpose=PURPOSE)

    assert generated.wrapped.kek_version == 2
    assert (
        km.unwrap_checked_data_key(provider, generated.wrapped, key_purpose=PURPOSE)
        == generated.plaintext_key
    )


def test_old_version_still_unwraps_and_rewrap_moves_to_active_version():
    old_provider = make_provider(dev_key(1, KEY_ONE))
    generated = km.create_checked_data_key(old_provider, key_purpose=PURPOSE)
    rotated = make_provider(dev_key(1, KEY_ONE), dev_key(2, KEY_TWO))

    old_data_key = km.unwrap_checked_data_key(
        rotated, generated.wrapped, key_purpose=PURPOSE
    )
    moved = km.rewrap_checked_data_key(rotated, generated.wrapped, key_purpose=PURPOSE)
    moved_again = km.rewrap_checked_data_key(rotated, moved, key_purpose=PURPOSE)

    assert old_data_key == generated.plaintext_key
    assert moved.kek_version == 2
    assert moved_again.kek_version == 2
    assert (
        km.unwrap_checked_data_key(rotated, moved, key_purpose=PURPOSE)
        == generated.plaintext_key
    )


def test_retired_old_version_fails_closed():
    old_provider = make_provider(dev_key(1, KEY_ONE))
    generated = km.create_checked_data_key(old_provider, key_purpose=PURPOSE)
    provider = make_provider(dev_key(1, KEY_ONE, retired=True), dev_key(2, KEY_TWO))

    with pytest.raises(KeyUnavailableError) as unwrap_excinfo:
        km.unwrap_checked_data_key(provider, generated.wrapped, key_purpose=PURPOSE)
    with pytest.raises(KeyUnavailableError) as rewrap_excinfo:
        km.rewrap_checked_data_key(provider, generated.wrapped, key_purpose=PURPOSE)

    assert str(unwrap_excinfo.value) == UNAVAILABLE_MESSAGE
    assert str(rewrap_excinfo.value) == UNAVAILABLE_MESSAGE
    fresh = km.create_checked_data_key(provider, key_purpose=PURPOSE)
    assert fresh.wrapped.kek_version == 2


def test_retired_highest_version_has_no_fallback_for_create_or_rewrap():
    old_provider = make_provider(dev_key(1, KEY_ONE))
    old_wrapped = km.create_checked_data_key(old_provider, key_purpose=PURPOSE).wrapped
    new_provider = make_provider(dev_key(2, KEY_TWO))
    new_wrapped = km.create_checked_data_key(new_provider, key_purpose=PURPOSE).wrapped
    provider = make_provider(dev_key(1, KEY_ONE), dev_key(2, KEY_TWO, retired=True))

    with pytest.raises(KeyUnavailableError) as create_excinfo:
        km.create_checked_data_key(provider, key_purpose=PURPOSE)
    with pytest.raises(KeyUnavailableError) as rewrap_excinfo:
        km.rewrap_checked_data_key(provider, old_wrapped, key_purpose=PURPOSE)
    with pytest.raises(KeyUnavailableError) as unwrap_excinfo:
        km.unwrap_checked_data_key(provider, new_wrapped, key_purpose=PURPOSE)

    assert str(create_excinfo.value) == UNAVAILABLE_MESSAGE
    assert str(rewrap_excinfo.value) == UNAVAILABLE_MESSAGE
    assert str(unwrap_excinfo.value) == UNAVAILABLE_MESSAGE


def test_removed_version_is_unavailable_for_unwrap_and_rewrap():
    new_provider = make_provider(dev_key(1, KEY_ONE), dev_key(2, KEY_TWO))
    wrapped = km.create_checked_data_key(new_provider, key_purpose=PURPOSE).wrapped
    provider = make_provider(dev_key(1, KEY_ONE))

    with pytest.raises(KeyUnavailableError) as unwrap_excinfo:
        km.unwrap_checked_data_key(provider, wrapped, key_purpose=PURPOSE)
    with pytest.raises(KeyUnavailableError) as rewrap_excinfo:
        km.rewrap_checked_data_key(provider, wrapped, key_purpose=PURPOSE)

    assert str(unwrap_excinfo.value) == UNAVAILABLE_MESSAGE
    assert str(rewrap_excinfo.value) == UNAVAILABLE_MESSAGE


def test_purpose_without_any_key_cannot_create():
    provider = make_provider(dev_key(1, KEY_ONE, key_purpose=PURPOSE))

    with pytest.raises(KeyUnavailableError) as excinfo:
        km.create_checked_data_key(provider, key_purpose=OTHER_PURPOSE)

    assert str(excinfo.value) == UNAVAILABLE_MESSAGE


def test_each_purpose_uses_only_its_own_key():
    provider = make_provider(
        dev_key(1, KEY_ONE, key_purpose=PURPOSE, kek_id=KEK_ID),
        dev_key(1, AUTH_KEY, key_purpose=OTHER_PURPOSE, kek_id=AUTH_KEK_ID),
    )

    business = km.create_checked_data_key(provider, key_purpose=PURPOSE)
    seed = km.create_checked_data_key(provider, key_purpose=OTHER_PURPOSE)

    assert business.wrapped.kek_id == KEK_ID
    assert seed.wrapped.kek_id == AUTH_KEK_ID
    with pytest.raises(EncryptedDataError) as excinfo:
        km.unwrap_checked_data_key(provider, business.wrapped, key_purpose=OTHER_PURPOSE)
    assert str(excinfo.value) == REJECTED_MESSAGE


def test_keyring_keeps_several_versions_of_one_key():
    provider = make_provider(dev_key(1, KEY_ONE), dev_key(2, KEY_TWO))

    assert len(provider.keys) == 2
    assert provider.keys[0].kek_version == 1
    assert provider.keys[1].kek_version == 2


KEYRING_CONFLICTS = [
    ("duplicate-version", (dev_key(1, KEY_ONE), dev_key(1, KEY_TWO))),
    ("reused-key-bytes", (dev_key(1, KEY_ONE), dev_key(2, KEY_ONE))),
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
        "same-purpose-other-id",
        (dev_key(1, KEY_ONE), dev_key(1, KEY_TWO, kek_id=AUTH_KEK_ID)),
    ),
    ("empty-tuple", ()),
]


@pytest.mark.parametrize(
    "keys",
    case_items(KEYRING_CONFLICTS, 1),
    ids=case_items(KEYRING_CONFLICTS, 0),
)
def test_conflicting_keyring_is_refused(keys):
    with pytest.raises(ValueError) as excinfo:
        DevKeyProvider(environment="test", keys=keys)

    assert str(excinfo.value) == "invalid development keys"


def test_keyring_of_wrong_structure_is_a_caller_error():
    with pytest.raises(TypeError):
        DevKeyProvider(environment="test", keys=[dev_key(1)])
    with pytest.raises(TypeError):
        DevKeyProvider(environment="test", keys=(object(),))

    subclass_key = SubclassDevKey(
        key_purpose=PURPOSE, kek_id=KEK_ID, kek_version=1, key_bytes=KEY_ONE
    )
    with pytest.raises(TypeError):
        DevKeyProvider(environment="test", keys=(subclass_key,))


# Wrap integrity


def wrap_once():
    provider = make_provider(dev_key(1, KEY_ONE))
    generated = km.create_checked_data_key(provider, key_purpose=PURPOSE)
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

    assert len(wrapped_key) == dkp.WRAPPED_KEY_BYTE_LENGTH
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
    provider = make_provider(dev_key(1, KEY_ONE), dev_key(2, KEY_TWO))
    generated = km.create_checked_data_key(
        make_provider(dev_key(1, KEY_ONE)), key_purpose=PURPOSE
    )
    changed = dataclasses.replace(generated.wrapped, kek_version=2)

    assert is_rejected_wrap(provider, changed)


def test_changed_key_version_or_kek_id_that_is_missing_is_unavailable():
    provider = make_provider(dev_key(1, KEY_ONE))
    generated = km.create_checked_data_key(provider, key_purpose=PURPOSE)
    missing_version = dataclasses.replace(generated.wrapped, kek_version=3)
    missing_kek = dataclasses.replace(generated.wrapped, kek_id="other-kek")

    with pytest.raises(KeyUnavailableError) as version_excinfo:
        km.unwrap_checked_data_key(provider, missing_version, key_purpose=PURPOSE)
    with pytest.raises(KeyUnavailableError) as kek_excinfo:
        km.unwrap_checked_data_key(provider, missing_kek, key_purpose=PURPOSE)

    assert str(version_excinfo.value) == UNAVAILABLE_MESSAGE
    assert str(kek_excinfo.value) == UNAVAILABLE_MESSAGE


def test_changed_purpose_or_provider_id_is_rejected():
    provider, generated = wrap_once()
    other_provider_id = dataclasses.replace(generated.wrapped, provider_id="other-vault")

    with pytest.raises(EncryptedDataError) as purpose_excinfo:
        km.unwrap_checked_data_key(provider, generated.wrapped, key_purpose=OTHER_PURPOSE)
    with pytest.raises(EncryptedDataError) as provider_excinfo:
        km.unwrap_checked_data_key(provider, other_provider_id, key_purpose=PURPOSE)

    assert str(purpose_excinfo.value) == REJECTED_MESSAGE
    assert str(provider_excinfo.value) == REJECTED_MESSAGE


def test_same_keys_interoperate_between_provider_instances():
    key = dev_key(1, KEY_ONE)
    writer = make_provider(key)
    reader = make_provider(key)

    generated = km.create_checked_data_key(writer, key_purpose=PURPOSE)

    assert (
        km.unwrap_checked_data_key(reader, generated.wrapped, key_purpose=PURPOSE)
        == generated.plaintext_key
    )


def test_different_random_keys_do_not_interoperate():
    first = generate_dev_key(key_purpose=PURPOSE, kek_id=KEK_ID, kek_version=1)
    second = generate_dev_key(key_purpose=PURPOSE, kek_id=KEK_ID, kek_version=1)
    writer = make_provider(first)
    reader = make_provider(second)

    generated = km.create_checked_data_key(writer, key_purpose=PURPOSE)

    assert first.key_bytes != second.key_bytes
    assert is_rejected_wrap(reader, generated.wrapped)


def test_every_wrap_uses_a_fresh_nonce():
    provider = make_provider(dev_key(1, KEY_ONE))
    generated = km.create_checked_data_key(provider, key_purpose=PURPOSE)
    wrapped_keys = set()
    nonces = set()
    current = generated.wrapped

    for _ in range(50):
        current = km.rewrap_checked_data_key(provider, current, key_purpose=PURPOSE)
        wrapped_keys.add(current.wrapped_key)
        nonces.add(current.wrapped_key[:dkp.NONCE_BYTE_LENGTH])
        assert len(current.wrapped_key) == dkp.WRAPPED_KEY_BYTE_LENGTH

    assert len(wrapped_keys) == 50
    assert len(nonces) == 50


# Concurrency


def test_one_provider_serves_many_threads():
    provider = make_provider(dev_key(1, KEY_ONE), dev_key(2, KEY_TWO))
    failures = []
    failures_lock = threading.Lock()
    start = threading.Barrier(THREAD_COUNT)

    def worker():
        start.wait()
        for _ in range(ROUNDS_PER_THREAD):
            try:
                generated = km.create_checked_data_key(provider, key_purpose=PURPOSE)
                data_key = km.unwrap_checked_data_key(
                    provider, generated.wrapped, key_purpose=PURPOSE
                )
                rewrapped = km.rewrap_checked_data_key(
                    provider, generated.wrapped, key_purpose=PURPOSE
                )
                again = km.unwrap_checked_data_key(
                    provider, rewrapped, key_purpose=PURPOSE
                )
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
    ("dev-key", "_retired"),
    ("dev-key", "key_purpose"),
    ("dev-key", "kek_id"),
    ("dev-key", "kek_version"),
    ("dev-key", "key_bytes"),
    ("dev-key", "retired"),
    ("dev-provider", "_environment"),
    ("dev-provider", "_keys"),
    ("dev-provider", "provider_id"),
    ("dev-provider", "environment"),
    ("dev-provider", "keys"),
]
GUARD_CHANGED = object()


def guarded_object(kind):
    key_bytes = bytes(range(1, 33))
    if kind == "generated":
        wrapped = km.WrappedDataKey(
            provider_id="dev-in-memory",
            kek_id="guard-kek",
            kek_version=1,
            wrapped_key=b"guard-wrapped",
        )
        return km.GeneratedDataKey(plaintext_key=key_bytes, wrapped=wrapped)
    dev_key_object = DevKey(
        key_purpose=PURPOSE,
        kek_id=KEK_ID,
        kek_version=1,
        key_bytes=key_bytes,
    )
    if kind == "dev-key":
        return dev_key_object
    if kind == "dev-provider":
        return DevKeyProvider(environment="test", keys=(dev_key_object,))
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


@pytest.mark.parametrize("kind", ["generated", "dev-key", "dev-provider"])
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
        parts = package_parts[:len(package_parts) - node.level + 1]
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


def mentioned_dev_module(tree):
    """Return True if a string in the tree names the development module."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and type(node.value) is str:
            if DEV_MODULE in node.value:
                return True
    return False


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


def test_no_module_in_the_package_imports_the_dev_provider():
    paths = sorted(PACKAGE_ROOT.rglob("*.py"))
    violations = []

    for path in paths:
        if path == DEV_PATH:
            continue
        tree = parse_module(path)
        package_parts = list(path.relative_to(PROJECT_ROOT).parent.parts)
        for name in imported_names(tree, package_parts):
            if name == DEV_MODULE or name.startswith(DEV_MODULE + "."):
                violations.append((str(path.relative_to(PROJECT_ROOT)), name))
        if mentioned_dev_module(tree):
            violations.append((str(path.relative_to(PROJECT_ROOT)), "string"))

    assert len(paths) > 0
    assert violations == []


@pytest.mark.parametrize(
    "path",
    [
        SECURITY_ROOT / "key_management.py",
        DEV_PATH,
    ],
    ids=["key-management", "dev-key-provider"],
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
