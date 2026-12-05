"""Tests for the maintenance side of the key management boundary (SEC-07).

The tests cover carelog.security.key_maintenance, the development maintenance
provider and the rules that keep the runtime and the maintenance capabilities
apart. The AST rules scan every module of the carelog package. All keys,
identifiers and canary values are synthetic. The tests do not use the database,
the network or the file system, except for one fresh interpreter started without
the database.
"""

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

from carelog.security import key_maintenance as maint
from carelog.security import key_management as km
from carelog.security.dev_key_maintenance import DevMaintenanceKeyProvider
from carelog.security.dev_key_provider import DevKeyProvider
from carelog.security.dev_keyring import DevKey
from carelog.security.dev_keyring import DevKeyring
from carelog.security.errors import EncryptedDataError
from carelog.security.errors import KeyUnavailableError

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PACKAGE_ROOT = PROJECT_ROOT / "carelog"

PURPOSE = km.KEY_PURPOSE_BUSINESS_FIELD
KEK_ID = "conf-kek"
FAKE_PROVIDER_ID = "fake-vault"
KEY_ONE = bytes(range(1, 33))
SCOPE_ID = bytes(range(1, 17))
CONTEXT = km.KeyContext(scope_id=SCOPE_ID, key_purpose=PURPOSE)

REJECTED_MESSAGE = "wrapped key data was rejected"
RESPONSE_MESSAGE = "key provider returned an unusable response"
PROVIDER_UNUSABLE_MESSAGE = "key provider is not usable"
NOT_APPROVED_MESSAGE = "key provider is not approved for production"


class SubclassWrappedDataKey(km.WrappedDataKey):
    pass


class ApprovedMaintenance:
    """A maintenance-shaped adapter that a production configuration may approve."""

    @property
    def provider_id(self):
        return "prod-vault"

    def rewrap_data_key(self, wrapped, *, context):
        return None


class SubclassApprovedMaintenance(ApprovedMaintenance):
    pass


def make_keyring():
    key = DevKey(
        key_purpose=PURPOSE,
        kek_id=KEK_ID,
        kek_version=1,
        key_bytes=KEY_ONE,
    )
    return DevKeyring(environment="test", keys=(key,))


def make_wrapped(
    provider_id=FAKE_PROVIDER_ID,
    kek_id=KEK_ID,
    kek_version=2,
    wrapped_key=b"rewrapped-bytes",
):
    return km.WrappedDataKey(
        provider_id=provider_id,
        kek_id=kek_id,
        kek_version=kek_version,
        wrapped_key=wrapped_key,
    )


def bypass_wrapped(
    *,
    provider_id=FAKE_PROVIDER_ID,
    kek_id=KEK_ID,
    kek_version=2,
    wrapped_key=b"rewrapped-bytes",
):
    """Build a WrappedDataKey without running its checks."""
    wrapped = object.__new__(km.WrappedDataKey)
    object.__setattr__(wrapped, "provider_id", provider_id)
    object.__setattr__(wrapped, "kek_id", kek_id)
    object.__setattr__(wrapped, "kek_version", kek_version)
    object.__setattr__(wrapped, "wrapped_key", wrapped_key)
    return wrapped


def bypass_context(values):
    """Build a KeyContext from only the given attribute values, without checks."""
    context = object.__new__(km.KeyContext)
    for name in values:
        object.__setattr__(context, name, values[name])
    return context


# The stored key that every rewrap test starts from. Its version is 2.
STORED = make_wrapped(wrapped_key=b"stored-wrapped-bytes")


def values_of(cases):
    values = []
    for case in cases:
        values.append(case[1])
    return values


def tails_of(cases):
    """Return every case without its first item."""
    tails = []
    for case in cases:
        tails.append(case[1:])
    return tails


def ids_of(cases):
    names = []
    for case in cases:
        names.append(case[0])
    return names


def scripted_answer(result):
    if isinstance(result, BaseException):
        raise result
    return result


class ScriptedMaintenance:
    """A maintenance provider whose answer is chosen by the test.

    An answer that is an exception is raised. Every call is recorded. It has no
    create or unwrap method.
    """

    def __init__(self, *, result=None, provider_id=FAKE_PROVIDER_ID):
        self._result = result
        self._provider_id = provider_id
        self.calls = []

    @property
    def provider_id(self):
        return self._provider_id

    def rewrap_data_key(self, wrapped, *, context):
        self.calls.append("rewrap")
        return scripted_answer(self._result)


class SpyProvider:
    """Records every call and forwards rewrap to a real maintenance provider.

    It has create and unwrap methods so that a test can show the checked rewrap
    never calls them.
    """

    def __init__(self, inner):
        self._inner = inner
        self.calls = []

    @property
    def provider_id(self):
        return self._inner.provider_id

    def create_data_key(self, *, context):
        self.calls.append("create")
        return None

    def unwrap_data_key(self, wrapped, *, context):
        self.calls.append("unwrap")
        return None

    def rewrap_data_key(self, wrapped, *, context):
        self.calls.append("rewrap")
        return self._inner.rewrap_data_key(wrapped, context=context)


# Checked rewrap: the only path that the application may use


def test_checked_rewrap_calls_only_the_rewrap_method():
    keyring = make_keyring()
    generated = km.create_checked_data_key(DevKeyProvider(keyring=keyring), context=CONTEXT)
    spy = SpyProvider(DevMaintenanceKeyProvider(keyring=keyring))

    rewrapped = maint.rewrap_checked_data_key(spy, generated.wrapped, context=CONTEXT)

    assert spy.calls == ["rewrap"]
    assert rewrapped.kek_version == 1
    assert rewrapped.wrapped_key != generated.wrapped.wrapped_key


REWRAP_ANSWER_FAULTS = [
    ("bytes-result", b"x" * 40),
    ("none-result", None),
    (
        "subclass-result",
        SubclassWrappedDataKey(
            provider_id=FAKE_PROVIDER_ID,
            kek_id=KEK_ID,
            kek_version=2,
            wrapped_key=b"rewrapped-bytes",
        ),
    ),
    ("half-built", object.__new__(km.WrappedDataKey)),
    ("other-provider", make_wrapped(provider_id="other-vault")),
    ("other-kek", make_wrapped(kek_id="other-kek")),
    ("lower-version", make_wrapped(kek_version=1)),
    ("bad-version", bypass_wrapped(kek_version=0)),
    ("bad-kek-id", bypass_wrapped(kek_id="Bad_Id")),
    ("empty-key", bypass_wrapped(wrapped_key=b"")),
]


@pytest.mark.parametrize(
    "result",
    values_of(REWRAP_ANSWER_FAULTS),
    ids=ids_of(REWRAP_ANSWER_FAULTS),
)
def test_rewrap_answer_that_fails_the_checks_is_unavailable(result):
    provider = ScriptedMaintenance(result=result)

    with pytest.raises(KeyUnavailableError) as excinfo:
        maint.rewrap_checked_data_key(provider, STORED, context=CONTEXT)

    assert str(excinfo.value) == RESPONSE_MESSAGE


@pytest.mark.parametrize("version", [2, 3], ids=["same-version", "newer-version"])
def test_rewrap_answer_with_same_or_newer_version_is_accepted(version):
    answer = make_wrapped(kek_version=version, wrapped_key=b"accepted-bytes")
    provider = ScriptedMaintenance(result=answer)

    rewrapped = maint.rewrap_checked_data_key(provider, STORED, context=CONTEXT)

    assert rewrapped is answer


BAD_PROVIDER_IDS = ["", "Fake", "1fake", "fake_vault", "fake vault", "a" * 65, None, 5]


@pytest.mark.parametrize("provider_id", BAD_PROVIDER_IDS)
def test_invalid_maintenance_provider_id_is_a_provider_problem(provider_id):
    provider = ScriptedMaintenance(provider_id=provider_id)

    with pytest.raises(KeyUnavailableError) as excinfo:
        maint.rewrap_checked_data_key(provider, STORED, context=CONTEXT)

    assert str(excinfo.value) == PROVIDER_UNUSABLE_MESSAGE


@pytest.mark.parametrize(
    "error",
    [
        RuntimeError("synthetic"),
        OSError("synthetic"),
        KeyUnavailableError("synthetic"),
        EncryptedDataError("synthetic"),
    ],
    ids=["runtime", "os", "unavailable", "data"],
)
def test_rewrap_provider_exceptions_propagate_unchanged(error):
    provider = ScriptedMaintenance(result=error)

    with pytest.raises(type(error)) as excinfo:
        maint.rewrap_checked_data_key(provider, STORED, context=CONTEXT)

    assert excinfo.value is error


DAMAGED_STORED_KEYS = [
    ("provider-id-number", bypass_wrapped(provider_id=5)),
    ("kek-id-empty", bypass_wrapped(kek_id="")),
    ("version-bool", bypass_wrapped(kek_version=True)),
    ("version-zero", bypass_wrapped(kek_version=0)),
    ("key-bytearray", bypass_wrapped(wrapped_key=bytearray(b"x"))),
    ("key-empty", bypass_wrapped(wrapped_key=b"")),
    ("key-too-long", bypass_wrapped(wrapped_key=bytes(4097))),
    ("key-text", bypass_wrapped(wrapped_key="text")),
    ("empty-object", object.__new__(km.WrappedDataKey)),
    ("other-provider-id", make_wrapped(provider_id="other-vault")),
]


@pytest.mark.parametrize(
    "wrapped",
    values_of(DAMAGED_STORED_KEYS),
    ids=ids_of(DAMAGED_STORED_KEYS),
)
def test_damaged_stored_key_is_rejected_before_the_provider_is_called(wrapped):
    provider = ScriptedMaintenance(result=make_wrapped())

    with pytest.raises(EncryptedDataError) as excinfo:
        maint.rewrap_checked_data_key(provider, wrapped, context=CONTEXT)

    assert str(excinfo.value) == REJECTED_MESSAGE
    assert provider.calls == []


def test_subclass_of_stored_key_is_a_caller_error_before_the_provider_is_called():
    subclass_value = SubclassWrappedDataKey(
        provider_id=FAKE_PROVIDER_ID,
        kek_id=KEK_ID,
        kek_version=2,
        wrapped_key=b"stored-wrapped-bytes",
    )
    provider = ScriptedMaintenance(result=make_wrapped())

    with pytest.raises(TypeError) as excinfo:
        maint.rewrap_checked_data_key(provider, subclass_value, context=CONTEXT)

    assert str(excinfo.value) == "wrapped must be WrappedDataKey"
    assert provider.calls == []


BYPASS_CONTEXT_INPUTS = [
    ("empty", {}, ValueError),
    ("bytearray-scope", {"scope_id": bytearray(SCOPE_ID), "key_purpose": PURPOSE}, TypeError),
    ("zero-scope", {"scope_id": bytes(16), "key_purpose": PURPOSE}, ValueError),
    ("unknown-purpose", {"scope_id": SCOPE_ID, "key_purpose": "business"}, ValueError),
]


@pytest.mark.parametrize(
    ("values", "error_type"),
    tails_of(BYPASS_CONTEXT_INPUTS),
    ids=ids_of(BYPASS_CONTEXT_INPUTS),
)
def test_invalid_context_is_rejected_before_the_provider_is_called(values, error_type):
    provider = ScriptedMaintenance(result=make_wrapped())

    with pytest.raises(error_type):
        maint.rewrap_checked_data_key(provider, STORED, context=bypass_context(values))

    assert provider.calls == []


def test_rewrap_uses_no_unwrap_and_no_create_on_the_real_dev_pair():
    keyring = make_keyring()
    generated = km.create_checked_data_key(DevKeyProvider(keyring=keyring), context=CONTEXT)
    spy = SpyProvider(DevMaintenanceKeyProvider(keyring=keyring))

    for _ in range(3):
        maint.rewrap_checked_data_key(spy, generated.wrapped, context=CONTEXT)

    assert spy.calls == ["rewrap", "rewrap", "rewrap"]


# Runtime and maintenance capabilities are separate


def public_names(protocol):
    names = set()
    for name in vars(protocol):
        if not name.startswith("_"):
            names.add(name)
    return names


def test_protocols_list_only_their_own_capabilities():
    assert public_names(km.RuntimeKeyProvider) == {
        "provider_id",
        "create_data_key",
        "unwrap_data_key",
    }
    assert public_names(maint.MaintenanceKeyProvider) == {
        "provider_id",
        "rewrap_data_key",
        "replace_data_key",
    }


def test_runtime_objects_have_no_rewrap_attribute():
    runtime = DevKeyProvider(keyring=make_keyring())

    assert hasattr(runtime, "rewrap_data_key") is False
    assert hasattr(DevKeyProvider, "rewrap_data_key") is False


def test_maintenance_objects_have_no_create_or_unwrap():
    maintenance = DevMaintenanceKeyProvider(keyring=make_keyring())
    scripted = ScriptedMaintenance()

    for obj in [maintenance, scripted]:
        assert hasattr(obj, "create_data_key") is False
        assert hasattr(obj, "unwrap_data_key") is False
    assert hasattr(DevMaintenanceKeyProvider, "create_data_key") is False
    assert hasattr(DevMaintenanceKeyProvider, "unwrap_data_key") is False


# Production approval of maintenance adapters


def dev_approval_cases():
    keyring = make_keyring()
    cases = []
    cases.append(
        (
            DevKeyProvider(keyring=keyring),
            {"dev-in-memory": DevKeyProvider},
        )
    )
    cases.append(
        (
            DevMaintenanceKeyProvider(keyring=keyring),
            {"dev-in-memory": DevMaintenanceKeyProvider},
        )
    )
    cases.append(
        (
            DevMaintenanceKeyProvider(keyring=keyring),
            {},
        )
    )
    return cases


@pytest.mark.parametrize(
    ("provider", "mapping"),
    dev_approval_cases(),
    ids=["dev-runtime-mapped", "dev-maintenance-mapped", "dev-maintenance-empty"],
)
def test_both_dev_classes_are_refused_for_production(provider, mapping):
    with pytest.raises(KeyUnavailableError) as excinfo:
        km.require_production_provider(provider, approved_providers=mapping)

    assert str(excinfo.value) == NOT_APPROVED_MESSAGE


def test_exact_approved_maintenance_adapter_is_accepted():
    result = km.require_production_provider(
        ApprovedMaintenance(),
        approved_providers={"prod-vault": ApprovedMaintenance},
    )

    assert result is None


def test_subclass_of_approved_maintenance_adapter_is_refused():
    with pytest.raises(KeyUnavailableError) as excinfo:
        km.require_production_provider(
            SubclassApprovedMaintenance(),
            approved_providers={"prod-vault": ApprovedMaintenance},
        )

    assert str(excinfo.value) == NOT_APPROVED_MESSAGE


def test_approved_id_with_another_class_is_refused():
    with pytest.raises(KeyUnavailableError) as excinfo:
        km.require_production_provider(
            ScriptedMaintenance(provider_id="prod-vault"),
            approved_providers={"prod-vault": ApprovedMaintenance},
        )

    assert str(excinfo.value) == NOT_APPROVED_MESSAGE


# AST rules: who may import the maintenance and development modules


RESTRICTED_MODULES = [
    (
        "carelog.security.key_maintenance",
        [
            "carelog/security/dev_key_maintenance.py",
            "carelog/security/key_rotation.py",
        ],
    ),
    (
        "carelog.security.key_maintenance_policy",
        ["carelog/security/kms_key_provider.py"],
    ),
    ("carelog.security.dev_key_maintenance", []),
    ("carelog.security.dev_key_provider", []),
    (
        "carelog.security.dev_keyring",
        [
            "carelog/security/dev_key_provider.py",
            "carelog/security/dev_key_maintenance.py",
        ],
    ),
    (
        "carelog.security.key_rotation",
        ["carelog/security/envelope_reseal.py"],
    ),
    ("carelog.security.envelope_reseal", []),
    ("carelog.security.envelope_verifier", []),
    ("carelog.security.key_retirement", []),
]

FORBIDDEN_MAINTENANCE_IMPORTS = ["carelog.security.aead", "cryptography", "hmac"]
FORBIDDEN_MAINTENANCE_NAMES = [
    "GeneratedDataKey",
    "unwrap_checked_data_key",
    "unwrap_data_key",
    "create_data_key",
    "plaintext_key",
]


def own_path(module_name):
    """Return the project-relative path of a carelog module."""
    return "/".join(module_name.split(".")) + ".py"


def resolved_from_module(node, package_parts):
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


def import_references(tree, package_parts):
    """Return the module names that a tree imports, in the common forms."""
    names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.append(alias.name)
        if isinstance(node, ast.ImportFrom):
            module = resolved_from_module(node, package_parts)
            if module is not None:
                names.append(module)
                for alias in node.names:
                    names.append(module + "." + alias.name)
    return names


def string_references(tree):
    """Return every string constant, so that importlib calls and names are seen."""
    texts = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and type(node.value) is str:
            texts.append(node.value)
    return texts


def is_module_reference(reference, target):
    """Tell whether a text mentions the module.

    A longer restricted module name that starts with the target, for example
    key_maintenance_policy for key_maintenance, is a different module and is
    removed first. It has its own rule.
    """
    remaining = reference
    for other, _ in RESTRICTED_MODULES:
        if other != target and other.startswith(target):
            remaining = remaining.replace(other, "")
    return target in remaining


def violations_in_source(source, relative_path, package_parts):
    """Return the restricted module names that a source file refers to illegally."""
    tree = ast.parse(source)
    references = import_references(tree, package_parts) + string_references(tree)
    found = []
    for target, allowed_paths in RESTRICTED_MODULES:
        if relative_path in allowed_paths:
            continue
        if relative_path == own_path(target):
            continue
        for reference in references:
            if is_module_reference(reference, target):
                found.append(target)
                break
    return found


def find_restricted_references():
    violations = []
    for path in sorted(PACKAGE_ROOT.rglob("*.py")):
        relative_path = path.relative_to(PROJECT_ROOT).as_posix()
        package_parts = list(path.relative_to(PROJECT_ROOT).parent.parts)
        source = path.read_text(encoding="utf-8")
        for target in violations_in_source(source, relative_path, package_parts):
            violations.append((relative_path, target))
    return violations


PLANTED_REFERENCES = [
    (
        "from carelog.security import key_maintenance",
        "carelog/api/planted.py",
        ["carelog", "api"],
        "carelog.security.key_maintenance",
    ),
    (
        "from carelog.security.key_maintenance import MaintenanceKeyProvider",
        "carelog/services/planted.py",
        ["carelog", "services"],
        "carelog.security.key_maintenance",
    ),
    (
        "import carelog.security.key_maintenance as maint",
        "carelog/database/planted.py",
        ["carelog", "database"],
        "carelog.security.key_maintenance",
    ),
    (
        "from ..security import key_maintenance",
        "carelog/services/planted.py",
        ["carelog", "services"],
        "carelog.security.key_maintenance",
    ),
    (
        "from . import dev_key_maintenance",
        "carelog/security/planted.py",
        ["carelog", "security"],
        "carelog.security.dev_key_maintenance",
    ),
    (
        "from .dev_key_provider import DevKeyProvider",
        "carelog/security/planted.py",
        ["carelog", "security"],
        "carelog.security.dev_key_provider",
    ),
    (
        "from carelog.security.dev_keyring import DevKeyring",
        "carelog/api/planted.py",
        ["carelog", "api"],
        "carelog.security.dev_keyring",
    ),
    (
        "import importlib\nname = 'carelog.security.dev_keyring'",
        "carelog/api/planted.py",
        ["carelog", "api"],
        "carelog.security.dev_keyring",
    ),
    (
        "from carelog.security.key_maintenance_policy import PrivilegedKeyPolicy",
        "carelog/security/key_registry.py",
        ["carelog", "security"],
        "carelog.security.key_maintenance_policy",
    ),
]


@pytest.mark.parametrize(
    ("source", "relative_path", "package_parts", "target"),
    PLANTED_REFERENCES,
    ids=[
        "absolute-package-import",
        "absolute-from-import",
        "import-as",
        "relative-parent-import",
        "relative-package-import",
        "relative-module-import",
        "dev-keyring-import",
        "string-name",
        "registry-imports-policy",
    ],
)
def test_detector_finds_each_planted_restricted_reference(
    source, relative_path, package_parts, target
):
    # Without this check, a broken detector would make the rule below useless.
    assert target in violations_in_source(source, relative_path, package_parts)


ALLOWED_PLANTS = [
    ("from carelog.security import key_management", "carelog/api/planted.py", ["carelog", "api"]),
    (
        "from carelog.security.dev_keyring import DevKeyring",
        "carelog/security/dev_key_provider.py",
        ["carelog", "security"],
    ),
    (
        "from carelog.security import key_maintenance",
        "carelog/security/dev_key_maintenance.py",
        ["carelog", "security"],
    ),
    (
        "from carelog.security import key_maintenance",
        "carelog/security/key_maintenance.py",
        ["carelog", "security"],
    ),
]


@pytest.mark.parametrize(
    ("source", "relative_path", "package_parts"),
    ALLOWED_PLANTS,
    ids=["unrelated-module", "dev-provider-uses-keyring", "dev-maintenance-uses-maintenance", "own-module"],
)
def test_detector_accepts_only_the_allowed_references(source, relative_path, package_parts):
    assert violations_in_source(source, relative_path, package_parts) == []


def test_restricted_modules_are_referenced_only_where_allowed():
    paths = sorted(PACKAGE_ROOT.rglob("*.py"))

    assert len(paths) > 0
    assert find_restricted_references() == []


# Capability names: only the two maintenance modules may use them


CAPABILITY_NAMES = [
    "rewrap_checked_data_key",
    "rewrap_data_key",
    "replace_checked_data_key",
    "replace_data_key",
    "key_maintenance",
    "key_maintenance_policy",
    "KmsMaintenanceKeyProvider",
]
CAPABILITY_ALLOWED_PATHS = [
    "carelog/security/key_maintenance.py",
    "carelog/security/dev_key_maintenance.py",
    "carelog/security/kms_key_provider.py",
    "carelog/security/key_rotation.py",
]


def capability_uses(tree, package_parts):
    """Return capability names used as a name or attribute, and star imports of carelog.security."""
    found = []
    for node in ast.walk(tree):
        used = None
        if isinstance(node, ast.Name):
            used = node.id
        elif isinstance(node, ast.Attribute):
            used = node.attr
        if used in CAPABILITY_NAMES:
            found.append(used)
        if isinstance(node, ast.ImportFrom):
            module = resolved_from_module(node, package_parts)
            for alias in node.names:
                if module == "carelog.security" and alias.name == "*":
                    found.append("carelog.security *")
    return found


def capability_violations(source, relative_path, package_parts):
    """Return the capability uses of a source file that is not a maintenance module."""
    if relative_path in CAPABILITY_ALLOWED_PATHS:
        return []
    return capability_uses(ast.parse(source), package_parts)


def find_capability_uses():
    violations = []
    for path in sorted(PACKAGE_ROOT.rglob("*.py")):
        relative_path = path.relative_to(PROJECT_ROOT).as_posix()
        package_parts = list(path.relative_to(PROJECT_ROOT).parent.parts)
        source = path.read_text(encoding="utf-8")
        for name in capability_violations(source, relative_path, package_parts):
            violations.append((relative_path, name))
    return violations


CAPABILITY_PLANTS = [
    (
        "value = maint.rewrap_checked_data_key(p, w, context=c)",
        "carelog/api/planted.py",
        ["carelog", "api"],
        "rewrap_checked_data_key",
    ),
    (
        "value = provider.rewrap_data_key(w, context=c)",
        "carelog/services/planted.py",
        ["carelog", "services"],
        "rewrap_data_key",
    ),
    (
        "value = rewrap_data_key",
        "carelog/database/planted.py",
        ["carelog", "database"],
        "rewrap_data_key",
    ),
    (
        "value = key_maintenance",
        "carelog/api/planted.py",
        ["carelog", "api"],
        "key_maintenance",
    ),
    (
        "from carelog.security import *",
        "carelog/database/planted.py",
        ["carelog", "database"],
        "carelog.security *",
    ),
    (
        "from . import *",
        "carelog/security/planted.py",
        ["carelog", "security"],
        "carelog.security *",
    ),
]


@pytest.mark.parametrize(
    ("source", "relative_path", "package_parts", "target"),
    CAPABILITY_PLANTS,
    ids=[
        "attribute-checked-rewrap",
        "attribute-rewrap",
        "name-rewrap",
        "name-module",
        "absolute-star-import",
        "relative-star-import",
    ],
)
def test_capability_detector_finds_each_planted_use(source, relative_path, package_parts, target):
    # Without this check, a broken detector would make the rule below useless.
    assert target in capability_violations(source, relative_path, package_parts)


ALLOWED_CAPABILITY_PLANTS = [
    (
        "value = provider.rewrap_data_key(w, context=c)",
        "carelog/security/key_maintenance.py",
        ["carelog", "security"],
    ),
    (
        "value = maint.rewrap_checked_data_key(p, w, context=c)",
        "carelog/security/dev_key_maintenance.py",
        ["carelog", "security"],
    ),
    (
        "from carelog.security import key_management",
        "carelog/api/planted.py",
        ["carelog", "api"],
    ),
]


@pytest.mark.parametrize(
    ("source", "relative_path", "package_parts"),
    ALLOWED_CAPABILITY_PLANTS,
    ids=["own-module-rewrap", "dev-maintenance-checked-rewrap", "unrelated-module"],
)
def test_capability_detector_accepts_only_maintenance_modules(source, relative_path, package_parts):
    assert capability_violations(source, relative_path, package_parts) == []


def test_capability_names_are_used_only_in_maintenance_modules():
    assert find_capability_uses() == []


def is_forbidden_import(name):
    if name.startswith("carelog.security.dev_"):
        return True
    for exact in FORBIDDEN_MAINTENANCE_IMPORTS:
        if name == exact or name.startswith(exact + "."):
            return True
    return False


def forbidden_items(tree, package_parts):
    """Return forbidden imports and identifiers in a tree."""
    found = []
    for name in import_references(tree, package_parts):
        if is_forbidden_import(name):
            found.append(name)
    for node in ast.walk(tree):
        used = None
        if isinstance(node, ast.Name):
            used = node.id
        elif isinstance(node, ast.Attribute):
            used = node.attr
        elif isinstance(node, ast.alias):
            used = node.name
        if used in FORBIDDEN_MAINTENANCE_NAMES:
            found.append(used)
    return found


FORBIDDEN_PLANTS = [
    "from carelog.security.aead import encrypt_bytes",
    "import cryptography.hazmat",
    "import hmac",
    "from carelog.security.dev_keyring import DevKey",
    "from carelog.security.key_management import GeneratedDataKey",
    "from carelog.security.key_management import unwrap_checked_data_key",
    "value = provider.unwrap_data_key",
    "value = provider.create_data_key",
    "value = generated.plaintext_key",
]


@pytest.mark.parametrize(
    "source",
    FORBIDDEN_PLANTS,
    ids=[
        "aead",
        "cryptography",
        "hmac",
        "dev-module",
        "generated-key",
        "unwrap-function",
        "unwrap-attribute",
        "create-attribute",
        "plaintext-attribute",
    ],
)
def test_detector_finds_each_planted_forbidden_use(source):
    # Without this check, the rule for key_maintenance.py could pass by mistake.
    tree = ast.parse(source)

    assert forbidden_items(tree, ["carelog", "security"]) != []


@pytest.mark.parametrize(
    "file_name",
    ["key_maintenance.py", "key_maintenance_policy.py", "key_rotation.py"],
)
def test_key_maintenance_has_no_key_material_or_development_dependencies(file_name):
    path = PACKAGE_ROOT / "security" / file_name
    tree = ast.parse(path.read_text(encoding="utf-8"))
    package_parts = list(path.relative_to(PROJECT_ROOT).parent.parts)

    assert forbidden_items(tree, package_parts) == []


# A fresh interpreter: importing the runtime side loads no maintenance module


PRIVILEGED_MODULE_NAMES = [
    "carelog.security.key_maintenance",
    "carelog.security.key_maintenance_policy",
    "carelog.security.dev_key_maintenance",
    "carelog.security.key_rotation",
    "carelog.security.envelope_reseal",
    "carelog.security.envelope_verifier",
    "carelog.security.key_retirement",
]

PROBE_TEMPLATE = """
import json
import sys

{imports}

loaded = []
for name in {names}:
    if name in sys.modules:
        loaded.append(name)
print(json.dumps(loaded))
"""


def loaded_maintenance_modules(imports):
    source = PROBE_TEMPLATE.format(
        imports=imports, names=json.dumps(PRIVILEGED_MODULE_NAMES)
    )
    completed = subprocess.run(
        [sys.executable, "-B", "-c", source],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stderr == ""
    return json.loads(completed.stdout)


def test_fresh_import_of_the_runtime_side_loads_no_maintenance_module():
    imports = (
        "import carelog.security.key_management\n"
        "import carelog.security.key_registry\n"
        "import carelog.security.dev_key_provider"
    )

    assert loaded_maintenance_modules(imports) == []


def test_fresh_import_of_the_runtime_adapters_loads_no_privileged_module():
    imports = (
        "import carelog.security.envelope\n"
        "import carelog.security.kms_key_provider\n"
        "import carelog.security.key_registry\n"
        "import carelog.security.dev_key_provider"
    )

    assert loaded_maintenance_modules(imports) == []


def test_fresh_import_probe_sees_a_privileged_module_import():
    # Control: the probe must notice a privileged module, not only the old ones.
    imports = "import carelog.security.key_rotation"

    assert loaded_maintenance_modules(imports) == [
        "carelog.security.key_maintenance",
        "carelog.security.key_rotation",
    ]


def test_fresh_import_probe_sees_a_maintenance_import():
    # Control: the probe must notice the maintenance module when it is imported.
    assert loaded_maintenance_modules("import carelog.security.key_maintenance") == [
        "carelog.security.key_maintenance"
    ]


def test_fresh_import_probe_sees_a_maintenance_policy_import():
    imports = "import carelog.security.key_maintenance_policy"

    assert loaded_maintenance_modules(imports) == [
        "carelog.security.key_maintenance_policy"
    ]
