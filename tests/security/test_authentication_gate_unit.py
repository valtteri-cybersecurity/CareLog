import ast
import copy
import pickle
from datetime import timedelta
from pathlib import Path

import pytest

from carelog.security import authentication_gate as gate
from carelog.security import rate_limit_policy as policy
from carelog.security import rate_limiter as limiter_module
from carelog.security.credential_verification import REASON_INVALID_INPUT
from carelog.security.password_authentication import AuthenticationUnavailableError
from carelog.security.password_authentication import PasswordAuthenticationOutcome
from carelog.security.password_authentication import PasswordAuthenticationResult
from carelog.security.password_authentication import REASON_VERIFIED
from carelog.security.passwords import PasswordConfigError
from carelog.security.passwords import PasswordHashingConfig
from carelog.security.rate_limiter import StoreCommitUnknownError
from carelog.security.rate_limiter import StoreDecision
from carelog.security.rate_limiter import StoreUnavailableError
from carelog.security.rate_limiter import STORE_ALLOWED
from carelog.security.rate_limiter import STORE_CAPACITY_FULL
from carelog.security.rate_limiter import STORE_LIMITED
from carelog.security.rate_limit_source import trusted_source_from_ingress_address
from carelog.security.rate_limit_policy import DEVELOPMENT_PASSWORD_LOGIN_POLICY
from tests.security.test_rate_limiter_unit import FakeStore
from tests.security.test_rate_limiter_unit import FixedClock
from tests.security.test_rate_limiter_unit import NOW
from tests.security.test_rate_limiter_unit import make_limiter

KNOWN = "known.user@example.com"
UNKNOWN = "unknown.user@example.com"
PASSWORD = "synthetic gate passphrase 1"
STANDARD_CONFIG = PasswordHashingConfig(memory_cost_kib=19456, time_cost=2, parallelism=1)
STRONG_CONFIG = PasswordHashingConfig(memory_cost_kib=65536, time_cost=3, parallelism=4)
REPO_ROOT = Path(__file__).resolve().parents[2]
CARELOG_ROOT = REPO_ROOT / "carelog"

SUCCESS = PasswordAuthenticationOutcome(
    REASON_VERIFIED,
    PasswordAuthenticationResult(
        user_id=1,
        auth_generation=1,
        credential_id=1,
        credential_version=1,
        password_verified=True,
        mfa_required=True,
        rehash_required=False,
    ),
)


class ConnectSpy:
    # A connection factory that records calls. It returns no real connection,
    # so a call that is made by mistake is visible and harmless.
    def __init__(self):
        self.calls = 0

    def __call__(self):
        self.calls += 1
        return None


class AuthenticateSpy:
    # Replaces authenticate_password. It records its arguments, runs an
    # optional action (for example a clock change) and gives a result or error.
    def __init__(self, result=SUCCESS, error=None, action=None):
        self.result = result
        self.error = error
        self.action = action
        self.calls = []

    def __call__(self, identifier, password, directory_connect, auth_connect, config):
        self.calls.append((identifier, password, directory_connect, auth_connect, config))
        if self.action is not None:
            self.action()
        if self.error is not None:
            raise self.error
        return self.result


class Scene:
    def __init__(self, monkeypatch, store, spy, clock=None):
        if clock is None:
            clock = FixedClock(NOW)
        self.clock = clock
        self.store = store
        self.spy = spy
        self.limiter = make_limiter(store, clock=clock)
        self.directory = ConnectSpy()
        self.auth = ConnectSpy()
        monkeypatch.setattr(gate, "authenticate_password", spy)


def run_gate(scene, identifier=KNOWN, password=PASSWORD, config=STANDARD_CONFIG, source=None):
    if source is None:
        source = trusted_source_from_ingress_address("192.0.2.10")
    return gate.authenticate_with_rate_limit(
        identifier,
        password,
        source,
        scene.limiter,
        scene.directory,
        scene.auth,
        config,
    )


def assert_no_work(scene):
    assert scene.spy.calls == []
    assert scene.directory.calls == 0
    assert scene.auth.calls == 0


# RATE LIMITED AND REFUSED


def test_rate_limited_attempt_raises_and_does_no_work(monkeypatch):
    store = FakeStore([StoreDecision(STORE_LIMITED, dimension="account", retry_after_seconds=9)])
    scene = Scene(monkeypatch, store, AuthenticateSpy())

    with pytest.raises(gate.AuthenticationRateLimitedError) as error:
        run_gate(scene)

    assert error.value.external_code == "too_many_attempts"
    assert error.value.retry_after_seconds == 9
    assert error.value.event_code == limiter_module.EVENT_LIMITED_ACCOUNT
    assert str(error.value) == gate.RATE_LIMITED_ERROR
    assert_no_work(scene)
    assert store.release_calls == []


def test_rate_limited_error_keeps_its_values_when_copied_or_pickled():
    error = gate.AuthenticationRateLimitedError(12, limiter_module.EVENT_LIMITED_SOURCE)

    for copied in (copy.copy(error), pickle.loads(pickle.dumps(error))):
        assert isinstance(copied, gate.AuthenticationRateLimitedError)
        assert copied.retry_after_seconds == 12
        assert copied.event_code == limiter_module.EVENT_LIMITED_SOURCE
        assert str(copied) == gate.RATE_LIMITED_ERROR


def test_refused_error_is_an_unavailable_error_and_keeps_its_codes():
    error = gate.AuthenticationRefusedError(gate.UNAVAILABLE_CAPACITY, "capacity_exceeded")

    assert isinstance(error, AuthenticationUnavailableError)
    assert error.code == gate.UNAVAILABLE_CAPACITY
    assert error.event_code == "capacity_exceeded"
    assert error.external_code == "temporarily_unavailable"

    copied = pickle.loads(pickle.dumps(error))
    assert copied.code == gate.UNAVAILABLE_CAPACITY
    assert copied.event_code == "capacity_exceeded"


@pytest.mark.parametrize(
    "store_answer, code, event_code",
    [
        (StoreDecision(STORE_CAPACITY_FULL), gate.UNAVAILABLE_CAPACITY, limiter_module.EVENT_CAPACITY_EXCEEDED),
        (StoreUnavailableError("synthetic"), gate.UNAVAILABLE_RATE_LIMITER, limiter_module.EVENT_PROVIDER_ERROR),
        (StoreCommitUnknownError("synthetic"), gate.UNAVAILABLE_RATE_LIMITER, limiter_module.EVENT_COMMIT_UNKNOWN),
    ],
)
def test_refused_attempts_raise_unavailable_and_do_no_work(monkeypatch, store_answer, code, event_code):
    store = FakeStore([store_answer])
    scene = Scene(monkeypatch, store, AuthenticateSpy())

    with pytest.raises(gate.AuthenticationRefusedError) as error:
        run_gate(scene)

    assert isinstance(error.value, AuthenticationUnavailableError)
    assert error.value.code == code
    assert error.value.event_code == event_code
    assert error.value.external_code == "temporarily_unavailable"
    assert_no_work(scene)


# ALLOWED ATTEMPTS


def test_allowed_attempt_runs_authenticate_once_and_returns_its_outcome(monkeypatch):
    store = FakeStore()
    spy = AuthenticateSpy()
    scene = Scene(monkeypatch, store, spy)

    outcome = run_gate(scene)

    assert outcome is SUCCESS
    assert len(spy.calls) == 1
    identifier, password, directory, auth, config = spy.calls[0]
    assert identifier == KNOWN
    assert password == PASSWORD
    assert directory is scene.directory
    assert auth is scene.auth
    assert config is STANDARD_CONFIG


def test_lease_is_released_after_a_successful_attempt(monkeypatch):
    store = FakeStore()
    scene = Scene(monkeypatch, store, AuthenticateSpy())

    run_gate(scene)

    assert len(store.release_calls) == 1
    assert store.release_calls[0][1] == store.reserve_calls[0].lease_id


@pytest.mark.parametrize(
    "error",
    [
        AuthenticationUnavailableError("database"),
        PasswordConfigError("synthetic configuration failure"),
        RuntimeError("synthetic failure"),
    ],
)
def test_lease_is_released_after_an_error_of_authenticate(monkeypatch, error):
    store = FakeStore()
    scene = Scene(monkeypatch, store, AuthenticateSpy(error=error))

    with pytest.raises(type(error)):
        run_gate(scene)

    assert len(store.release_calls) == 1


def test_lease_that_expired_during_the_operation_refuses_even_a_success(monkeypatch):
    store = FakeStore()
    clock = FixedClock(NOW)

    def advance_past_lease():
        clock.value = NOW + timedelta(seconds=DEVELOPMENT_PASSWORD_LOGIN_POLICY.lease_seconds + 1)

    spy = AuthenticateSpy(action=advance_past_lease)
    scene = Scene(monkeypatch, store, spy, clock=clock)

    with pytest.raises(gate.AuthenticationRefusedError) as error:
        run_gate(scene)

    assert error.value.code == gate.UNAVAILABLE_LEASE_EXPIRED
    assert error.value.event_code == limiter_module.EVENT_LEASE_EXPIRED
    assert len(spy.calls) == 1
    assert len(store.release_calls) == 1


def test_known_and_unknown_identifiers_get_identical_limiter_calls(monkeypatch):
    results = []
    for identifier in (KNOWN, UNKNOWN):
        store = FakeStore()
        scene = Scene(monkeypatch, store, AuthenticateSpy())
        run_gate(scene, identifier=identifier)

        shape = []
        for counter in store.reserve_calls[0].counters:
            shape.append((counter.dimension, counter.max_attempts, counter.window_end))
        # The order follows the bucket ids, which differ per identifier
        results.append((sorted(shape), store.reserve_calls[0].pool, len(store.release_calls)))

    assert results[0] == results[1]


def test_known_and_unknown_identifiers_get_identical_refusals(monkeypatch):
    errors = []
    for identifier in (KNOWN, UNKNOWN):
        store = FakeStore([StoreDecision(STORE_LIMITED, dimension="account_source", retry_after_seconds=30)])
        scene = Scene(monkeypatch, store, AuthenticateSpy())
        with pytest.raises(gate.AuthenticationRateLimitedError) as error:
            run_gate(scene, identifier=identifier)
        errors.append((error.value.external_code, error.value.retry_after_seconds, error.value.event_code, str(error.value)))

    assert errors[0] == errors[1]


# INPUT CHECKS


@pytest.mark.parametrize("identifier", [None, "", "no-at-sign.example.com", " spaced @example.com", 12, b"user@example.com"])
def test_invalid_identifier_is_rejected_without_limiter_or_work(monkeypatch, identifier):
    store = FakeStore()
    spy = AuthenticateSpy()
    scene = Scene(monkeypatch, store, spy)

    outcome = run_gate(scene, identifier=identifier)

    assert outcome.reason == REASON_INVALID_INPUT
    assert outcome.result is None
    assert store.reserve_calls == []
    assert_no_work(scene)


def test_wrong_configuration_is_refused_first(monkeypatch):
    store = FakeStore()
    scene = Scene(monkeypatch, store, AuthenticateSpy())

    with pytest.raises(PasswordConfigError):
        run_gate(scene, config="default")

    # A wrong source is not reported before the configuration
    with pytest.raises(PasswordConfigError):
        gate.authenticate_with_rate_limit(
            KNOWN, PASSWORD, "192.0.2.10", scene.limiter, scene.directory, scene.auth, "default"
        )
    assert store.reserve_calls == []
    assert_no_work(scene)


def test_wrong_source_type_is_refused(monkeypatch):
    store = FakeStore()
    scene = Scene(monkeypatch, store, AuthenticateSpy())

    with pytest.raises(TypeError):
        run_gate(scene, source="192.0.2.10")
    assert store.reserve_calls == []
    assert_no_work(scene)


def test_wrong_limiter_type_is_refused(monkeypatch):
    spy = AuthenticateSpy()
    store = FakeStore()
    scene = Scene(monkeypatch, store, spy)
    source = trusted_source_from_ingress_address("192.0.2.10")

    with pytest.raises(TypeError):
        gate.authenticate_with_rate_limit(
            KNOWN, PASSWORD, source, object(), scene.directory, scene.auth, STANDARD_CONFIG
        )
    assert_no_work(scene)


def test_limiter_of_another_purpose_is_refused(monkeypatch):
    mfa_policy = policy.RateLimitPolicy(
        purpose=policy.PURPOSE_MFA_VERIFY,
        rules=DEVELOPMENT_PASSWORD_LOGIN_POLICY.rules,
        capacity=DEVELOPMENT_PASSWORD_LOGIN_POLICY.capacity,
        lease_seconds=DEVELOPMENT_PASSWORD_LOGIN_POLICY.lease_seconds,
        max_store_attempts=DEVELOPMENT_PASSWORD_LOGIN_POLICY.max_store_attempts,
        backoff_base_seconds=DEVELOPMENT_PASSWORD_LOGIN_POLICY.backoff_base_seconds,
        backoff_cap_seconds=DEVELOPMENT_PASSWORD_LOGIN_POLICY.backoff_cap_seconds,
        retention_grace_seconds=DEVELOPMENT_PASSWORD_LOGIN_POLICY.retention_grace_seconds,
    )
    store = FakeStore()
    limiter = make_limiter(store, policy_value=mfa_policy)
    spy = AuthenticateSpy()
    monkeypatch.setattr(gate, "authenticate_password", spy)
    source = trusted_source_from_ingress_address("192.0.2.10")

    with pytest.raises(TypeError):
        gate.authenticate_with_rate_limit(
            KNOWN, PASSWORD, source, limiter, ConnectSpy(), ConnectSpy(), STANDARD_CONFIG
        )
    assert store.reserve_calls == []
    assert spy.calls == []


def test_capacity_pool_follows_the_hashing_profile(monkeypatch):
    pools = []
    for config in (STANDARD_CONFIG, STRONG_CONFIG):
        store = FakeStore()
        scene = Scene(monkeypatch, store, AuthenticateSpy())
        run_gate(scene, config=config)
        pools.append(store.reserve_calls[0].pool)

    assert pools == [policy.POOL_ARGON2ID_STANDARD, policy.POOL_ARGON2ID_STRONG]


def test_get_capacity_pool_refuses_a_non_config():
    with pytest.raises(PasswordConfigError):
        gate.get_capacity_pool("standard")


# STATIC CHECKS OF THE WHOLE PACKAGE


def parse_package():
    trees = {}
    for path in sorted(CARELOG_ROOT.rglob("*.py")):
        relative = path.relative_to(REPO_ROOT).as_posix()
        trees[relative] = ast.parse(path.read_text(encoding="utf-8"), filename=relative)
    return trees


def collect_docstring_ids(tree):
    ids = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = node.body
            if len(body) > 0 and isinstance(body[0], ast.Expr):
                value = body[0].value
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    ids.add(id(value))
    return ids


def references_name(tree, name):
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == name:
            return True
        if isinstance(node, ast.Attribute) and node.attr == name:
            return True
        if isinstance(node, ast.alias) and node.name == name:
            return True
    return False


def imports_password_authentication(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.module is not None and node.module.endswith("password_authentication"):
                return True
            if node.module == "carelog.security":
                for alias in node.names:
                    if alias.name == "password_authentication":
                        return True
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.endswith("password_authentication"):
                    return True
    return False


ALLOWED_AUTHENTICATE_MODULES = (
    "carelog/security/password_authentication.py",
    "carelog/security/authentication_gate.py",
)


def test_only_the_gate_references_authenticate_password():
    trees = parse_package()
    referencing = []
    for relative, tree in trees.items():
        if references_name(tree, "authenticate_password"):
            referencing.append(relative)

    # Only the defining module and the gate may reference it
    for relative in referencing:
        assert relative in ALLOWED_AUTHENTICATE_MODULES, relative
    assert "carelog/security/authentication_gate.py" in referencing


def test_password_authentication_still_defines_the_sec16_function():
    tree = parse_package()["carelog/security/password_authentication.py"]
    defined = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            defined.append(node.name)
    assert "authenticate_password" in defined


def test_no_api_module_imports_password_authentication():
    trees = parse_package()
    for relative, tree in trees.items():
        if relative.startswith("carelog/api/"):
            assert imports_password_authentication(tree) is False, relative


FORWARDING_HEADERS = ("x-forwarded-for", "forwarded", "x-real-ip")


def test_no_module_reads_forwarding_headers_in_code():
    trees = parse_package()
    for relative, tree in trees.items():
        docstrings = collect_docstring_ids(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if id(node) in docstrings:
                    continue
                assert node.value.lower() not in FORWARDING_HEADERS, relative


def test_no_api_route_path_contains_login():
    trees = parse_package()
    for relative, tree in trees.items():
        if not relative.startswith("carelog/api/"):
            continue
        docstrings = collect_docstring_ids(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if id(node) in docstrings:
                    continue
                if node.value.startswith("/"):
                    assert "login" not in node.value.lower(), relative


# ACCOUNT LIMIT KEY (coarse key of the limiter, review finding B1)

# Variants that the database lower() or Python lower() treat differently.
# Each group must give one account key.
ADMIN_VARIANTS = (
    "admİn@example.com",
    "ADMIN@EXAMPLE.COM",
    "Admin@Example.com",
    "admin@example.com",
    "ADMİN@example.com",
)
SIGMA_VARIANTS = (
    "σος@example.com",
    "σοσ@example.com",
    "ΣΟΣ@example.com",
    "ΣΟΣ@EXAMPLE.COM",
)
KELVIN_VARIANTS = (
    "Keyuser@example.com",
    "keyuser@example.com",
    "KEYUSER@EXAMPLE.COM",
)
ATTEMPT_BOUND = 20
ACCOUNT_MINUTE_LIMIT = 5


class AccountCountingStore:
    # Counts every bucket like a real provider. Only a full account counter is
    # refused, so a test sees the account limit and nothing else.
    def __init__(self):
        self.counts = {}
        self.release_calls = []

    def reserve(self, request):
        for counter in request.counters:
            if counter.dimension == policy.DIMENSION_ACCOUNT:
                count = self.counts.get(counter.bucket_id, 0)
                if count >= counter.max_attempts:
                    return StoreDecision(
                        STORE_LIMITED, dimension=policy.DIMENSION_ACCOUNT, retry_after_seconds=60
                    )
        for counter in request.counters:
            self.counts[counter.bucket_id] = self.counts.get(counter.bucket_id, 0) + 1
        return StoreDecision(STORE_ALLOWED)

    def release(self, pool, lease_id):
        self.release_calls.append((pool, lease_id))


def test_letter_and_dotted_i_variants_give_the_same_account_key():
    expected = gate.get_account_limit_key("admin@example.com")
    assert expected is not None
    for identifier in ADMIN_VARIANTS:
        assert gate.get_account_limit_key(identifier) == expected, identifier


def test_greek_sigma_variants_give_the_same_account_key():
    expected = gate.get_account_limit_key(SIGMA_VARIANTS[0])
    assert expected is not None
    for identifier in SIGMA_VARIANTS:
        assert gate.get_account_limit_key(identifier) == expected, identifier


def test_kelvin_sign_gives_the_ascii_account_key():
    expected = gate.get_account_limit_key("keyuser@example.com")
    assert expected is not None
    for identifier in KELVIN_VARIANTS:
        assert gate.get_account_limit_key(identifier) == expected, identifier


def test_uppercase_ascii_gives_the_lowercase_key():
    assert gate.get_account_limit_key("USER@EXAMPLE.COM") == gate.get_account_limit_key("user@example.com")


def test_different_real_addresses_still_have_different_keys():
    pairs = (
        ("admin@example.com", "admin2@example.com"),
        ("first.user@example.com", "second.user@example.com"),
        ("admin@example.com", "admin@example.org"),
    )
    for first, second in pairs:
        assert gate.get_account_limit_key(first) != gate.get_account_limit_key(second)


@pytest.mark.parametrize(
    "identifier",
    [None, "", "no-at-sign.example.com", " spaced @example.com", 12, b"user@example.com"],
)
def test_unusable_identifiers_have_no_account_key(identifier):
    assert gate.get_account_limit_key(identifier) is None


def test_limiter_receives_the_coarse_account_key(monkeypatch):
    received = []

    def recording_admit(self, *, account_key, source, pool):
        received.append(account_key)
        return limiter_module.AdmissionDecision(
            limiter_module.KIND_CAPACITY_EXCEEDED, limiter_module.EVENT_CAPACITY_EXCEEDED
        )

    monkeypatch.setattr(limiter_module.DistributedRateLimiter, "admit", recording_admit)
    scene = Scene(monkeypatch, FakeStore(), AuthenticateSpy())
    expected = gate.get_account_limit_key("admin@example.com")

    for identifier in ADMIN_VARIANTS:
        with pytest.raises(gate.AuthenticationRefusedError):
            run_gate(scene, identifier=identifier)

    assert len(received) == len(ADMIN_VARIANTS)
    for key in received:
        assert key == expected
    assert_no_work(scene)


def test_limit_reached_for_one_variant_is_reached_for_all_variants(monkeypatch):
    store = AccountCountingStore()
    scene = Scene(monkeypatch, store, AuthenticateSpy())

    allowed_count = 0
    refused = False
    for index in range(ATTEMPT_BOUND):
        source = trusted_source_from_ingress_address("192.0.2.%d" % (index + 1))
        try:
            run_gate(scene, identifier=ADMIN_VARIANTS[0], source=source)
        except gate.AuthenticationRateLimitedError as error:
            refused = True
            assert error.event_code == limiter_module.EVENT_LIMITED_ACCOUNT
            break
        allowed_count += 1

    assert refused
    assert allowed_count == ACCOUNT_MINUTE_LIMIT
    assert len(scene.spy.calls) == allowed_count

    for index, identifier in enumerate(ADMIN_VARIANTS[1:]):
        source = trusted_source_from_ingress_address("192.0.2.%d" % (100 + index))
        with pytest.raises(gate.AuthenticationRateLimitedError) as error:
            run_gate(scene, identifier=identifier, source=source)
        assert error.value.event_code == limiter_module.EVENT_LIMITED_ACCOUNT

    assert len(scene.spy.calls) == allowed_count


# LEASE LIVENESS BEFORE RELEASE (review finding N3)


def test_lease_is_checked_before_it_is_released(monkeypatch):
    events = []
    original_is_live = limiter_module.DistributedRateLimiter.lease_is_live
    original_release = limiter_module.DistributedRateLimiter.release

    def recording_is_live(self, lease):
        events.append("lease_is_live")
        return original_is_live(self, lease)

    def recording_release(self, lease):
        events.append("release")
        return original_release(self, lease)

    def record_authenticate():
        events.append("authenticate")

    monkeypatch.setattr(limiter_module.DistributedRateLimiter, "lease_is_live", recording_is_live)
    monkeypatch.setattr(limiter_module.DistributedRateLimiter, "release", recording_release)
    scene = Scene(monkeypatch, FakeStore(), AuthenticateSpy(action=record_authenticate))

    outcome = run_gate(scene)

    assert outcome is SUCCESS
    assert events == ["authenticate", "lease_is_live", "release"]


def test_release_still_happens_when_authenticate_raises(monkeypatch):
    events = []
    original_release = limiter_module.DistributedRateLimiter.release

    def recording_is_live(self, lease):
        events.append("lease_is_live")
        return True

    def recording_release(self, lease):
        events.append("release")
        return original_release(self, lease)

    def record_authenticate():
        events.append("authenticate")

    monkeypatch.setattr(limiter_module.DistributedRateLimiter, "lease_is_live", recording_is_live)
    monkeypatch.setattr(limiter_module.DistributedRateLimiter, "release", recording_release)
    store = FakeStore()
    error = RuntimeError("synthetic failure")
    scene = Scene(monkeypatch, store, AuthenticateSpy(error=error, action=record_authenticate))

    with pytest.raises(RuntimeError):
        run_gate(scene)

    assert events == ["authenticate", "release"]
    assert len(store.release_calls) == 1
