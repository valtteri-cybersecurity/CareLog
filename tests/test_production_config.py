"""Tests for production configuration, secrets, startup gate and credentials.

All values are synthetic. No test connects to a real database: psycopg.connect
is replaced by a recorder in every test that reaches a connection call.
"""

import hashlib
import logging
import os
import subprocess
import threading
from datetime import datetime
from datetime import timedelta
from datetime import timezone
from pathlib import Path

import psycopg
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from carelog.api import dependencies
from carelog.api import main as main_module
from carelog.api.main import app
from carelog.api.startup_gate import STARTUP_CHECKED_ATTRIBUTE
from carelog.api.startup_gate import record_startup_check
from carelog.config import startup
from carelog.config.errors import ConfigurationError
from carelog.config.errors import CredentialError
from carelog.config.errors import DatabaseConnectionError
from carelog.config.errors import StartupSecurityError
from carelog.config.runtime_mode import get_runtime_mode
from carelog.database import database_settings
from carelog.database import postgres_connection
from carelog.database.database_settings import DatabaseSecret
from carelog.database.database_settings import load_production_database_settings
from carelog.database.workload_credentials import WorkloadCredential
from carelog.database.workload_credentials import get_checked_credential
from carelog.database.workload_credentials import utc_now
from carelog.security.dev_key_provider import DevKeyProvider
from tests.environment_isolation import clean_ambient_environment
from tests.environment_isolation import is_ambient_name

SYNTHETIC_HOST = "db.example.internal"
SYNTHETIC_USER = "carelog_app"
SYNTHETIC_PASSWORD = "synthetic-runtime-pass-0001"
SYNTHETIC_DEV_PASSWORD = "synthetic-dev-pass-0001"
SHORT_PASSWORD = "short-pass-0001"
PATH_MARKER = "secret-path-marker-0001"
DEV_USER_MARKER = "synthetic-dev-user-0001"
TOKEN = "synthetic-iam-token-0001"

SYNTHETIC_PEM = (
    "-----BEGIN CERTIFICATE-----\n"
    "c3ludGhldGljLXJvb3QtY2VydGlmaWNhdGUtZm9yLWNvbmZpZy10ZXN0cw==\n"
    "-----END CERTIFICATE-----\n"
)
SYNTHETIC_PEM_FINGERPRINT = hashlib.sha256(SYNTHETIC_PEM.encode("ascii")).hexdigest()

# Captured before any fixture changes the constant, to test the shipped default.
SHIPPED_ROOT_FINGERPRINTS = database_settings.PRODUCTION_APPROVED_ROOT_FINGERPRINTS

DEV_ENV_TEXT = (
    "CARELOG_PG_HOST=127.0.0.1\n"
    "CARELOG_PG_PORT=5433\n"
    "CARELOG_PG_DATABASE=carelog\n"
    "CARELOG_PG_USER=carelog_app\n"
    "CARELOG_PG_PASSWORD=" + SYNTHETIC_DEV_PASSWORD + "\n"
)

IAM_CHANGES = {
    "CARELOG_PG_PASSWORD": None,
    "CARELOG_PG_AUTH_MODE": "iam-token",
}

# The platform credentials are accepted only when all three Lambda variables
# are present, so the shared Lambda fixture sets all of them.
LAMBDA_CHANGES = {
    "AWS_LAMBDA_FUNCTION_NAME": "carelog-api",
    "AWS_LAMBDA_RUNTIME_API": "synthetic-runtime-api-0001",
    "LAMBDA_TASK_ROOT": "/var/task",
}
TEMPORARY_AWS_CHANGES = {
    "AWS_ACCESS_KEY_ID": "ASIASYNTHETICKEY0001",
    "AWS_SECRET_ACCESS_KEY": "synthetic-aws-secret-0001",
    "AWS_SESSION_TOKEN": "synthetic-aws-session-0001",
}

NOW = datetime(2026, 12, 5, 12, 0, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch, tmp_path):
    # Every test starts without any CARELOG_*, AWS_*, PG* or GITHUB_*
    # variable and without a name that the production check refuses (for
    # example GITHUB_REPOSITORY_OWNER of GitHub Actions), so the process
    # environment of the test run cannot change a result. A test sets what
    # it needs. The .env file is absent unless a test creates one.
    clean_ambient_environment(monkeypatch)
    monkeypatch.setattr(postgres_connection, "ENV_FILE", tmp_path / "absent.env")


@pytest.fixture(autouse=True)
def approve_synthetic_root(monkeypatch):
    # Production needs an approved root file. Tests use SYNTHETIC_PEM, so its
    # fingerprint is approved here. Tests of the approval rule replace it.
    monkeypatch.setattr(
        database_settings,
        "PRODUCTION_APPROVED_ROOT_FINGERPRINTS",
        frozenset({SYNTHETIC_PEM_FINGERPRINT}),
    )


def write_file_bytes(path, content):
    path.write_bytes(content)
    os.chmod(path, 0o644)
    return path


@pytest.fixture
def root_cert(tmp_path):
    return write_file_bytes(tmp_path / "root-ca.pem", SYNTHETIC_PEM.encode("ascii"))


def file_fingerprint(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class ConnectRecorder:
    """Replaces psycopg.connect and records the keyword arguments."""

    def __init__(self, error=None):
        self.calls = []
        self.error = error

    def connect(self, **kwargs):
        self.calls.append(kwargs)
        if self.error is not None:
            raise self.error
        return "fake-connection"


def install_connect_recorder(monkeypatch, error=None):
    recorder = ConnectRecorder(error=error)
    monkeypatch.setattr(postgres_connection.psycopg, "connect", recorder.connect)
    return recorder


def make_production_environ(root_cert, changes=None):
    environ = {
        "CARELOG_ENV": "production",
        "CARELOG_PG_HOST": SYNTHETIC_HOST,
        "CARELOG_PG_PORT": "5432",
        "CARELOG_PG_DATABASE": "carelog",
        "CARELOG_PG_USER": SYNTHETIC_USER,
        "CARELOG_PG_PASSWORD": SYNTHETIC_PASSWORD,
        "CARELOG_PG_SSLMODE": "verify-full",
        "CARELOG_PG_SSLROOTCERT": str(root_cert),
    }
    if changes is not None:
        for name in changes:
            value = changes[name]
            if value is None:
                environ.pop(name, None)
            else:
                environ[name] = value
    return environ


def set_environment(monkeypatch, environ):
    for name in environ:
        monkeypatch.setenv(name, environ[name])


def use_development_env_file(monkeypatch, tmp_path, extra_text=""):
    env_file = tmp_path / "dev.env"
    env_file.write_text(DEV_ENV_TEXT + extra_text)
    monkeypatch.setattr(postgres_connection, "ENV_FILE", env_file)
    return env_file


class FakeTestKeyProvider:
    provider_id = "test-x"


class FakeProductionKeyProvider:
    provider_id = "prod-kms-x"


class SubclassOfProductionKeyProvider(FakeProductionKeyProvider):
    pass


APPROVED_FAKE_PROVIDERS = {"prod-kms-x": FakeProductionKeyProvider}


def read_blockers(environ, key_provider=None, approved_providers=None):
    # The default allowlist approves FakeProductionKeyProvider, so that a test
    # only sees the blocker it is about. Tests of the allowlist pass their own.
    if approved_providers is None:
        approved_providers = APPROVED_FAKE_PROVIDERS
    with pytest.raises(StartupSecurityError) as exc:
        startup.check_production_startup(
            environ=environ,
            key_provider=key_provider,
            approved_providers=approved_providers,
        )
    return exc.value.blockers


def run_with_timeout(function, *args):
    # A file that blocks would hang the test. The thread lets the test fail
    # after a fixed time instead.
    outcome = []

    def target():
        try:
            outcome.append(("ok", function(*args)))
        except Exception as error:
            outcome.append(("error", error))

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(5)
    if thread.is_alive():
        pytest.fail("loading the root certificate did not finish")
    return outcome[0]


class FixedCredentialProvider:
    def __init__(self, credential):
        self.credential = credential
        self.calls = 0

    def get_credential(self, now):
        self.calls = self.calls + 1
        return self.credential


class RaisingCredentialProvider:
    def get_credential(self, now):
        raise RuntimeError("synthetic-provider-detail-0001")


class WrongTypeCredentialProvider:
    def get_credential(self, now):
        return "synthetic-token-text-0001"


class CountingCredentialProvider:
    def __init__(self):
        self.calls = 0

    def get_credential(self, now):
        self.calls = self.calls + 1
        token = "synthetic-iam-token-000" + str(self.calls)
        return WorkloadCredential(
            token=token,
            expires_at=utc_now() + timedelta(minutes=30),
        )


def make_fake_dotenv(settings, calls):
    def fake_dotenv_values(path):
        calls.append(path)
        return settings

    return fake_dotenv_values


# ---------------------------------------------------------------------------
# 1. Missing or invalid production configuration
# ---------------------------------------------------------------------------


def test_shipped_root_allowlist_is_empty():
    # Production must fail closed until a root file has been reviewed.
    assert SHIPPED_ROOT_FINGERPRINTS == frozenset()


def test_valid_production_settings_load(root_cert):
    environ = make_production_environ(root_cert)

    settings = load_production_database_settings(environ)

    assert settings.host == SYNTHETIC_HOST
    assert settings.sslmode == "verify-full"
    assert settings.sslrootcert == str(root_cert)
    assert settings.connect_timeout == 10


def test_unapproved_root_fails_closed_by_default(monkeypatch, root_cert):
    monkeypatch.setattr(database_settings, "PRODUCTION_APPROVED_ROOT_FINGERPRINTS", frozenset())
    environ = make_production_environ(root_cert)

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.ROOT_NOT_APPROVED_ERROR


def test_explicit_empty_root_allowlist_fails_closed(root_cert):
    environ = make_production_environ(root_cert)

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ, approved_root_fingerprints=frozenset())

    assert str(exc.value) == database_settings.ROOT_NOT_APPROVED_ERROR


@pytest.mark.parametrize(
    "name",
    [
        "CARELOG_PG_HOST",
        "CARELOG_PG_PORT",
        "CARELOG_PG_DATABASE",
        "CARELOG_PG_USER",
        "CARELOG_PG_PASSWORD",
    ],
)
def test_missing_required_setting_is_refused(root_cert, name):
    environ = make_production_environ(root_cert, changes={name: None})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.MISSING_SETTING_ERROR + name


@pytest.mark.parametrize(
    "port",
    ["0", "65536", "-1", "abc", "1.5", "5432 ", "54 32", "١٢٣"],
)
def test_invalid_port_is_refused(root_cert, port):
    environ = make_production_environ(root_cert, changes={"CARELOG_PG_PORT": port})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.INVALID_SETTING_ERROR + "CARELOG_PG_PORT"


@pytest.mark.parametrize("sslmode", ["disable", "allow", "prefer", "require", "verify-ca", None])
def test_sslmode_other_than_verify_full_is_refused(root_cert, sslmode):
    environ = make_production_environ(root_cert, changes={"CARELOG_PG_SSLMODE": sslmode})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.SSLMODE_ERROR


def test_missing_sslrootcert_is_refused(root_cert):
    environ = make_production_environ(root_cert, changes={"CARELOG_PG_SSLROOTCERT": None})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.SSLROOTCERT_REQUIRED_ERROR


def test_relative_sslrootcert_is_refused(root_cert):
    environ = make_production_environ(root_cert, changes={"CARELOG_PG_SSLROOTCERT": "certs/root-ca.pem"})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.ROOT_PATH_ERROR


def test_system_sslrootcert_is_refused(root_cert):
    environ = make_production_environ(root_cert, changes={"CARELOG_PG_SSLROOTCERT": "system"})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.SYSTEM_ROOT_ERROR


def test_nonexistent_sslrootcert_is_refused(root_cert, tmp_path):
    missing = tmp_path / ("missing-root-" + PATH_MARKER + ".pem")
    environ = make_production_environ(root_cert, changes={"CARELOG_PG_SSLROOTCERT": str(missing)})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.ROOT_FILE_ERROR


def test_directory_sslrootcert_is_refused(root_cert, tmp_path):
    environ = make_production_environ(root_cert, changes={"CARELOG_PG_SSLROOTCERT": str(tmp_path)})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.ROOT_FILE_ERROR


def test_symlink_sslrootcert_is_refused(root_cert, tmp_path):
    link = tmp_path / "linked-root.pem"
    os.symlink(root_cert, link)
    environ = make_production_environ(root_cert, changes={"CARELOG_PG_SSLROOTCERT": str(link)})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.ROOT_FILE_ERROR


def test_fifo_sslrootcert_is_refused_without_hanging(root_cert, tmp_path):
    fifo = tmp_path / "root-fifo.pem"
    os.mkfifo(fifo)
    environ = make_production_environ(root_cert, changes={"CARELOG_PG_SSLROOTCERT": str(fifo)})

    outcome = run_with_timeout(load_production_database_settings, environ)

    assert outcome[0] == "error"
    assert type(outcome[1]) is ConfigurationError
    assert str(outcome[1]) == database_settings.ROOT_FILE_ERROR


@pytest.mark.parametrize("mode", [0o664, 0o666, 0o646])
def test_group_or_world_writable_root_is_refused(root_cert, mode):
    os.chmod(root_cert, mode)
    environ = make_production_environ(root_cert)

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.ROOT_FILE_ERROR


def test_empty_sslrootcert_is_refused(root_cert, tmp_path):
    empty = write_file_bytes(tmp_path / "empty-root.pem", b"")
    environ = make_production_environ(root_cert, changes={"CARELOG_PG_SSLROOTCERT": str(empty)})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.ROOT_CONTENT_ERROR


def test_non_pem_sslrootcert_is_refused(root_cert, tmp_path):
    text_file = write_file_bytes(tmp_path / "not-a-certificate.pem", b"this file holds plain text only\n")
    environ = make_production_environ(root_cert, changes={"CARELOG_PG_SSLROOTCERT": str(text_file)})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.ROOT_CONTENT_ERROR


def test_oversized_sslrootcert_is_refused(root_cert, tmp_path):
    content = b"-----BEGIN CERTIFICATE-----" + b"A" * database_settings.MAX_ROOT_CERTIFICATE_BYTES
    big_file = write_file_bytes(tmp_path / "big-root.pem", content)
    environ = make_production_environ(root_cert, changes={"CARELOG_PG_SSLROOTCERT": str(big_file)})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.ROOT_CONTENT_ERROR


def test_root_with_too_many_certificates_is_refused(monkeypatch, tmp_path):
    content = (SYNTHETIC_PEM * (database_settings.MAX_ROOT_CERTIFICATES + 1)).encode("ascii")
    many = write_file_bytes(tmp_path / "many-root.pem", content)
    monkeypatch.setattr(
        database_settings,
        "PRODUCTION_APPROVED_ROOT_FINGERPRINTS",
        frozenset({file_fingerprint(many)}),
    )
    environ = make_production_environ(many, changes={"CARELOG_PG_SSLROOTCERT": str(many)})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    # The approval is correct, so the count check is the reason for refusal.
    assert str(exc.value) == database_settings.ROOT_CONTENT_ERROR


def test_root_with_maximum_certificates_is_accepted(monkeypatch, tmp_path):
    content = (SYNTHETIC_PEM * database_settings.MAX_ROOT_CERTIFICATES).encode("ascii")
    many = write_file_bytes(tmp_path / "max-root.pem", content)
    monkeypatch.setattr(
        database_settings,
        "PRODUCTION_APPROVED_ROOT_FINGERPRINTS",
        frozenset({file_fingerprint(many)}),
    )
    environ = make_production_environ(many, changes={"CARELOG_PG_SSLROOTCERT": str(many)})

    settings = load_production_database_settings(environ)

    assert settings.sslrootcert == str(many)


def test_unapproved_system_bundle_like_root_is_refused(root_cert, tmp_path):
    # A file that looks like a public root bundle is refused when its bytes
    # are not in the approved allowlist.
    bundle = write_file_bytes(tmp_path / "bundle.pem", (SYNTHETIC_PEM * 3).encode("ascii"))
    environ = make_production_environ(root_cert, changes={"CARELOG_PG_SSLROOTCERT": str(bundle)})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.ROOT_NOT_APPROVED_ERROR


@pytest.mark.parametrize(
    "host",
    ["localhost", "LOCALHOST", "api.localhost", "127.0.0.1", "127.0.0.2", "::1", "0.0.0.0"],
)
def test_local_host_is_refused(root_cert, host):
    environ = make_production_environ(root_cert, changes={"CARELOG_PG_HOST": host})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.PRODUCTION_HOST_ERROR


def test_env_file_is_not_read_in_production(monkeypatch, root_cert, tmp_path):
    use_development_env_file(monkeypatch, tmp_path)
    calls = []

    def fail_if_called():
        calls.append("load_postgres_config")
        raise AssertionError("the .env file must not be read in production")

    monkeypatch.setattr(postgres_connection, "load_postgres_config", fail_if_called)
    recorder = install_connect_recorder(monkeypatch)
    environ = make_production_environ(root_cert, changes={"CARELOG_PG_HOST": None})
    set_environment(monkeypatch, environ)

    with pytest.raises(ConfigurationError):
        postgres_connection.load_database_settings()
    with pytest.raises(ConfigurationError):
        postgres_connection.get_postgres_connection()

    assert calls == []
    assert recorder.calls == []


# ---------------------------------------------------------------------------
# 1b. PG* libpq variables are refused in production (regression)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    ["PGSSLMODE", "PGSSLMINPROTOCOLVERSION", "PGGSSENCMODE", "PGSERVICE", "PGHOSTADDR", "pgfoo"],
)
def test_pg_prefixed_variable_is_refused_in_production(root_cert, name):
    environ = make_production_environ(root_cert, changes={name: "synthetic-libpq-value-0001"})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.LIBPQ_VARIABLE_ERROR


def test_pg_prefixed_variable_is_allowed_in_development(monkeypatch, tmp_path):
    monkeypatch.setenv("CARELOG_ENV", "development")
    monkeypatch.setenv("PGSSLMODE", "require")
    use_development_env_file(monkeypatch, tmp_path)
    recorder = install_connect_recorder(monkeypatch)

    postgres_connection.get_postgres_connection()

    assert len(recorder.calls) == 1


# ---------------------------------------------------------------------------
# 2. Missing or invalid secrets and credentials
# ---------------------------------------------------------------------------


def test_short_password_is_refused(root_cert):
    environ = make_production_environ(root_cert, changes={"CARELOG_PG_PASSWORD": SHORT_PASSWORD})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.PRODUCTION_PASSWORD_ERROR


@pytest.mark.parametrize("password", ["not-a-real-password", "Not-A-Real-Password", "changeme"])
def test_weak_or_default_password_is_refused(root_cert, password):
    environ = make_production_environ(root_cert, changes={"CARELOG_PG_PASSWORD": password})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.PRODUCTION_PASSWORD_ERROR


def test_password_equal_to_user_is_refused(root_cert):
    user = "carelog_app_user_01"
    environ = make_production_environ(
        root_cert,
        changes={"CARELOG_PG_USER": user, "CARELOG_PG_PASSWORD": user},
    )

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.PRODUCTION_PASSWORD_ERROR


def test_iam_token_with_password_is_refused_in_production(root_cert):
    environ = make_production_environ(root_cert, changes={"CARELOG_PG_AUTH_MODE": "iam-token"})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.IAM_PASSWORD_ERROR


def test_iam_token_with_password_is_refused_in_development(tmp_path):
    config = {
        "CARELOG_PG_HOST": "127.0.0.1",
        "CARELOG_PG_PORT": "5433",
        "CARELOG_PG_DATABASE": "carelog",
        "CARELOG_PG_USER": "carelog_app",
        "CARELOG_PG_PASSWORD": SYNTHETIC_DEV_PASSWORD,
        "CARELOG_PG_AUTH_MODE": "iam-token",
    }

    with pytest.raises(ConfigurationError) as exc:
        database_settings.build_development_settings(config, {}, "development")

    assert str(exc.value) == database_settings.IAM_PASSWORD_ERROR


def test_iam_token_production_settings_have_no_secret(root_cert):
    environ = make_production_environ(root_cert, changes=IAM_CHANGES)

    settings = load_production_database_settings(environ)

    assert settings.auth_mode == "iam-token"
    assert settings.secret is None


def test_iam_token_without_provider_fails_closed(monkeypatch, root_cert):
    set_environment(monkeypatch, make_production_environ(root_cert, changes=IAM_CHANGES))
    recorder = install_connect_recorder(monkeypatch)

    with pytest.raises(CredentialError):
        postgres_connection.get_postgres_connection()

    assert recorder.calls == []


def test_iam_token_expired_credential_is_refused(monkeypatch, root_cert):
    set_environment(monkeypatch, make_production_environ(root_cert, changes=IAM_CHANGES))
    expired = WorkloadCredential(token=TOKEN, expires_at=utc_now() - timedelta(minutes=1))
    provider = FixedCredentialProvider(expired)
    recorder = install_connect_recorder(monkeypatch)

    with pytest.raises(CredentialError):
        postgres_connection.get_postgres_connection(credential_provider=provider)

    assert recorder.calls == []


def test_credential_about_to_expire_is_refused():
    soon = WorkloadCredential(token=TOKEN, expires_at=NOW + timedelta(seconds=30))

    with pytest.raises(CredentialError) as exc:
        get_checked_credential(FixedCredentialProvider(soon), now=NOW)

    assert str(exc.value) == "database credential is expired or about to expire"


def test_credential_at_skew_boundary_is_refused():
    boundary = WorkloadCredential(token=TOKEN, expires_at=NOW + timedelta(seconds=60))

    with pytest.raises(CredentialError):
        get_checked_credential(FixedCredentialProvider(boundary), now=NOW)


def test_credential_longer_than_maximum_lifetime_is_refused():
    too_long = WorkloadCredential(token=TOKEN, expires_at=NOW + timedelta(minutes=61))

    with pytest.raises(CredentialError) as exc:
        get_checked_credential(FixedCredentialProvider(too_long), now=NOW)

    assert str(exc.value) == "database credential lives longer than allowed"


def test_credential_at_maximum_lifetime_is_accepted():
    allowed = WorkloadCredential(token=TOKEN, expires_at=NOW + timedelta(minutes=59))

    credential = get_checked_credential(FixedCredentialProvider(allowed), now=NOW)

    assert credential.token == TOKEN


def test_valid_credential_is_accepted():
    valid = WorkloadCredential(token=TOKEN, expires_at=NOW + timedelta(minutes=10))
    provider = FixedCredentialProvider(valid)

    credential = get_checked_credential(provider, now=NOW)

    assert credential.token == TOKEN
    assert provider.calls == 1


def test_provider_exception_becomes_credential_error_without_chain():
    with pytest.raises(CredentialError) as exc:
        get_checked_credential(RaisingCredentialProvider(), now=NOW)

    assert exc.value.__cause__ is None
    assert exc.value.__context__ is None
    assert "synthetic-provider-detail-0001" not in str(exc.value)


def test_provider_wrong_type_is_refused():
    with pytest.raises(CredentialError):
        get_checked_credential(WrongTypeCredentialProvider(), now=NOW)


def test_credential_is_fetched_for_every_connection(monkeypatch, root_cert):
    set_environment(monkeypatch, make_production_environ(root_cert, changes=IAM_CHANGES))
    provider = CountingCredentialProvider()
    recorder = install_connect_recorder(monkeypatch)

    postgres_connection.get_postgres_connection(credential_provider=provider)
    postgres_connection.get_postgres_connection(credential_provider=provider)

    assert provider.calls == 2
    assert recorder.calls[0]["password"] == "synthetic-iam-token-0001"
    assert recorder.calls[1]["password"] == "synthetic-iam-token-0002"


# ---------------------------------------------------------------------------
# 3. Development identities, providers and AWS credentials
# ---------------------------------------------------------------------------


def test_dev_identity_blocks_production_startup(root_cert):
    environ = make_production_environ(root_cert, changes={"CARELOG_DEV_USER_ID": "1"})

    blockers = read_blockers(environ, key_provider=FakeProductionKeyProvider())

    # The unknown CARELOG_* name also counts as a role secret, and the
    # settings loader refuses it, so three codes are reported.
    assert blockers == ("dev-identity-present", "role-secrets-present", "database-settings-invalid")


def test_dev_identity_check_ignores_name_case(root_cert):
    environ = make_production_environ(root_cert, changes={"carelog_dev_user_id": "1"})

    blockers = read_blockers(environ, key_provider=FakeProductionKeyProvider())

    assert "dev-identity-present" in blockers


def test_get_current_user_id_refuses_when_process_is_production(monkeypatch):
    monkeypatch.setenv("CARELOG_ENV", "production")
    calls = []
    settings = {"CARELOG_ENV": "development", "CARELOG_DEV_USER_ID": "1"}
    monkeypatch.setattr(dependencies, "dotenv_values", make_fake_dotenv(settings, calls))

    with pytest.raises(HTTPException) as exc:
        dependencies.get_current_user_id()

    assert exc.value.status_code == 401
    assert exc.value.detail == "Authentication required"
    assert calls == []


def test_get_current_user_id_accepts_development_process(monkeypatch):
    monkeypatch.setenv("CARELOG_ENV", "development")
    settings = {"CARELOG_ENV": "development", "CARELOG_DEV_USER_ID": "7"}
    monkeypatch.setattr(dependencies, "dotenv_values", make_fake_dotenv(settings, []))

    assert dependencies.get_current_user_id() == 7


def test_missing_key_provider_blocks_production_startup(root_cert):
    environ = make_production_environ(root_cert)

    blockers = read_blockers(environ, key_provider=None)

    assert blockers == ("key-provider-missing",)


def test_dev_key_provider_is_not_approved(root_cert):
    environ = make_production_environ(root_cert)
    # DevKeyProvider can only be built from a checked development keyring.
    # object.__new__ creates the instance without running that check, which
    # is enough because the provider id is a constant.
    dev_provider = object.__new__(DevKeyProvider)
    approved = {"prod-kms-x": FakeProductionKeyProvider}

    blockers = read_blockers(environ, key_provider=dev_provider, approved_providers=approved)

    assert blockers == ("key-provider-not-approved",)


def test_test_prefixed_provider_is_not_approved_even_when_listed(root_cert):
    environ = make_production_environ(root_cert)
    approved = {"test-x": FakeTestKeyProvider}

    blockers = read_blockers(environ, key_provider=FakeTestKeyProvider(), approved_providers=approved)

    assert blockers == ("key-provider-not-approved",)


def test_unlisted_production_like_provider_is_not_approved(root_cert):
    environ = make_production_environ(root_cert)

    empty_blockers = read_blockers(
        environ,
        key_provider=FakeProductionKeyProvider(),
        approved_providers={},
    )
    other_blockers = read_blockers(
        environ,
        key_provider=FakeProductionKeyProvider(),
        approved_providers={"other-kms-y": FakeProductionKeyProvider},
    )

    assert empty_blockers == ("key-provider-not-approved",)
    assert other_blockers == ("key-provider-not-approved",)


def test_subclass_of_approved_provider_is_not_approved(root_cert):
    environ = make_production_environ(root_cert)

    blockers = read_blockers(
        environ,
        key_provider=SubclassOfProductionKeyProvider(),
        approved_providers=APPROVED_FAKE_PROVIDERS,
    )

    assert blockers == ("key-provider-not-approved",)


def test_fully_valid_production_startup_passes(root_cert):
    # Positive control of the gate: valid settings, an exactly approved
    # provider class and an explicitly approved root file.
    environ = make_production_environ(root_cert)
    approved_root = frozenset({file_fingerprint(root_cert)})

    mode = startup.check_production_startup(
        environ=environ,
        key_provider=FakeProductionKeyProvider(),
        approved_providers=APPROVED_FAKE_PROVIDERS,
        approved_root_fingerprints=approved_root,
    )

    assert mode == "production"


def test_unapproved_root_blocks_startup_even_with_valid_provider(monkeypatch, root_cert):
    monkeypatch.setattr(database_settings, "PRODUCTION_APPROVED_ROOT_FINGERPRINTS", frozenset())
    environ = make_production_environ(root_cert)

    blockers = read_blockers(
        environ,
        key_provider=FakeProductionKeyProvider(),
        approved_providers=APPROVED_FAKE_PROVIDERS,
    )

    assert blockers == ("database-settings-invalid",)


# ---------------------------------------------------------------------------
# 3b. AWS credential matrix
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    ["AWS_PROFILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE", "AWS_SECURITY_TOKEN"],
)
def test_forbidden_aws_setting_blocks_production_outside_lambda(root_cert, name):
    environ = make_production_environ(root_cert, changes={name: "synthetic-aws-setting-0001"})

    blockers = read_blockers(environ, key_provider=FakeProductionKeyProvider())

    assert "static-aws-credentials-present" in blockers


@pytest.mark.parametrize(
    "name",
    ["AWS_PROFILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE", "AWS_SECURITY_TOKEN"],
)
def test_forbidden_aws_setting_blocks_production_on_lambda(root_cert, name):
    changes = dict(LAMBDA_CHANGES)
    changes.update(TEMPORARY_AWS_CHANGES)
    changes[name] = "synthetic-aws-setting-0001"
    environ = make_production_environ(root_cert, changes=changes)

    blockers = read_blockers(environ, key_provider=FakeProductionKeyProvider())

    assert "static-aws-credentials-present" in blockers


def test_aws_key_outside_lambda_blocks_production(root_cert):
    environ = make_production_environ(root_cert, changes=TEMPORARY_AWS_CHANGES)

    blockers = read_blockers(environ, key_provider=FakeProductionKeyProvider())

    assert blockers == ("static-aws-credentials-present",)


def test_platform_temporary_credentials_on_lambda_pass_aws_check(root_cert):
    changes = dict(LAMBDA_CHANGES)
    changes.update(TEMPORARY_AWS_CHANGES)
    environ = make_production_environ(root_cert, changes=changes)

    mode = startup.check_production_startup(
        environ=environ,
        key_provider=FakeProductionKeyProvider(),
        approved_providers=APPROVED_FAKE_PROVIDERS,
    )

    assert mode == "production"


def test_temporary_credentials_with_only_task_root_marker_are_blocked(root_cert):
    # Only one Lambda marker is not enough for the platform credentials.
    environ = make_production_environ(root_cert, changes=TEMPORARY_AWS_CHANGES)
    environ["LAMBDA_TASK_ROOT"] = "/var/task"

    blockers = read_blockers(environ, key_provider=FakeProductionKeyProvider())

    assert blockers == ("static-aws-credentials-present",)


@pytest.mark.parametrize(
    "missing_marker",
    ["AWS_LAMBDA_FUNCTION_NAME", "AWS_LAMBDA_RUNTIME_API", "LAMBDA_TASK_ROOT"],
)
def test_temporary_credentials_with_two_markers_are_blocked(root_cert, missing_marker):
    changes = dict(LAMBDA_CHANGES)
    changes.update(TEMPORARY_AWS_CHANGES)
    changes[missing_marker] = None
    environ = make_production_environ(root_cert, changes=changes)

    blockers = read_blockers(environ, key_provider=FakeProductionKeyProvider())

    assert blockers == ("static-aws-credentials-present",)


def test_all_three_markers_with_temporary_credentials_pass_aws_check(root_cert):
    changes = dict(LAMBDA_CHANGES)
    changes.update(TEMPORARY_AWS_CHANGES)
    environ = make_production_environ(root_cert, changes=changes)

    mode = startup.check_production_startup(
        environ=environ,
        key_provider=FakeProductionKeyProvider(),
        approved_providers=APPROVED_FAKE_PROVIDERS,
    )

    assert mode == "production"


def test_long_term_aws_key_on_lambda_blocks_production(root_cert):
    changes = dict(LAMBDA_CHANGES)
    changes.update(TEMPORARY_AWS_CHANGES)
    changes["AWS_ACCESS_KEY_ID"] = "AKIASYNTHETICKEY0001"
    environ = make_production_environ(root_cert, changes=changes)

    blockers = read_blockers(environ, key_provider=FakeProductionKeyProvider())

    assert blockers == ("static-aws-credentials-present",)


def test_partial_aws_set_on_lambda_blocks_production(root_cert):
    changes = dict(LAMBDA_CHANGES)
    changes["AWS_ACCESS_KEY_ID"] = "ASIASYNTHETICKEY0001"
    changes["AWS_SECRET_ACCESS_KEY"] = "synthetic-aws-secret-0001"
    environ = make_production_environ(root_cert, changes=changes)

    blockers = read_blockers(environ, key_provider=FakeProductionKeyProvider())

    assert blockers == ("static-aws-credentials-present",)


def test_empty_session_token_on_lambda_blocks_production(root_cert):
    changes = dict(LAMBDA_CHANGES)
    changes.update(TEMPORARY_AWS_CHANGES)
    changes["AWS_SESSION_TOKEN"] = ""
    environ = make_production_environ(root_cert, changes=changes)

    blockers = read_blockers(environ, key_provider=FakeProductionKeyProvider())

    assert blockers == ("static-aws-credentials-present",)


def test_empty_secret_key_on_lambda_blocks_production(root_cert):
    changes = dict(LAMBDA_CHANGES)
    changes.update(TEMPORARY_AWS_CHANGES)
    changes["AWS_SECRET_ACCESS_KEY"] = ""
    environ = make_production_environ(root_cert, changes=changes)

    blockers = read_blockers(environ, key_provider=FakeProductionKeyProvider())

    assert blockers == ("static-aws-credentials-present",)


# ---------------------------------------------------------------------------
# 4. Runtime, maintenance and migration separation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "changes",
    [
        {"CARELOG_PG_MIGRATION_PASSWORD": "synthetic-migration-pass-0001"},
        {"CARELOG_MAINTENANCE_TOKEN": "synthetic-maintenance-token-0001"},
        {"CARELOG_ADMIN_PASSWORD": "synthetic-admin-pass-0001"},
        {"CARELOG_OWNER_TOKEN": "synthetic-owner-token-0001"},
        {"CARELOG_NEW_UNKNOWN_SECRET": "synthetic-unknown-value-0001"},
        {"carelog_pg_migration_password": "synthetic-migration-pass-0001"},
        {"PGPASSWORD": "synthetic-libpq-pass-0001"},
        {"DATABASE_URL": "postgresql://synthetic-url-0001"},
    ],
    ids=[
        "migration",
        "maintenance",
        "admin",
        "owner",
        "unknown-carelog-name",
        "lower-case-migration",
        "pgpassword",
        "database-url",
    ],
)
def test_role_secret_blocks_production_startup(root_cert, changes):
    environ = make_production_environ(root_cert, changes=changes)

    blockers = read_blockers(environ, key_provider=FakeProductionKeyProvider())

    assert "role-secrets-present" in blockers
    assert "database-settings-invalid" in blockers


def test_migration_secret_rejected_by_development_loader(monkeypatch, tmp_path):
    monkeypatch.setenv("CARELOG_ENV", "development")
    monkeypatch.setenv("CARELOG_PG_MIGRATION_PASSWORD", "synthetic-migration-pass-0001")
    use_development_env_file(monkeypatch, tmp_path)
    recorder = install_connect_recorder(monkeypatch)

    with pytest.raises(ConfigurationError) as exc:
        postgres_connection.get_postgres_connection()

    assert str(exc.value) == database_settings.ROLE_SECRET_ERROR
    assert recorder.calls == []


def test_maintenance_token_rejected_by_development_loader(monkeypatch, tmp_path):
    monkeypatch.setenv("CARELOG_ENV", "development")
    monkeypatch.setenv("CARELOG_MAINTENANCE_TOKEN", "synthetic-maintenance-token-0001")
    use_development_env_file(monkeypatch, tmp_path)
    recorder = install_connect_recorder(monkeypatch)

    with pytest.raises(ConfigurationError) as exc:
        postgres_connection.get_postgres_connection()

    assert str(exc.value) == database_settings.ROLE_SECRET_ERROR
    assert recorder.calls == []


def test_migration_user_is_refused_in_production(root_cert):
    environ = make_production_environ(root_cert, changes={"CARELOG_PG_USER": "carelog_migrator"})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.MIGRATION_USER_ERROR


def test_migration_user_is_refused_in_development(monkeypatch, tmp_path):
    monkeypatch.setenv("CARELOG_ENV", "development")
    recorder = install_connect_recorder(monkeypatch)
    env_file = tmp_path / "migrator.env"
    env_file.write_text(DEV_ENV_TEXT.replace("CARELOG_PG_USER=carelog_app", "CARELOG_PG_USER=carelog_migrator"))
    monkeypatch.setattr(postgres_connection, "ENV_FILE", env_file)

    with pytest.raises(ConfigurationError) as exc:
        postgres_connection.get_postgres_connection()

    assert str(exc.value) == database_settings.MIGRATION_USER_ERROR
    assert recorder.calls == []


@pytest.mark.parametrize("user", ["postgres", "root", "admin", "carelog_admin"])
def test_forbidden_production_users_are_refused(root_cert, user):
    environ = make_production_environ(root_cert, changes={"CARELOG_PG_USER": user})

    with pytest.raises(ConfigurationError) as exc:
        load_production_database_settings(environ)

    assert str(exc.value) == database_settings.PRODUCTION_USER_ERROR


def test_development_migration_overrides_still_allowed(monkeypatch, tmp_path):
    monkeypatch.setenv("CARELOG_ENV", "development")
    use_development_env_file(monkeypatch, tmp_path)
    recorder = install_connect_recorder(monkeypatch)

    connection = postgres_connection.get_postgres_connection(
        database="carelog_test",
        user="carelog_migrator",
        password="synthetic-migrator-pass-0001",
    )

    assert connection == "fake-connection"
    assert recorder.calls[0]["dbname"] == "carelog_test"
    assert recorder.calls[0]["user"] == "carelog_migrator"
    assert recorder.calls[0]["password"] == "synthetic-migrator-pass-0001"


@pytest.mark.parametrize("override", ["database", "user", "password"])
def test_production_connection_overrides_are_refused(monkeypatch, root_cert, override):
    set_environment(monkeypatch, make_production_environ(root_cert))
    recorder = install_connect_recorder(monkeypatch)
    kwargs = {override: "synthetic-override-0001"}

    with pytest.raises(ConfigurationError) as exc:
        postgres_connection.get_postgres_connection(**kwargs)

    assert str(exc.value) == postgres_connection.OVERRIDE_NOT_ALLOWED_ERROR
    assert recorder.calls == []


# ---------------------------------------------------------------------------
# 5. Insecure fallbacks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["Production", "", "prod", "PRODUCTION", " production", "testing"])
def test_invalid_runtime_mode_blocks_startup(root_cert, mode):
    environ = make_production_environ(root_cert, changes={"CARELOG_ENV": mode})

    blockers = read_blockers(environ, key_provider=FakeProductionKeyProvider())

    assert blockers == ("runtime-mode-invalid",)


def test_unset_runtime_mode_is_an_error():
    # A missing CARELOG_ENV never means development any more.
    with pytest.raises(ConfigurationError) as exc:
        get_runtime_mode({})

    assert str(exc.value) == "CARELOG_ENV must be set"


def test_unset_runtime_mode_blocks_startup():
    blockers = read_blockers({}, key_provider=FakeProductionKeyProvider())

    assert blockers == ("runtime-mode-invalid",)


@pytest.mark.parametrize(
    "lambda_name",
    ["AWS_LAMBDA_FUNCTION_NAME", "AWS_LAMBDA_RUNTIME_API", "LAMBDA_TASK_ROOT"],
)
@pytest.mark.parametrize("mode", ["development", "test"])
def test_lambda_rejects_development_and_test_modes(lambda_name, mode):
    environ = {"CARELOG_ENV": mode, lambda_name: "synthetic-lambda-value-0001"}

    with pytest.raises(ConfigurationError) as exc:
        get_runtime_mode(environ)

    assert str(exc.value) == "CARELOG_ENV must be production or staging on AWS Lambda"


def test_lambda_without_runtime_mode_blocks_startup():
    environ = {"AWS_LAMBDA_FUNCTION_NAME": "carelog-api"}

    blockers = read_blockers(environ, key_provider=FakeProductionKeyProvider())

    assert blockers == ("runtime-mode-invalid",)


def test_lambda_development_blocks_startup():
    environ = {"CARELOG_ENV": "development", "LAMBDA_TASK_ROOT": "/var/task"}

    blockers = read_blockers(environ, key_provider=FakeProductionKeyProvider())

    assert blockers == ("runtime-mode-invalid",)


def test_production_without_key_provider_fails_closed(root_cert):
    environ = make_production_environ(root_cert)

    blockers = read_blockers(environ, key_provider=None, approved_providers={})

    assert blockers == ("key-provider-missing",)


def test_staging_is_treated_like_production(root_cert):
    environ = make_production_environ(root_cert, changes={"CARELOG_ENV": "staging"})

    blockers = read_blockers(environ, key_provider=None)

    assert blockers == ("key-provider-missing",)


def test_staging_with_dev_identity_is_blocked(root_cert):
    environ = make_production_environ(
        root_cert,
        changes={"CARELOG_ENV": "staging", "CARELOG_DEV_USER_ID": "1"},
    )

    blockers = read_blockers(environ, key_provider=FakeProductionKeyProvider())

    assert "dev-identity-present" in blockers


def test_development_startup_checks_only_runtime_mode():
    mode = startup.check_production_startup(
        environ={"CARELOG_ENV": "development", "CARELOG_DEV_USER_ID": "1"},
        key_provider=None,
    )

    assert mode == "development"


# ---------------------------------------------------------------------------
# 5b. install.sh refuses to run outside development (subprocess, no files)
# ---------------------------------------------------------------------------

INSTALL_SCRIPT = Path(__file__).resolve().parent.parent / "install.sh"


def run_install_check(extra_environ):
    # Only the check function is run. The script stops at its first refusal,
    # so neither .env nor .venv is read in these cases.
    environ = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    for name in extra_environ:
        environ[name] = extra_environ[name]
    return subprocess.run(
        ["bash", "-c", 'source "$1" && check_system_postgres', "bash", str(INSTALL_SCRIPT)],
        env=environ,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def test_install_script_refuses_when_mode_is_unset():
    result = run_install_check({})

    assert result.returncode != 0
    assert "CARELOG_ENV is not set" in result.stderr


@pytest.mark.parametrize("mode", ["production", "staging"])
def test_install_script_refuses_production_modes(mode):
    result = run_install_check({"CARELOG_ENV": mode})

    assert result.returncode != 0
    assert "must not run in production or staging" in result.stderr


@pytest.mark.parametrize(
    "lambda_name",
    ["AWS_LAMBDA_FUNCTION_NAME", "AWS_LAMBDA_RUNTIME_API", "LAMBDA_TASK_ROOT"],
)
def test_install_script_refuses_on_lambda_in_development(lambda_name):
    result = run_install_check({"CARELOG_ENV": "development", lambda_name: "synthetic-lambda-value-0001"})

    assert result.returncode != 0
    assert "must not run on AWS Lambda" in result.stderr


# ---------------------------------------------------------------------------
# 6. No secrets in repr, errors or logs
# ---------------------------------------------------------------------------


def test_database_settings_repr_shows_only_safe_fields(root_cert):
    settings = load_production_database_settings(make_production_environ(root_cert))

    assert repr(settings) == (
        "DatabaseSettings(runtime_mode='production', auth_mode='password', sslmode='verify-full')"
    )
    assert str(settings) == repr(settings)


@pytest.mark.parametrize(
    "value",
    [SYNTHETIC_PASSWORD, SYNTHETIC_HOST, SYNTHETIC_USER, "carelog", "5432", str("root-ca.pem")],
)
def test_database_settings_repr_hides_connection_details(root_cert, value):
    settings = load_production_database_settings(make_production_environ(root_cert))

    assert value not in repr(settings)
    assert value not in str(settings)


def test_database_secret_repr_is_hidden():
    secret = DatabaseSecret(SYNTHETIC_PASSWORD)

    assert repr(secret) == "DatabaseSecret(<hidden>)"
    assert SYNTHETIC_PASSWORD not in str(secret)


def test_workload_credential_repr_is_hidden():
    credential = WorkloadCredential(token=TOKEN, expires_at=NOW + timedelta(hours=1))

    assert TOKEN not in repr(credential)
    assert TOKEN not in str(credential)


def test_configuration_errors_hold_no_values(root_cert):
    changes_list = [
        {"CARELOG_PG_PORT": "bad-port-0001"},
        {"CARELOG_PG_PASSWORD": SHORT_PASSWORD},
        {"CARELOG_PG_SSLROOTCERT": "/nonexistent/" + PATH_MARKER + ".pem"},
        {"CARELOG_PG_SSLMODE": "require"},
        {"CARELOG_PG_HOST": "localhost"},
        {"CARELOG_PG_USER": "carelog_migrator"},
    ]
    sensitive = [SYNTHETIC_PASSWORD, SYNTHETIC_HOST, SHORT_PASSWORD, PATH_MARKER]

    for changes in changes_list:
        environ = make_production_environ(root_cert, changes=changes)
        with pytest.raises(ConfigurationError) as exc:
            load_production_database_settings(environ)
        text = str(exc.value) + repr(exc.value)
        for value in sensitive:
            assert value not in text


def test_startup_error_holds_no_values_and_has_fixed_format(root_cert):
    environ = make_production_environ(
        root_cert,
        changes={"CARELOG_DEV_USER_ID": DEV_USER_MARKER, "CARELOG_PG_PASSWORD": SHORT_PASSWORD},
    )

    with pytest.raises(StartupSecurityError) as exc:
        startup.check_production_startup(environ=environ, key_provider=None)

    text = str(exc.value) + repr(exc.value)
    assert exc.value.blockers == (
        "dev-identity-present",
        "role-secrets-present",
        "database-settings-invalid",
        "key-provider-missing",
    )
    assert str(exc.value) == (
        "startup security checks failed: "
        "dev-identity-present, role-secrets-present, database-settings-invalid, key-provider-missing"
    )
    assert DEV_USER_MARKER not in text
    assert SHORT_PASSWORD not in text
    assert SYNTHETIC_HOST not in text


def test_connection_failure_hides_driver_error(monkeypatch, root_cert):
    set_environment(monkeypatch, make_production_environ(root_cert))
    driver_error = psycopg.OperationalError(
        "synthetic failure for host " + SYNTHETIC_HOST
        + " user " + SYNTHETIC_USER + " password " + SYNTHETIC_PASSWORD
    )
    install_connect_recorder(monkeypatch, error=driver_error)

    with pytest.raises(DatabaseConnectionError) as exc:
        postgres_connection.get_postgres_connection()

    error = exc.value
    text = str(error) + repr(error)
    assert type(error) is DatabaseConnectionError
    assert error.__cause__ is None
    assert error.__context__ is None
    assert SYNTHETIC_PASSWORD not in text
    assert SYNTHETIC_HOST not in text
    assert SYNTHETIC_USER not in text


def test_iam_connection_failure_hides_token(monkeypatch, root_cert):
    set_environment(monkeypatch, make_production_environ(root_cert, changes=IAM_CHANGES))
    driver_error = psycopg.OperationalError("synthetic failure with token " + TOKEN)
    install_connect_recorder(monkeypatch, error=driver_error)
    provider = FixedCredentialProvider(
        WorkloadCredential(token=TOKEN, expires_at=utc_now() + timedelta(hours=1))
    )

    with pytest.raises(DatabaseConnectionError) as exc:
        postgres_connection.get_postgres_connection(credential_provider=provider)

    error = exc.value
    assert error.__cause__ is None
    assert error.__context__ is None
    assert TOKEN not in str(error) + repr(error)


def test_no_password_in_logs_during_failed_load_or_connect(monkeypatch, root_cert, caplog):
    caplog.set_level(logging.DEBUG)
    set_environment(monkeypatch, make_production_environ(root_cert, changes={"CARELOG_PG_PASSWORD": SHORT_PASSWORD}))

    with pytest.raises(ConfigurationError):
        postgres_connection.get_postgres_connection()

    set_environment(monkeypatch, make_production_environ(root_cert))
    driver_error = psycopg.OperationalError("failure with password " + SYNTHETIC_PASSWORD)
    install_connect_recorder(monkeypatch, error=driver_error)
    with pytest.raises(DatabaseConnectionError):
        postgres_connection.get_postgres_connection()

    assert SYNTHETIC_PASSWORD not in caplog.text
    assert SHORT_PASSWORD not in caplog.text


def test_production_connect_kwargs_pin_gssenc_and_tls_version(monkeypatch, root_cert):
    set_environment(monkeypatch, make_production_environ(root_cert))
    driver_error = psycopg.OperationalError("synthetic failure")
    recorder = install_connect_recorder(monkeypatch, error=driver_error)

    with pytest.raises(DatabaseConnectionError):
        postgres_connection.get_postgres_connection()

    assert recorder.calls[0]["gssencmode"] == "disable"
    assert recorder.calls[0]["ssl_min_protocol_version"] == "TLSv1.2"
    assert recorder.calls[0]["sslmode"] == "verify-full"


# ---------------------------------------------------------------------------
# 7. Startup gate through the application
# ---------------------------------------------------------------------------


@pytest.fixture
def reset_gate():
    yield
    record_startup_check(app, False)


def test_app_refuses_to_start_in_production(monkeypatch):
    monkeypatch.setenv("CARELOG_ENV", "production")

    with pytest.raises(StartupSecurityError) as exc:
        with TestClient(app):
            pass

    assert "key-provider-missing" in exc.value.blockers


def test_app_starts_in_development(monkeypatch):
    monkeypatch.setenv("CARELOG_ENV", "development")

    with TestClient(app) as client:
        assert client is not None


def test_development_lifespan_does_not_record_passed_flag(monkeypatch, reset_gate):
    monkeypatch.setenv("CARELOG_ENV", "development")

    with TestClient(app):
        recorded = getattr(app.state, STARTUP_CHECKED_ATTRIBUTE, False)

    # Development may serve requests, but the flag must not be True, so a
    # flag from development can never let a production request through.
    assert recorded is not True


def test_production_lifespan_records_flag_only_after_passed_check(monkeypatch, reset_gate):
    monkeypatch.setenv("CARELOG_ENV", "production")

    def passing_check():
        return "production"

    monkeypatch.setattr(main_module, "check_production_startup", passing_check)

    with TestClient(app):
        recorded = getattr(app.state, STARTUP_CHECKED_ATTRIBUTE, False)

    assert recorded is True


def test_production_request_without_startup_check_gets_503(monkeypatch, reset_gate):
    monkeypatch.setenv("CARELOG_ENV", "production")
    record_startup_check(app, False)

    response = TestClient(app).get("/health")

    assert response.status_code == 503
    assert response.json() == {"detail": "Service unavailable"}


def test_production_request_passes_gate_only_after_passed_check(monkeypatch, reset_gate):
    monkeypatch.setenv("CARELOG_ENV", "production")
    record_startup_check(app, True)

    response = TestClient(app).get("/health")

    assert response.status_code == 200


def test_staging_request_without_startup_check_gets_503(monkeypatch, reset_gate):
    monkeypatch.setenv("CARELOG_ENV", "staging")
    record_startup_check(app, False)

    response = TestClient(app).get("/health")

    assert response.status_code == 503


def test_development_request_without_lifespan_passes(monkeypatch, reset_gate):
    monkeypatch.setenv("CARELOG_ENV", "development")
    record_startup_check(app, False)

    response = TestClient(app).get("/health")

    assert response.status_code == 200


def test_unset_mode_request_gets_503(monkeypatch, reset_gate):
    record_startup_check(app, True)

    response = TestClient(app).get("/health")

    assert response.status_code == 503


# ---------------------------------------------------------------------------
# 8. Preserved development behaviour
# ---------------------------------------------------------------------------


def test_development_connection_kwargs_are_unchanged(monkeypatch, tmp_path):
    monkeypatch.setenv("CARELOG_ENV", "development")
    use_development_env_file(monkeypatch, tmp_path)
    recorder = install_connect_recorder(monkeypatch)

    connection = postgres_connection.get_postgres_connection()

    assert connection == "fake-connection"
    assert recorder.calls == [
        {
            "host": "127.0.0.1",
            "port": "5433",
            "dbname": "carelog",
            "user": "carelog_app",
            "password": SYNTHETIC_DEV_PASSWORD,
            "connect_timeout": 10,
            "options": "-c timezone=UTC",
        }
    ]


def test_development_tls_settings_are_passed_through(monkeypatch, tmp_path, root_cert):
    monkeypatch.setenv("CARELOG_ENV", "development")
    extra_text = (
        "CARELOG_PG_SSLMODE=require\n"
        "CARELOG_PG_SSLROOTCERT=" + str(root_cert) + "\n"
    )
    use_development_env_file(monkeypatch, tmp_path, extra_text=extra_text)
    recorder = install_connect_recorder(monkeypatch)

    postgres_connection.get_postgres_connection()

    assert recorder.calls[0]["sslmode"] == "require"
    assert recorder.calls[0]["sslrootcert"] == str(root_cert)
    assert "gssencmode" not in recorder.calls[0]


# Regression tests for the isolation of the test environment. GitHub Actions
# sets GITHUB_REPOSITORY_OWNER and GITHUB_REPOSITORY_OWNER_ID. The production
# check refuses a name with the word OWNER, so these variables made ten
# production configuration tests and three TLS tests fail in CI.

SYNTHETIC_CI_NAMES = (
    "GITHUB_REPOSITORY_OWNER",
    "GITHUB_REPOSITORY_OWNER_ID",
    "SYNTHETIC_RUNNER_ADMIN",
)


def test_production_check_refuses_ci_owner_variables(monkeypatch):
    # The production protection stays fail-closed: a name with OWNER or ADMIN
    # is refused, whatever its value is.
    for name in SYNTHETIC_CI_NAMES:
        monkeypatch.setenv(name, "synthetic")

    assert database_settings.contains_role_secrets(os.environ, production=True)


def test_clean_environment_removes_ci_owner_variables(monkeypatch):
    # Arrange: the variables are set after the autouse fixture has run
    for name in SYNTHETIC_CI_NAMES:
        monkeypatch.setenv(name, "synthetic")

    assert database_settings.contains_role_secrets(os.environ, production=True)

    # Act
    clean_ambient_environment(monkeypatch)

    # Assert: no name remains that the production check would refuse
    for name in SYNTHETIC_CI_NAMES:
        assert name not in os.environ

    assert not database_settings.contains_role_secrets(os.environ, production=True)

    for name in os.environ:
        assert not is_ambient_name(name)


def test_clean_environment_values_return_after_cleaning():
    # The variable is set outside the fixture monkeypatch, so that its return
    # can be checked inside one test with a separate MonkeyPatch.
    name = "SYNTHETIC_CI_RUNNER_OWNER"
    previous_value = os.environ.get(name)
    os.environ[name] = "synthetic"
    isolated = pytest.MonkeyPatch()

    try:
        clean_ambient_environment(isolated)
        assert name not in os.environ

        isolated.undo()
        assert os.environ.get(name) == "synthetic"

    finally:
        isolated.undo()
        if previous_value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = previous_value
