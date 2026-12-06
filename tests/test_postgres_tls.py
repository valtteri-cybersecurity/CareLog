"""Negative TLS tests with a real handshake between libpq and an in-process server.

The server is a synthetic PostgreSQL stand-in on 127.0.0.1. It answers the
SSLRequest, performs a TLS handshake with a synthetic certificate and, when the
handshake succeeds, sends a fixed FATAL error. Nothing reaches a real database.

Each negative test checks the reason that libpq reports, so that an unrelated
error, such as a timeout or a refused port, cannot pass as a TLS refusal.
"""

import datetime
import hashlib
import ipaddress
import os
import socket
import ssl
import struct
import threading
from contextlib import contextmanager

import psycopg
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.x509.oid import NameOID

from carelog.config.errors import ConfigurationError
from carelog.config.errors import DatabaseConnectionError
from carelog.database import database_settings
from carelog.database import postgres_connection
from tests.conftest import REAL_PSYCOPG_CONNECT
from tests.environment_isolation import clean_ambient_environment

SYNTHETIC_PASSWORD = "synthetic-runtime-pass-0001"
SYNTHETIC_MARKER = "synthetic-tls-ok"
SERVER_HOST = "127.0.0.1"
CLIENT_HOST = "localhost"
WRONG_NAME = "wrong.example.test"
PRODUCTION_HOST = "db.example.internal"

# libpq reports these reasons. The substrings are checked, not the full text.
REASON_NAME_MISMATCH = "does not match host name"
REASON_CERTIFICATE_VERIFY = "certificate verify failed"
REASON_NO_SSL = "server does not support SSL, but SSL was required"

TIMEOUT_SECONDS = 5
SSL_REQUEST_LENGTH = 8
SSL_REQUEST_CODE = 80877103

MODE_TLS = "tls"
MODE_PLAINTEXT = "plaintext"

ONE_DAY = datetime.timedelta(days=1)


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch, tmp_path):
    # Every test starts without CARELOG_*, AWS_*, PG* or GITHUB_* variables
    # and without a name that the production check refuses (for example
    # GITHUB_REPOSITORY_OWNER of GitHub Actions), so that a hostile or local
    # environment cannot change a result. Tests set what they need.
    clean_ambient_environment(monkeypatch)
    monkeypatch.setattr(postgres_connection, "ENV_FILE", tmp_path / "absent.env")
    # libpq takes its error text from the locale. The reason substrings that
    # the tests check are English, so the locale is pinned to C.
    # LC_ALL and LANGUAGE would override LC_MESSAGES, so they are removed.
    monkeypatch.delenv("LC_ALL", raising=False)
    monkeypatch.delenv("LANGUAGE", raising=False)
    monkeypatch.setenv("LC_MESSAGES", "C")
    monkeypatch.setenv("LANG", "C")


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc)


def make_key():
    return ec.generate_private_key(ec.SECP256R1())


def make_name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def make_ca(common_name):
    key = make_key()
    name = make_name(common_name)
    now = utc_now()
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - ONE_DAY)
        .not_valid_after(now + ONE_DAY)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    certificate = builder.sign(key, hashes.SHA256())
    return key, certificate


def make_server_certificate(ca_key, ca_certificate, names, not_before, not_after):
    key = make_key()
    san_entries = []
    for name in names:
        if name == SERVER_HOST:
            san_entries.append(x509.IPAddress(ipaddress.ip_address(name)))
        else:
            san_entries.append(x509.DNSName(name))
    builder = (
        x509.CertificateBuilder()
        .subject_name(make_name("Synthetic Test Server"))
        .issuer_name(ca_certificate.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
    )
    certificate = builder.sign(ca_key, hashes.SHA256())
    return key, certificate


def write_certificate(path, certificate):
    path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    # libpq reads the root file of the client. Production checks that the file
    # is not writable by others, so the test files use the same mode.
    os.chmod(path, 0o644)
    return path


def write_private_key(path, key):
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    path.write_bytes(pem)
    return path


def file_fingerprint(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture(scope="module")
def tls_material(tmp_path_factory):
    directory = tmp_path_factory.mktemp("synthetic-tls")
    now = utc_now()

    ca_key, ca_certificate = make_ca("Synthetic Test CA")
    other_ca_key, other_ca_certificate = make_ca("Synthetic Unrelated CA")

    good_key, good_certificate = make_server_certificate(
        ca_key, ca_certificate, [CLIENT_HOST, SERVER_HOST],
        now - ONE_DAY, now + ONE_DAY,
    )
    wrong_key, wrong_certificate = make_server_certificate(
        ca_key, ca_certificate, [WRONG_NAME],
        now - ONE_DAY, now + ONE_DAY,
    )
    expired_key, expired_certificate = make_server_certificate(
        ca_key, ca_certificate, [CLIENT_HOST, SERVER_HOST],
        now - datetime.timedelta(days=10), now - ONE_DAY,
    )

    material = {
        "ca": write_certificate(directory / "ca.pem", ca_certificate),
        "other_ca": write_certificate(directory / "other-ca.pem", other_ca_certificate),
        "good_cert": write_certificate(directory / "good.pem", good_certificate),
        "good_key": write_private_key(directory / "good.key", good_key),
        "wrong_cert": write_certificate(directory / "wrong.pem", wrong_certificate),
        "wrong_key": write_private_key(directory / "wrong.key", wrong_key),
        "expired_cert": write_certificate(directory / "expired.pem", expired_certificate),
        "expired_key": write_private_key(directory / "expired.key", expired_key),
    }
    return material


def read_exact(connection, size):
    data = b""
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if chunk == b"":
            return None
        data = data + chunk
    return data


def build_error_response():
    fields = (
        b"S" + b"FATAL\x00"
        + b"C" + b"28000\x00"
        + b"M" + b"synthetic-tls-ok\x00"
        + b"\x00"
    )
    length = 4 + len(fields)
    return b"E" + struct.pack("!I", length) + fields


class SyntheticServer:
    """A one-connection stand-in for a PostgreSQL server with TLS."""

    def __init__(self, mode, cert_path=None, key_path=None):
        self.mode = mode
        self.cert_path = cert_path
        self.key_path = key_path
        self.handshake_completed = False
        self.startup_received = False
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind((SERVER_HOST, 0))
        self.listener.listen(1)
        self.listener.settimeout(TIMEOUT_SECONDS)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self.serve_once, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.thread.join(TIMEOUT_SECONDS * 2)
        self.listener.close()
        if self.thread.is_alive():
            raise AssertionError("the synthetic server did not stop")

    def serve_once(self):
        try:
            connection, _ = self.listener.accept()
        except OSError:
            return
        connection.settimeout(TIMEOUT_SECONDS)
        try:
            self.handle(connection)
        except OSError:
            # A failed or aborted handshake is the expected result in the
            # negative tests. The flags record what happened.
            pass
        finally:
            connection.close()

    def handle(self, connection):
        request = read_exact(connection, SSL_REQUEST_LENGTH)
        if request is None:
            return
        length, code = struct.unpack("!II", request)
        if length != SSL_REQUEST_LENGTH or code != SSL_REQUEST_CODE:
            return

        if self.mode == MODE_PLAINTEXT:
            connection.sendall(b"N")
            return

        connection.sendall(b"S")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.cert_path, self.key_path)
        tls_connection = context.wrap_socket(connection, server_side=True)
        self.handshake_completed = True
        try:
            header = read_exact(tls_connection, 4)
            if header is None:
                return
            (length,) = struct.unpack("!I", header)
            body = read_exact(tls_connection, length - 4)
            if body is None:
                return
            self.startup_received = True
            tls_connection.sendall(build_error_response())
        finally:
            tls_connection.close()


@contextmanager
def running_server(mode, cert_path=None, key_path=None):
    server = SyntheticServer(mode, cert_path, key_path)
    server.start()
    try:
        yield server
    finally:
        server.stop()


def connect_client(port, ca_path):
    # gssencmode is disabled so that libpq starts with the SSLRequest.
    return REAL_PSYCOPG_CONNECT(
        host=CLIENT_HOST,
        port=port,
        dbname="x",
        user="carelog_app",
        password=SYNTHETIC_PASSWORD,
        sslmode="verify-full",
        sslrootcert=str(ca_path),
        connect_timeout=5,
        gssencmode="disable",
    )


def assert_refused_for_reason(error, reason):
    text = str(error)
    assert reason in text
    assert SYNTHETIC_MARKER not in text
    # A timeout would also fail the connection, but it is not a TLS refusal.
    assert "timeout" not in text.lower()


def test_positive_control_completes_tls_and_reaches_server(tls_material):
    with running_server(MODE_TLS, tls_material["good_cert"], tls_material["good_key"]) as server:
        with pytest.raises(psycopg.OperationalError) as exc:
            connect_client(server.port, tls_material["ca"])

    assert SYNTHETIC_MARKER in str(exc.value)
    assert server.handshake_completed is True
    assert server.startup_received is True


def test_wrong_server_name_is_refused(tls_material):
    with running_server(MODE_TLS, tls_material["wrong_cert"], tls_material["wrong_key"]) as server:
        with pytest.raises(psycopg.OperationalError) as exc:
            connect_client(server.port, tls_material["ca"])

    assert_refused_for_reason(exc.value, REASON_NAME_MISMATCH)
    assert "wrong.example.test" in str(exc.value)
    # libpq checks the host name after SSL_connect returns, so the TLS
    # handshake itself may complete on the server side. The client then
    # aborts before it sends the startup message, which holds the password.
    assert server.startup_received is False


def test_untrusted_certificate_authority_is_refused(tls_material):
    with running_server(MODE_TLS, tls_material["good_cert"], tls_material["good_key"]) as server:
        with pytest.raises(psycopg.OperationalError) as exc:
            connect_client(server.port, tls_material["other_ca"])

    assert_refused_for_reason(exc.value, REASON_CERTIFICATE_VERIFY)
    assert server.handshake_completed is False
    assert server.startup_received is False


def test_expired_certificate_is_refused(tls_material):
    # Precondition: the certificate really is expired, so the expiry is the
    # reason that the verification fails.
    expired = x509.load_pem_x509_certificate(tls_material["expired_cert"].read_bytes())
    assert expired.not_valid_after_utc < utc_now()

    with running_server(MODE_TLS, tls_material["expired_cert"], tls_material["expired_key"]) as server:
        with pytest.raises(psycopg.OperationalError) as exc:
            connect_client(server.port, tls_material["ca"])

    assert_refused_for_reason(exc.value, REASON_CERTIFICATE_VERIFY)
    assert server.handshake_completed is False
    assert server.startup_received is False


def test_verify_full_refuses_plaintext_fallback(tls_material):
    with running_server(MODE_PLAINTEXT) as server:
        with pytest.raises(psycopg.OperationalError) as exc:
            connect_client(server.port, tls_material["ca"])

    assert_refused_for_reason(exc.value, REASON_NO_SSL)
    assert server.handshake_completed is False
    assert server.startup_received is False


def test_hostile_libpq_environment_cannot_weaken_verify_full(monkeypatch, tls_material):
    # The environment of the client process tries to turn TLS off and to trust
    # the wrong root. Explicit arguments must win, so TLS still succeeds.
    monkeypatch.setenv("PGSSLMODE", "disable")
    monkeypatch.setenv("PGSSLROOTCERT", str(tls_material["other_ca"]))

    with running_server(MODE_TLS, tls_material["good_cert"], tls_material["good_key"]) as server:
        with pytest.raises(psycopg.OperationalError) as exc:
            connect_client(server.port, tls_material["ca"])

    assert SYNTHETIC_MARKER in str(exc.value)
    assert server.handshake_completed is True
    assert server.startup_received is True


def test_hostile_libpq_environment_cannot_trust_untrusted_ca(monkeypatch, tls_material):
    # The explicit root is the wrong one, while the environment names the right
    # one. The explicit argument must be used, so the connection is refused.
    monkeypatch.setenv("PGSSLROOTCERT", str(tls_material["ca"]))

    with running_server(MODE_TLS, tls_material["good_cert"], tls_material["good_key"]) as server:
        with pytest.raises(psycopg.OperationalError) as exc:
            connect_client(server.port, tls_material["other_ca"])

    assert_refused_for_reason(exc.value, REASON_CERTIFICATE_VERIFY)
    assert server.startup_received is False


def test_hostile_libpq_environment_cannot_downgrade_to_plaintext(monkeypatch, tls_material):
    monkeypatch.setenv("PGSSLMODE", "disable")

    with running_server(MODE_PLAINTEXT) as server:
        with pytest.raises(psycopg.OperationalError) as exc:
            connect_client(server.port, tls_material["ca"])

    assert_refused_for_reason(exc.value, REASON_NO_SSL)
    assert server.startup_received is False


def production_environ_for(ca_path):
    return {
        "CARELOG_ENV": "production",
        "CARELOG_PG_HOST": PRODUCTION_HOST,
        "CARELOG_PG_PORT": "5432",
        "CARELOG_PG_DATABASE": "carelog",
        "CARELOG_PG_USER": "carelog_app",
        "CARELOG_PG_PASSWORD": SYNTHETIC_PASSWORD,
        "CARELOG_PG_SSLMODE": "verify-full",
        "CARELOG_PG_SSLROOTCERT": str(ca_path),
    }


def approve_root(monkeypatch, path):
    monkeypatch.setattr(
        database_settings,
        "PRODUCTION_APPROVED_ROOT_FINGERPRINTS",
        frozenset({file_fingerprint(path)}),
    )


def install_local_redirect(monkeypatch, server, captured):
    # Production rejects localhost and loopback addresses, so the connect call
    # is redirected to the local server. Only the address is changed. The TLS
    # settings and the other arguments are the ones that production code built.
    def connect_to_local_server(**kwargs):
        captured.append(dict(kwargs))
        local_kwargs = dict(kwargs)
        local_kwargs["host"] = CLIENT_HOST
        local_kwargs["port"] = str(server.port)
        return REAL_PSYCOPG_CONNECT(**local_kwargs)

    monkeypatch.setattr(postgres_connection.psycopg, "connect", connect_to_local_server)


def test_production_code_path_refuses_wrong_server_name(monkeypatch, tls_material):
    ca_path = tls_material["ca"]
    for name in production_environ_for(ca_path):
        monkeypatch.setenv(name, production_environ_for(ca_path)[name])
    approve_root(monkeypatch, ca_path)
    captured = []

    with running_server(MODE_TLS, tls_material["wrong_cert"], tls_material["wrong_key"]) as server:
        install_local_redirect(monkeypatch, server, captured)

        with pytest.raises(DatabaseConnectionError) as exc:
            postgres_connection.get_postgres_connection()

    error = exc.value
    assert type(error) is DatabaseConnectionError
    assert error.__cause__ is None
    assert error.__context__ is None
    assert SYNTHETIC_PASSWORD not in str(error)
    assert PRODUCTION_HOST not in str(error)
    assert captured[0]["sslmode"] == "verify-full"
    assert captured[0]["sslrootcert"] == str(ca_path)
    assert captured[0]["gssencmode"] == "disable"
    assert captured[0]["ssl_min_protocol_version"] == "TLSv1.2"
    # See test_wrong_server_name_is_refused: no startup message, so no password.
    assert server.startup_received is False


def test_production_code_path_completes_tls_with_correct_certificate(monkeypatch, tls_material):
    ca_path = tls_material["ca"]
    for name in production_environ_for(ca_path):
        monkeypatch.setenv(name, production_environ_for(ca_path)[name])
    approve_root(monkeypatch, ca_path)
    captured = []

    with running_server(MODE_TLS, tls_material["good_cert"], tls_material["good_key"]) as server:
        install_local_redirect(monkeypatch, server, captured)

        with pytest.raises(DatabaseConnectionError) as exc:
            postgres_connection.get_postgres_connection()

    assert exc.value.__cause__ is None
    assert captured[0]["sslmode"] == "verify-full"
    assert server.handshake_completed is True
    assert server.startup_received is True


def test_production_code_path_refuses_hostile_libpq_environment(monkeypatch, tls_material):
    # The production loader refuses any PG* variable, so a hostile libpq
    # environment stops the code before any connection is attempted. The real
    # handshake behaviour with such an environment is tested above.
    ca_path = tls_material["ca"]
    for name in production_environ_for(ca_path):
        monkeypatch.setenv(name, production_environ_for(ca_path)[name])
    approve_root(monkeypatch, ca_path)
    monkeypatch.setenv("PGSSLMODE", "disable")
    monkeypatch.setenv("PGSSLROOTCERT", str(tls_material["other_ca"]))
    calls = []

    def fail_if_connect(**kwargs):
        calls.append(kwargs)
        pytest.fail("no connection may be attempted")

    monkeypatch.setattr(postgres_connection.psycopg, "connect", fail_if_connect)

    with pytest.raises(ConfigurationError) as exc:
        postgres_connection.get_postgres_connection()

    assert str(exc.value) == database_settings.LIBPQ_VARIABLE_ERROR
    assert calls == []
