"""Database settings that are injected into the connection code.

A DatabaseSettings object is immutable and holds everything needed to connect
as the application (runtime) database user. It is built from a mapping of
CARELOG_PG_* settings:

    development, test   the mapping comes from the .env file
    production          the mapping is the process environment, which the
                        deployment fills. The .env file is never consulted.

Production settings must use TLS with full certificate verification
(sslmode verify-full) and a trusted root certificate file. The value "system"
is refused for sslrootcert on purpose. It would trust every public certificate
authority, so a certificate that any of them issued for the host name would be
accepted. The root file must also be approved in code: the SHA-256 fingerprint
of its exact bytes must be in PRODUCTION_APPROVED_ROOT_FINGERPRINTS, which is
empty today, so production settings fail closed. The fingerprints never come
from the environment. The file must be owned by root or by the current user and
must not be writable by its group or by others. The checks cover the bytes that
were read when the settings were built. libpq opens the file again by its path
when it connects, so a very small window remains between the check and the
connection. A root file that only trusted deployment code can write closes it.

Secrets are separated by role. The runtime loader refuses to start when a
migration or maintenance secret is present in the environment it reads, and
when the runtime user is the migration user. Migration credentials are given
only to the migration code path.

Every error message is fixed and never holds a setting value.
"""

import hashlib
import ipaddress
import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from dataclasses import field
from typing import NoReturn

from carelog.config.errors import ConfigurationError
from carelog.config.runtime_mode import get_runtime_mode
from carelog.config.runtime_mode import is_production_mode

HOST_SETTING = "CARELOG_PG_HOST"
PORT_SETTING = "CARELOG_PG_PORT"
DATABASE_SETTING = "CARELOG_PG_DATABASE"
USER_SETTING = "CARELOG_PG_USER"
PASSWORD_SETTING = "CARELOG_PG_PASSWORD"
AUTH_MODE_SETTING = "CARELOG_PG_AUTH_MODE"
SSLMODE_SETTING = "CARELOG_PG_SSLMODE"
SSLROOTCERT_SETTING = "CARELOG_PG_SSLROOTCERT"
CONNECT_TIMEOUT_SETTING = "CARELOG_PG_CONNECT_TIMEOUT"

# "password" is used by development, tests and the current PostgreSQL
# production. "iam-token" is for a later database that is reached with a
# short-lived token from an injected credential provider.
AUTH_MODE_PASSWORD = "password"
AUTH_MODE_IAM_TOKEN = "iam-token"
AUTH_MODES = (AUTH_MODE_PASSWORD, AUTH_MODE_IAM_TOKEN)

SSLMODES = ("disable", "allow", "prefer", "require", "verify-ca", "verify-full")
PRODUCTION_SSLMODE = "verify-full"

DEFAULT_CONNECT_TIMEOUT = 10
MIN_CONNECT_TIMEOUT = 1
MAX_CONNECT_TIMEOUT = 30

MAX_SETTING_LENGTH = 255
MAX_PASSWORD_LENGTH = 1024
MIN_PRODUCTION_PASSWORD_LENGTH = 16

# The root certificate file is read once to check it. A PEM file with a few
# certificates is far smaller than this.
MAX_ROOT_CERTIFICATE_BYTES = 1024 * 1024
MAX_ROOT_CERTIFICATES = 10
ROOT_READ_CHUNK_BYTES = 65536

# SHA-256 fingerprints, as lowercase hex, of the root certificate files that
# production may trust. This is trusted code and never comes from the
# environment. A file is added here only after it has been reviewed. The empty
# set approves nothing, so production fails closed.
PRODUCTION_APPROVED_ROOT_FINGERPRINTS = frozenset()
CERTIFICATE_MARKER = b"-----BEGIN CERTIFICATE-----"

# The database account that owns the tables. The application must never use it.
MIGRATION_USER_NAME = "carelog_migrator"

HOST_CHARACTERS = (
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_:"
)

# Accounts and passwords that must never run a production application.
FORBIDDEN_PRODUCTION_USERS = (
    "postgres",
    "root",
    "admin",
    "carelog_admin",
    MIGRATION_USER_NAME,
)
WEAK_PASSWORDS = (
    "password",
    "postgres",
    "carelog",
    "changeme",
    "secret",
    "test_password",
    "not-a-real-password",
)

# A development variable whose name starts with CARELOG_ and contains one of
# these words holds a migration or maintenance secret.
ROLE_SECRET_NAME_PREFIX = "CARELOG_"
ROLE_SECRET_NAME_WORDS = ("MIGRAT", "MAINTENANCE")

# In production only these CARELOG_* variables may exist. Any other one is
# refused, which also catches secrets that have a name nobody thought of.
PRODUCTION_ALLOWED_NAMES = (
    "CARELOG_ENV",
    HOST_SETTING,
    PORT_SETTING,
    DATABASE_SETTING,
    USER_SETTING,
    PASSWORD_SETTING,
    AUTH_MODE_SETTING,
    SSLMODE_SETTING,
    SSLROOTCERT_SETTING,
    CONNECT_TIMEOUT_SETTING,
)
# In production a variable whose name has one of these words is refused, with
# or without the CARELOG_ prefix.
PRODUCTION_SECRET_NAME_WORDS = ("MIGRAT", "MAINTENANCE", "ADMIN", "OWNER")
PRODUCTION_SECRET_NAMES = ("PGPASSWORD", "DATABASE_URL")

# libpq reads every variable that starts with PG. A production process must
# not have any of them.
PG_VARIABLE_PREFIX = "PG"

MISSING_SETTING_ERROR = "Missing database setting: "
INVALID_SETTING_ERROR = "Invalid database setting: "
NOT_PRODUCTION_ERROR = "production settings need a production runtime mode"
ROLE_SECRET_ERROR = "migration or maintenance secrets must not be present"
LIBPQ_VARIABLE_ERROR = "PG environment variables are not allowed in production"
MIGRATION_USER_ERROR = "the application must not use the migration user"
PRODUCTION_USER_ERROR = "this database user is not allowed in production"
PRODUCTION_HOST_ERROR = "production needs a remote database host name"
PRODUCTION_PASSWORD_ERROR = "production needs a strong database password"
IAM_PASSWORD_ERROR = "a password must not be set when the auth mode is iam-token"
SSLMODE_ERROR = "production needs sslmode verify-full"
SSLROOTCERT_REQUIRED_ERROR = "production needs a root certificate file"
SYSTEM_ROOT_ERROR = "the system root store is not allowed in production"
ROOT_PATH_ERROR = "the root certificate path must be absolute"
ROOT_FILE_ERROR = (
    "the root certificate must be a readable regular file "
    "that is not a symbolic link, is owned by root or the current user "
    "and is not writable by others"
)
ROOT_CONTENT_ERROR = "the root certificate file is empty or not a certificate"
ROOT_NOT_APPROVED_ERROR = "the root certificate is not approved"
SECRET_TYPE_ERROR = "database secret must be str"
SECRET_VALUE_ERROR = "invalid database secret"
SECRET_CHANGE_ERROR = "database secrets cannot be changed"
SECRET_COPY_ERROR = "database secrets cannot be pickled or copied"


class DatabaseSecret:
    """A database password that is kept out of logs and debug output."""

    # This is a plain class with __slots__ on purpose, so that tools such as
    # vars() or asdict() cannot collect the secret from it.
    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        if type(value) is not str:
            raise TypeError(SECRET_TYPE_ERROR)
        if len(value) == 0:
            raise ValueError(SECRET_VALUE_ERROR)
        if len(value) > MAX_PASSWORD_LENGTH:
            raise ValueError(SECRET_VALUE_ERROR)
        if "\x00" in value:
            raise ValueError(SECRET_VALUE_ERROR)
        # object.__setattr__ is needed because __setattr__ below refuses.
        object.__setattr__(self, "_value", value)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError(SECRET_CHANGE_ERROR)

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError(SECRET_CHANGE_ERROR)

    def reveal(self) -> str:
        """Return the secret. Only the connection code should call this."""
        return self._value

    def __repr__(self) -> str:
        return "DatabaseSecret(<hidden>)"

    def __reduce__(self) -> NoReturn:
        raise TypeError(SECRET_COPY_ERROR)


@dataclass(frozen=True, kw_only=True, repr=False)
class DatabaseSettings:
    """The settings of one database connection of the application user.

    secret is None when auth_mode is "iam-token", because the password is then
    a short-lived credential that is fetched for each connection attempt.
    """

    runtime_mode: str
    host: str
    port: str
    dbname: str
    user: str
    auth_mode: str
    sslmode: str | None
    sslrootcert: str | None
    connect_timeout: int
    secret: DatabaseSecret | None = field(repr=False)

    def __repr__(self) -> str:
        # Only values that are no secret and no address are shown. The host,
        # the user, the database name, the port and the root path stay out of
        # logs.
        return (
            f"DatabaseSettings(runtime_mode={self.runtime_mode!r}, "
            f"auth_mode={self.auth_mode!r}, sslmode={self.sslmode!r})"
        )


def contains_role_secrets(mapping: Mapping, *, production: bool) -> bool:
    """Tell whether a mapping holds a migration, maintenance or unknown secret.

    Only the names are checked, and one such name is enough, even with an empty
    value. Names are compared in upper case.

    Development: a name that starts with CARELOG_ and contains MIGRAT or
    MAINTENANCE.

    Production: any CARELOG_* name that is not in PRODUCTION_ALLOWED_NAMES, any
    name that contains MIGRAT, MAINTENANCE, ADMIN or OWNER (with or without the
    prefix), PGPASSWORD and DATABASE_URL.
    """
    for name in mapping:
        if type(name) is not str:
            continue
        if production:
            if _is_production_secret_name(name):
                return True
        else:
            if _is_development_secret_name(name):
                return True
    return False


def _is_development_secret_name(name: str) -> bool:
    """Tell whether a development variable name names a role secret."""
    upper_name = name.upper()
    if not upper_name.startswith(ROLE_SECRET_NAME_PREFIX):
        return False
    for word in ROLE_SECRET_NAME_WORDS:
        if word in upper_name:
            return True
    return False


def _is_production_secret_name(name: str) -> bool:
    """Tell whether a production variable name is not allowed."""
    upper_name = name.upper()
    if upper_name in PRODUCTION_SECRET_NAMES:
        return True
    for word in PRODUCTION_SECRET_NAME_WORDS:
        if word in upper_name:
            return True
    if upper_name.startswith(ROLE_SECRET_NAME_PREFIX):
        # The allowed names must match exactly, so a name in lower case is
        # refused too.
        if name not in PRODUCTION_ALLOWED_NAMES:
            return True
    return False


def contains_libpq_variables(mapping: Mapping) -> bool:
    """Tell whether a mapping holds a variable that starts with PG."""
    for name in mapping:
        if type(name) is not str:
            continue
        if name.upper().startswith(PG_VARIABLE_PREFIX):
            return True
    return False


def build_development_settings(
    config: Mapping, environ: Mapping, runtime_mode: str
) -> DatabaseSettings:
    """Build settings from the .env mapping in development or test mode."""
    if is_production_mode(runtime_mode):
        raise ConfigurationError(NOT_PRODUCTION_ERROR)
    if contains_role_secrets(config, production=False):
        raise ConfigurationError(ROLE_SECRET_ERROR)
    if contains_role_secrets(environ, production=False):
        raise ConfigurationError(ROLE_SECRET_ERROR)
    return build_database_settings(config, runtime_mode=runtime_mode)


def load_production_database_settings(
    environ: Mapping[str, str] | None = None,
    *,
    approved_root_fingerprints: frozenset[str] | None = None,
) -> DatabaseSettings:
    """Build settings from the process environment only.

    The .env file is never opened. The environment must be a production one,
    must not hold migration, maintenance, PG or unknown CARELOG_* variables,
    and must describe a verified TLS connection with an approved root file.

    approved_root_fingerprints is for trusted code and tests. It is
    PRODUCTION_APPROVED_ROOT_FINGERPRINTS when it is not given, and it never
    comes from the environment.
    """
    if environ is None:
        environ = os.environ

    runtime_mode = get_runtime_mode(environ)
    if not is_production_mode(runtime_mode):
        raise ConfigurationError(NOT_PRODUCTION_ERROR)
    if contains_role_secrets(environ, production=True):
        raise ConfigurationError(ROLE_SECRET_ERROR)
    if contains_libpq_variables(environ):
        raise ConfigurationError(LIBPQ_VARIABLE_ERROR)
    return build_database_settings(
        environ,
        runtime_mode=runtime_mode,
        approved_root_fingerprints=approved_root_fingerprints,
    )


def build_database_settings(
    mapping: Mapping,
    *,
    runtime_mode: str,
    approved_root_fingerprints: frozenset[str] | None = None,
) -> DatabaseSettings:
    """Check a mapping of CARELOG_PG_* settings and build the settings.

    Production rules apply when the runtime mode is production or staging.
    They use approved_root_fingerprints, which is
    PRODUCTION_APPROVED_ROOT_FINGERPRINTS when it is not given.
    """
    production = is_production_mode(runtime_mode)
    if approved_root_fingerprints is None:
        approved_root_fingerprints = PRODUCTION_APPROVED_ROOT_FINGERPRINTS

    host = _read_text(mapping, HOST_SETTING, required=True)
    port = _read_text(mapping, PORT_SETTING, required=True)
    dbname = _read_text(mapping, DATABASE_SETTING, required=True)
    user = _read_text(mapping, USER_SETTING, required=True)
    sslmode = _read_text(mapping, SSLMODE_SETTING, required=False)
    sslrootcert = _read_text(mapping, SSLROOTCERT_SETTING, required=False)

    _check_port(port)
    if user == MIGRATION_USER_NAME:
        raise ConfigurationError(MIGRATION_USER_ERROR)
    if sslmode is not None and sslmode not in SSLMODES:
        raise ConfigurationError(INVALID_SETTING_ERROR + SSLMODE_SETTING)

    auth_mode = _read_auth_mode(mapping)
    connect_timeout = _read_connect_timeout(mapping)
    secret = _read_secret(mapping, auth_mode)

    if production:
        _check_production_settings(
            host,
            user,
            auth_mode,
            secret,
            sslmode,
            sslrootcert,
            approved_root_fingerprints,
        )

    return DatabaseSettings(
        runtime_mode=runtime_mode,
        host=host,
        port=port,
        dbname=dbname,
        user=user,
        auth_mode=auth_mode,
        sslmode=sslmode,
        sslrootcert=sslrootcert,
        connect_timeout=connect_timeout,
        secret=secret,
    )


def _read_text(mapping: Mapping, name: str, *, required: bool) -> str | None:
    """Return a setting as plain text, or None if it is optional and empty."""
    value = mapping.get(name)
    if value is None or value == "":
        if required:
            raise ConfigurationError(MISSING_SETTING_ERROR + name)
        return None

    if type(value) is not str:
        raise ConfigurationError(INVALID_SETTING_ERROR + name)
    if len(value) > MAX_SETTING_LENGTH:
        raise ConfigurationError(INVALID_SETTING_ERROR + name)
    if value != value.strip():
        raise ConfigurationError(INVALID_SETTING_ERROR + name)
    for character in value:
        if ord(character) < 32 or ord(character) == 127:
            raise ConfigurationError(INVALID_SETTING_ERROR + name)
    return value


def _check_port(port: str) -> None:
    """Raise an error unless the port is a number from 1 to 65535."""
    if not port.isascii() or not port.isdecimal():
        raise ConfigurationError(INVALID_SETTING_ERROR + PORT_SETTING)
    number = int(port)
    if number < 1 or number > 65535:
        raise ConfigurationError(INVALID_SETTING_ERROR + PORT_SETTING)


def _read_auth_mode(mapping: Mapping) -> str:
    """Return the auth mode. It is "password" when nothing is set."""
    auth_mode = _read_text(mapping, AUTH_MODE_SETTING, required=False)
    if auth_mode is None:
        return AUTH_MODE_PASSWORD
    if auth_mode not in AUTH_MODES:
        raise ConfigurationError(INVALID_SETTING_ERROR + AUTH_MODE_SETTING)
    return auth_mode


def _read_connect_timeout(mapping: Mapping) -> int:
    """Return the connect timeout in seconds."""
    text = _read_text(mapping, CONNECT_TIMEOUT_SETTING, required=False)
    if text is None:
        return DEFAULT_CONNECT_TIMEOUT
    if not text.isascii() or not text.isdecimal():
        raise ConfigurationError(INVALID_SETTING_ERROR + CONNECT_TIMEOUT_SETTING)
    seconds = int(text)
    if seconds < MIN_CONNECT_TIMEOUT or seconds > MAX_CONNECT_TIMEOUT:
        raise ConfigurationError(INVALID_SETTING_ERROR + CONNECT_TIMEOUT_SETTING)
    return seconds


def _read_secret(mapping: Mapping, auth_mode: str) -> DatabaseSecret | None:
    """Return the password secret, or None in iam-token mode."""
    password = mapping.get(PASSWORD_SETTING)

    if auth_mode == AUTH_MODE_IAM_TOKEN:
        # A static password must never be a fallback for a token.
        if password is not None:
            raise ConfigurationError(IAM_PASSWORD_ERROR)
        return None

    if password is None or password == "":
        raise ConfigurationError(MISSING_SETTING_ERROR + PASSWORD_SETTING)

    secret = None
    try:
        secret = DatabaseSecret(password)
    except (TypeError, ValueError):
        # The new error is raised below, outside this block, so that the first
        # error is not attached to it in the exception chain.
        pass
    if secret is None:
        raise ConfigurationError(INVALID_SETTING_ERROR + PASSWORD_SETTING)
    return secret


def _check_production_settings(
    host: str,
    user: str,
    auth_mode: str,
    secret: DatabaseSecret | None,
    sslmode: str | None,
    sslrootcert: str | None,
    approved_root_fingerprints: frozenset[str],
) -> None:
    """Raise an error unless the settings may be used in production."""
    _check_production_host(host)

    if user.lower() in FORBIDDEN_PRODUCTION_USERS:
        raise ConfigurationError(PRODUCTION_USER_ERROR)

    if auth_mode == AUTH_MODE_PASSWORD:
        _check_production_password(secret.reveal(), user)

    # An unencrypted or unverified connection is never allowed.
    if sslmode != PRODUCTION_SSLMODE:
        raise ConfigurationError(SSLMODE_ERROR)
    if sslrootcert is None:
        raise ConfigurationError(SSLROOTCERT_REQUIRED_ERROR)
    _check_root_certificate(sslrootcert, approved_root_fingerprints)


def _check_production_host(host: str) -> None:
    """Raise an error if the host is a local or a unix socket address."""
    for character in host:
        if character not in HOST_CHARACTERS:
            raise ConfigurationError(PRODUCTION_HOST_ERROR)

    lowered = host.lower()
    if lowered == "localhost" or lowered.endswith(".localhost"):
        raise ConfigurationError(PRODUCTION_HOST_ERROR)

    address = None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        # A host name is not an IP address. This is the normal case.
        pass
    if address is not None:
        if address.is_loopback or address.is_unspecified:
            raise ConfigurationError(PRODUCTION_HOST_ERROR)


def _check_production_password(password: str, user: str) -> None:
    """Raise an error if the password is short, default or the user name."""
    if len(password) < MIN_PRODUCTION_PASSWORD_LENGTH:
        raise ConfigurationError(PRODUCTION_PASSWORD_ERROR)
    if password.lower() in WEAK_PASSWORDS:
        raise ConfigurationError(PRODUCTION_PASSWORD_ERROR)
    if password == user:
        raise ConfigurationError(PRODUCTION_PASSWORD_ERROR)


def _check_root_certificate(
    path: str, approved_root_fingerprints: frozenset[str]
) -> None:
    """Raise an error unless the path is an approved root certificate file."""
    if path == "system":
        raise ConfigurationError(SYSTEM_ROOT_ERROR)
    if not os.path.isabs(path):
        raise ConfigurationError(ROOT_PATH_ERROR)

    content = _read_root_certificate(path)
    if content is None:
        raise ConfigurationError(ROOT_FILE_ERROR)
    if len(content) == 0 or len(content) > MAX_ROOT_CERTIFICATE_BYTES:
        raise ConfigurationError(ROOT_CONTENT_ERROR)

    certificate_count = content.count(CERTIFICATE_MARKER)
    if certificate_count < 1 or certificate_count > MAX_ROOT_CERTIFICATES:
        raise ConfigurationError(ROOT_CONTENT_ERROR)

    # The fingerprint covers the exact bytes that were read.
    fingerprint = hashlib.sha256(content).hexdigest()
    if fingerprint not in approved_root_fingerprints:
        raise ConfigurationError(ROOT_NOT_APPROVED_ERROR)


def _read_root_certificate(path: str) -> bytes | None:
    """Return the file content, or None if it is not a trusted regular file.

    O_NOFOLLOW refuses a symbolic link in the last part of the path.
    O_NONBLOCK stops a special file such as a pipe from blocking the open. The
    type, the owner and the permissions are checked on the opened file, so the
    file cannot be swapped between the check and the read.
    """
    descriptor = None
    content = None
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        info = os.fstat(descriptor)
        if _is_trusted_file(info):
            content = _read_limited(descriptor)
    except OSError:
        content = None
    finally:
        if descriptor is not None:
            os.close(descriptor)
    return content


def _is_trusted_file(info: os.stat_result) -> bool:
    """Tell whether the file is regular, safely owned and not shared-writable."""
    if not stat.S_ISREG(info.st_mode):
        return False
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return False
    if info.st_uid != 0 and info.st_uid != os.geteuid():
        return False
    return True


def _read_limited(descriptor: int) -> bytes:
    """Read the file, but stop one byte after the size limit."""
    pieces = []
    total = 0
    while total <= MAX_ROOT_CERTIFICATE_BYTES:
        piece = os.read(descriptor, ROOT_READ_CHUNK_BYTES)
        if len(piece) == 0:
            break
        pieces.append(piece)
        total = total + len(piece)
    return b"".join(pieces)
