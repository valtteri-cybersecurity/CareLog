import os
from pathlib import Path

from dotenv import dotenv_values
import psycopg

from carelog.config.errors import ConfigurationError
from carelog.config.errors import DatabaseConnectionError
from carelog.config.runtime_mode import get_runtime_mode
from carelog.config.runtime_mode import is_production_mode
from carelog.database.database_settings import AUTH_MODE_IAM_TOKEN
from carelog.database.database_settings import AUTH_MODE_SETTING
from carelog.database.database_settings import build_development_settings
from carelog.database.database_settings import load_production_database_settings
from carelog.database.workload_credentials import get_checked_credential
from carelog.database.workload_credentials import utc_now


PROJECT_DIR = Path(__file__).resolve().parent.parent.parent
ENV_FILE = PROJECT_DIR / ".env"

OVERRIDE_NOT_ALLOWED_ERROR = "connection overrides are not allowed in production"
PASSWORD_OVERRIDE_ERROR = "a password override is not allowed with iam-token"
CONNECTION_FAILED_ERROR = "the database connection failed"


def load_postgres_config():
    if not ENV_FILE.is_file():
        raise FileNotFoundError("The .env file was not found")

    config = dotenv_values(ENV_FILE)

    required_settings = [
        "CARELOG_PG_HOST",
        "CARELOG_PG_PORT",
        "CARELOG_PG_DATABASE",
        "CARELOG_PG_USER",
    ]

    # With iam-token the password is a short-lived credential, so a stored
    # password is neither needed nor allowed.
    if config.get(AUTH_MODE_SETTING) != AUTH_MODE_IAM_TOKEN:
        required_settings.append("CARELOG_PG_PASSWORD")

    for setting in required_settings:
        if not config.get(setting):
            raise ValueError(f"Missing required setting: {setting}")

    return config


def load_database_settings(environ=None, approved_root_fingerprints=None):
    """Return the injected database settings for the runtime mode.

    Production and staging read only the process environment and never open
    the .env file. Development and test read the .env file.
    approved_root_fingerprints is for trusted code and tests and is used in
    production only. It defaults to the allowlist in database_settings.
    """
    if environ is None:
        environ = os.environ

    runtime_mode = get_runtime_mode(environ)

    if is_production_mode(runtime_mode):
        return load_production_database_settings(
            environ, approved_root_fingerprints=approved_root_fingerprints
        )

    config = load_postgres_config()
    return build_development_settings(config, environ, runtime_mode)


def get_postgres_connection(
    database=None, user=None, password=None, *, credential_provider=None
):
    """Open a database connection from the injected settings.

    database, user and password are overrides for the migration code path.
    They are refused in production, where only the runtime settings are used.
    credential_provider is needed only when the auth mode is iam-token. A new
    credential is fetched for every call and is never kept.
    """
    settings = load_database_settings()

    production = is_production_mode(settings.runtime_mode)
    uses_token = settings.auth_mode == AUTH_MODE_IAM_TOKEN

    if production:
        if database is not None or user is not None or password is not None:
            raise ConfigurationError(OVERRIDE_NOT_ALLOWED_ERROR)
    if uses_token and password is not None:
        raise ConfigurationError(PASSWORD_OVERRIDE_ERROR)

    if database is None:
        database = settings.dbname

    if user is None:
        user = settings.user

    if password is None:
        if uses_token:
            # There is no fallback to a password if this fails.
            credential = get_checked_credential(credential_provider, now=utc_now())
            password = credential.token
        else:
            password = settings.secret.reveal()

    arguments = {
        "host": settings.host,
        "port": settings.port,
        "dbname": database,
        "user": user,
        "password": password,
        "connect_timeout": settings.connect_timeout,
        "options": "-c timezone=UTC",
    }

    # These TLS settings go to psycopg (libpq) unchanged. Production always
    # has sslmode verify-full and a root certificate file.
    if settings.sslmode is not None:
        arguments["sslmode"] = settings.sslmode
    if settings.sslrootcert is not None:
        arguments["sslrootcert"] = settings.sslrootcert

    # Production never tries Kerberos encryption and never accepts an old TLS
    # version.
    if production:
        arguments["gssencmode"] = "disable"
        arguments["ssl_min_protocol_version"] = "TLSv1.2"

    # The values are in the arguments now. The local names are cleared, so
    # that a traceback or a debugger does not show the secrets.
    password = None
    credential = None

    if production or uses_token:
        return _connect_with_fixed_error(arguments)

    connection = psycopg.connect(**arguments)

    return connection


def _connect_with_fixed_error(arguments):
    """Open a connection and hide the driver error if it fails.

    The error of the driver can hold the host name, the user name or other
    details, so it is not attached to the new error. The arguments, which hold
    the password, are cleared before the new error is raised.
    """
    connection = None
    try:
        connection = psycopg.connect(**arguments)
    except Exception:
        # The new error is raised below, outside this block, so that the
        # driver error is not attached to it in the exception chain. A
        # BaseException, such as the test guard, is not caught here.
        connection = None

    if connection is None:
        arguments.clear()
        raise DatabaseConnectionError(CONNECTION_FAILED_ERROR)

    return connection
