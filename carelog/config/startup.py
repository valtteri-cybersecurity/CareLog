"""The startup security gate of the application.

check_production_startup runs when the application starts, not when a module
is imported. In development and test it only checks the runtime mode. In
production and staging it refuses to start unless every check passes:

    - the database settings are valid and use verified TLS
    - no development identity variable is present
    - no migration, maintenance or admin secret is present
    - no static AWS credential is present. A workload must get its credentials
      from the platform role when it makes a call, never from a configured key
      or profile. On AWS Lambda the platform itself injects the temporary
      credentials of the function role. They are accepted only when all three
      variables are present and the access key id starts with ASIA.
      Nothing about the key is ever put into an error.
    - CARELOG_ENV is set. A missing value never means development.
    - a key provider that the production allowlist approves is configured

No production key provider is approved yet and no factory for one exists, so
production startup fails closed today. The check creates no cloud client and
makes no network call.
"""

import os
from collections.abc import Mapping
from types import MappingProxyType

from carelog.config.errors import ConfigurationError
from carelog.config.errors import StartupSecurityError
from carelog.config.runtime_mode import get_runtime_mode
from carelog.config.runtime_mode import has_all_lambda_variables
from carelog.config.runtime_mode import is_production_mode
from carelog.database.database_settings import contains_role_secrets
from carelog.database.database_settings import load_production_database_settings
from carelog.security.key_management import require_production_provider

# Fixed codes that name what blocked the startup.
BLOCKER_RUNTIME_MODE = "runtime-mode-invalid"
BLOCKER_DEV_IDENTITY = "dev-identity-present"
BLOCKER_ROLE_SECRETS = "role-secrets-present"
BLOCKER_STATIC_AWS = "static-aws-credentials-present"
BLOCKER_DATABASE_SETTINGS = "database-settings-invalid"
BLOCKER_KEY_PROVIDER_MISSING = "key-provider-missing"
BLOCKER_KEY_PROVIDER_NOT_APPROVED = "key-provider-not-approved"

DEV_IDENTITY_PREFIX = "CARELOG_DEV_"
AWS_ACCESS_KEY_VARIABLE = "AWS_ACCESS_KEY_ID"
AWS_SECRET_KEY_VARIABLE = "AWS_SECRET_ACCESS_KEY"
AWS_SESSION_TOKEN_VARIABLE = "AWS_SESSION_TOKEN"
STATIC_AWS_VARIABLES = (
    AWS_ACCESS_KEY_VARIABLE,
    AWS_SECRET_KEY_VARIABLE,
    AWS_SESSION_TOKEN_VARIABLE,
)
# These are never allowed in production, also not on Lambda.
FORBIDDEN_AWS_VARIABLES = (
    "AWS_PROFILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_CONFIG_FILE",
    "AWS_SECURITY_TOKEN",
)
# The access key ids of temporary credentials start like this.
TEMPORARY_ACCESS_KEY_PREFIX = "ASIA"

# Maps each approved provider id to the exact adapter class. No provider is
# approved yet, so an empty mapping rejects every provider. A provider is added
# here only after it has passed its security review.
PRODUCTION_APPROVED_PROVIDERS: Mapping[str, type] = MappingProxyType({})


def check_production_startup(
    *,
    environ: Mapping[str, str] | None = None,
    key_provider: object | None = None,
    approved_providers: Mapping[str, type] | None = None,
    approved_root_fingerprints: frozenset[str] | None = None,
) -> str:
    """Return the runtime mode, or raise StartupSecurityError.

    environ is the process environment, which is os.environ when it is not
    given. key_provider is the configured production key provider, or None if
    there is none. approved_providers and approved_root_fingerprints are for
    trusted code and tests, and default to the allowlists of the code. The
    error holds only fixed blocker codes.
    """
    if environ is None:
        environ = os.environ
    if approved_providers is None:
        approved_providers = PRODUCTION_APPROVED_PROVIDERS

    mode = None
    try:
        mode = get_runtime_mode(environ)
    except ConfigurationError:
        mode = None
    if mode is None:
        raise StartupSecurityError((BLOCKER_RUNTIME_MODE,))

    if not is_production_mode(mode):
        return mode

    blockers = []

    if _contains_dev_identity(environ):
        blockers.append(BLOCKER_DEV_IDENTITY)
    if contains_role_secrets(environ, production=True):
        blockers.append(BLOCKER_ROLE_SECRETS)
    if _contains_static_aws_credentials(environ):
        blockers.append(BLOCKER_STATIC_AWS)
    if not _database_settings_are_valid(environ, approved_root_fingerprints):
        blockers.append(BLOCKER_DATABASE_SETTINGS)

    if key_provider is None:
        blockers.append(BLOCKER_KEY_PROVIDER_MISSING)
    else:
        if not _key_provider_is_approved(key_provider, approved_providers):
            blockers.append(BLOCKER_KEY_PROVIDER_NOT_APPROVED)

    if len(blockers) > 0:
        raise StartupSecurityError(tuple(blockers))

    return mode


def _contains_dev_identity(environ: Mapping[str, str]) -> bool:
    """Tell whether any CARELOG_DEV_* variable is present."""
    for name in environ:
        if type(name) is not str:
            continue
        if name.upper().startswith(DEV_IDENTITY_PREFIX):
            return True
    return False


def _contains_static_aws_credentials(environ: Mapping[str, str]) -> bool:
    """Tell whether the environment holds an AWS credential that is not allowed.

    The key id and the other values are only inspected and never returned.
    """
    for name in FORBIDDEN_AWS_VARIABLES:
        if name in environ:
            return True

    present_count = 0
    for name in STATIC_AWS_VARIABLES:
        if name in environ:
            present_count = present_count + 1

    if present_count == 0:
        return False

    # Outside Lambda no key is expected, so any key is a static credential.
    if not has_all_lambda_variables(environ):
        return True

    # On Lambda only the credentials that the platform injects are allowed.
    if present_count != len(STATIC_AWS_VARIABLES):
        return True
    return not _is_platform_injected_credential(environ)


def _is_platform_injected_credential(environ: Mapping[str, str]) -> bool:
    """Tell whether the three variables look like temporary role credentials."""
    access_key = environ[AWS_ACCESS_KEY_VARIABLE]
    secret_key = environ[AWS_SECRET_KEY_VARIABLE]
    session_token = environ[AWS_SESSION_TOKEN_VARIABLE]

    if type(access_key) is not str or type(secret_key) is not str:
        return False
    if type(session_token) is not str:
        return False
    if not access_key.startswith(TEMPORARY_ACCESS_KEY_PREFIX):
        return False
    if len(secret_key) == 0 or len(session_token) == 0:
        return False
    return True


def _database_settings_are_valid(
    environ: Mapping[str, str],
    approved_root_fingerprints: frozenset[str] | None,
) -> bool:
    """Tell whether the production database settings pass every check."""
    is_valid = True
    try:
        load_production_database_settings(
            environ, approved_root_fingerprints=approved_root_fingerprints
        )
    except Exception:
        # Any failure means that the settings cannot be trusted. The error is
        # not kept, so that it cannot carry a setting value.
        is_valid = False
    return is_valid


def _key_provider_is_approved(
    key_provider: object, approved_providers: Mapping[str, type]
) -> bool:
    """Tell whether the production allowlist approves the key provider."""
    is_approved = True
    try:
        require_production_provider(
            key_provider, approved_providers=approved_providers
        )
    except Exception:
        # A provider whose id or class cannot even be read is not approved. The
        # error is dropped, because it could describe the provider.
        is_approved = False
    return is_approved
