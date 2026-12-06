"""The runtime mode of the CareLog process.

The mode comes only from the process environment variable CARELOG_ENV, which
the deployment, the developer or the test run must set. It is never read from
the .env file, so a stray .env file cannot turn a production process into a
development one. A missing variable is an error and never means development.

    development, test   local work. Settings may come from the .env file.
    production          real data. Settings come only from the environment.
    staging             treated exactly like production.

On AWS Lambda only production and staging are accepted. A Lambda is detected
by one of the variables below. This is a guard against a wrong configuration
and not a security boundary, because anyone who controls the environment of the
process can also remove those variables.
"""

import os
from collections.abc import Mapping

from carelog.config.errors import ConfigurationError

RUNTIME_MODE_VARIABLE = "CARELOG_ENV"
LAMBDA_VARIABLES = (
    "AWS_LAMBDA_FUNCTION_NAME",
    "AWS_LAMBDA_RUNTIME_API",
    "LAMBDA_TASK_ROOT",
)

MODE_DEVELOPMENT = "development"
MODE_TEST = "test"
MODE_PRODUCTION = "production"
MODE_STAGING = "staging"

NON_PRODUCTION_MODES = (MODE_DEVELOPMENT, MODE_TEST)
PRODUCTION_MODES = (MODE_PRODUCTION, MODE_STAGING)

MODE_REQUIRED_ERROR = "CARELOG_ENV must be set"
MODE_LAMBDA_ERROR = "CARELOG_ENV must be production or staging on AWS Lambda"
MODE_INVALID_ERROR = "CARELOG_ENV has an unsupported value"


def is_lambda_environment(environ: Mapping[str, str] | None = None) -> bool:
    """Tell whether the environment looks like an AWS Lambda function."""
    if environ is None:
        environ = os.environ
    for name in LAMBDA_VARIABLES:
        if name in environ:
            return True
    return False


def has_all_lambda_variables(environ: Mapping[str, str] | None = None) -> bool:
    """Tell whether every Lambda variable is present.

    A permission, such as accepting the temporary credentials of the function
    role, needs all of them. A restriction needs only one, see above.
    """
    if environ is None:
        environ = os.environ
    for name in LAMBDA_VARIABLES:
        if name not in environ:
            return False
    return True


def get_runtime_mode(environ: Mapping[str, str] | None = None) -> str:
    """Return the validated runtime mode of the process.

    environ is the process environment. It is os.environ when it is not given.
    CARELOG_ENV must be set, and its value must match exactly, so "Production"
    or an empty text is refused and never guessed. On Lambda the value must be
    production or staging. Nothing is cached, because every call reads the
    environment again.
    """
    if environ is None:
        environ = os.environ

    if RUNTIME_MODE_VARIABLE not in environ:
        raise ConfigurationError(MODE_REQUIRED_ERROR)

    mode = environ[RUNTIME_MODE_VARIABLE]
    if mode in PRODUCTION_MODES:
        return mode
    if mode in NON_PRODUCTION_MODES:
        if is_lambda_environment(environ):
            raise ConfigurationError(MODE_LAMBDA_ERROR)
        return mode

    raise ConfigurationError(MODE_INVALID_ERROR)


def is_production_mode(mode: str) -> bool:
    """Tell whether the mode must be handled as production."""
    return mode in PRODUCTION_MODES
