"""Error types for the configuration, startup and database credentials.

Every message is fixed. A message never holds a password, a token, a DSN, a
host name or any other input value. A setting may be named in a message, but
only by a constant name that comes from this code.
"""


class ConfigurationError(ValueError):
    """A setting is missing, invalid or not allowed in the runtime mode.

    This is a ValueError, so code that already handles bad settings with
    "except ValueError", such as the readiness check, keeps working.
    """


class DatabaseConnectionError(ConnectionError):
    """A database connection could not be opened.

    The error of the database driver is never attached to it, because that
    error can contain a host name or a user name.
    """


class CredentialError(DatabaseConnectionError):
    """A short-lived database credential is missing or cannot be used."""


STARTUP_REFUSED_ERROR = "startup security checks failed"


class StartupSecurityError(Exception):
    """The application must not start in this environment.

    blockers is a tuple of fixed codes that name what failed. The message ends
    with the same codes. Neither the message nor the codes hold a value from the
    environment.
    """

    def __init__(self, blockers: tuple[str, ...]) -> None:
        message = STARTUP_REFUSED_ERROR
        if len(blockers) > 0:
            message = message + ": " + ", ".join(blockers)
        super().__init__(message)
        self.blockers = tuple(blockers)

    def __reduce__(self) -> tuple[type, tuple[tuple[str, ...]]]:
        # Copying must keep the blockers, which are not part of args.
        return (StartupSecurityError, (self.blockers,))
