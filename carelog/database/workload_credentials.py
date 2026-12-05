"""Short-lived database credentials of a cloud workload (interfaces only).

A later database, such as a serverless one, is reached with a token that the
platform role of the workload can create, not with a stored password. This
module only describes that boundary. It makes no cloud call and needs no cloud
library.

Rules for the connection code:

    - A credential is fetched for every connection attempt. Nothing is kept
      between attempts, so a credential is never used after it expires.
    - A credential that is expired, or that expires within the skew below, is
      rejected.
    - If the provider fails or answers badly, the attempt fails. There is no
      retry with a password or with weaker settings.

Error messages are fixed and never hold the token.
"""

from datetime import datetime
from datetime import timedelta
from datetime import timezone
from typing import NoReturn
from typing import Protocol

from carelog.config.errors import CredentialError

# A credential that ends sooner than this after "now" is refused, because it
# could expire while the connection is being opened.
CREDENTIAL_EXPIRY_SKEW = timedelta(seconds=60)

# A credential that stays valid longer than this after "now" is refused. A
# short life limits the damage of a leaked token.
MAX_CREDENTIAL_LIFETIME = timedelta(minutes=60)

MAX_TOKEN_LENGTH = 16384

NO_PROVIDER_ERROR = "no database credential provider is configured"
PROVIDER_FAILED_ERROR = "database credential provider failed"
RESPONSE_ERROR = "database credential provider returned an unusable response"
EXPIRED_ERROR = "database credential is expired or about to expire"
LIFETIME_ERROR = "database credential lives longer than allowed"
TOKEN_TYPE_ERROR = "token must be str"
TOKEN_VALUE_ERROR = "invalid token"
EXPIRES_TYPE_ERROR = "expires_at must be datetime"
EXPIRES_VALUE_ERROR = "expires_at must be timezone aware and in UTC"
NOW_TYPE_ERROR = "now must be datetime"
NOW_VALUE_ERROR = "now must be timezone aware and in UTC"
SECRET_CHANGE_ERROR = "credentials cannot be changed"
SECRET_COPY_ERROR = "credentials cannot be pickled or copied"


class WorkloadCredential:
    """A short-lived database token and the moment it expires."""

    # A plain class with __slots__, like the other secret holders, so that
    # vars() or asdict() cannot collect the token from it.
    __slots__ = ("_token", "_expires_at")

    def __init__(self, *, token: str, expires_at: datetime) -> None:
        if type(token) is not str:
            raise TypeError(TOKEN_TYPE_ERROR)
        if len(token) == 0 or len(token) > MAX_TOKEN_LENGTH:
            raise ValueError(TOKEN_VALUE_ERROR)
        if "\x00" in token:
            raise ValueError(TOKEN_VALUE_ERROR)
        _check_utc_datetime(expires_at, EXPIRES_TYPE_ERROR, EXPIRES_VALUE_ERROR)
        # object.__setattr__ is needed because __setattr__ below refuses.
        object.__setattr__(self, "_token", token)
        object.__setattr__(self, "_expires_at", expires_at)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError(SECRET_CHANGE_ERROR)

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError(SECRET_CHANGE_ERROR)

    @property
    def token(self) -> str:
        """Return the secret token."""
        return self._token

    @property
    def expires_at(self) -> datetime:
        """Return the expiry moment, which is timezone aware and in UTC."""
        return self._expires_at

    def __repr__(self) -> str:
        # A fixed text keeps the token out of logs and debug output.
        return "WorkloadCredential(<hidden>)"

    def __reduce__(self) -> NoReturn:
        raise TypeError(SECRET_COPY_ERROR)


class DatabaseCredentialProvider(Protocol):
    """What a provider of short-lived database credentials must offer.

    A class does not need to inherit from this one. It only needs the same
    method. A provider that cannot give a valid credential must raise an
    error, and must not return a stored password.
    """

    def get_credential(self, now: datetime) -> WorkloadCredential:
        """Return a new credential that is valid at the moment "now"."""


def utc_now() -> datetime:
    """Return the current time, timezone aware and in UTC."""
    return datetime.now(timezone.utc)


def get_checked_credential(
    provider: DatabaseCredentialProvider | None, *, now: datetime
) -> WorkloadCredential:
    """Ask the provider for a credential and check the answer.

    This must be called again for every connection attempt. It never caches.
    Any failure raises CredentialError, and the caller must not try a weaker
    way of connecting.
    """
    if provider is None:
        raise CredentialError(NO_PROVIDER_ERROR)
    _check_utc_datetime(now, NOW_TYPE_ERROR, NOW_VALUE_ERROR)

    credential = None
    try:
        credential = provider.get_credential(now)
    except Exception:
        # The provider error can hold secrets or endpoints, so it is dropped.
        # The new error is raised below, outside this block.
        credential = None
    if credential is None:
        raise CredentialError(PROVIDER_FAILED_ERROR)

    check_credential_validity(credential, now=now)
    return credential


def check_credential_validity(credential: object, *, now: datetime) -> None:
    """Raise CredentialError unless the credential is usable at "now".

    A credential must be a WorkloadCredential. It must stay valid for longer
    than CREDENTIAL_EXPIRY_SKEW and for no longer than MAX_CREDENTIAL_LIFETIME
    after "now".
    """
    _check_utc_datetime(now, NOW_TYPE_ERROR, NOW_VALUE_ERROR)

    if type(credential) is not WorkloadCredential:
        raise CredentialError(RESPONSE_ERROR)

    expires_at = None
    token = None
    try:
        expires_at = credential.expires_at
        token = credential.token
    except AttributeError:
        # An object that was created without __init__ has no values.
        expires_at = None
    if expires_at is None or token is None:
        raise CredentialError(RESPONSE_ERROR)
    if type(token) is not str or len(token) == 0:
        raise CredentialError(RESPONSE_ERROR)
    if type(expires_at) is not datetime:
        raise CredentialError(RESPONSE_ERROR)
    if expires_at.tzinfo is None:
        raise CredentialError(RESPONSE_ERROR)

    if expires_at <= now + CREDENTIAL_EXPIRY_SKEW:
        raise CredentialError(EXPIRED_ERROR)
    if expires_at > now + MAX_CREDENTIAL_LIFETIME:
        raise CredentialError(LIFETIME_ERROR)


def _check_utc_datetime(value: object, type_error: str, value_error: str) -> None:
    """Raise an error unless the value is a timezone aware UTC datetime."""
    if type(value) is not datetime:
        raise TypeError(type_error)
    if value.tzinfo is None:
        raise ValueError(value_error)
    if value.utcoffset() != timedelta(0):
        raise ValueError(value_error)
