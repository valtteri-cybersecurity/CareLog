"""A request gate that does not depend on the startup hook alone.

The lifespan of the application runs the startup security check and records
the result on app.state. This middleware looks at that record for every
request. In production and staging a request is answered with a generic 503
unless the check has passed. Development and test are not affected.

The runtime mode is read again for every request. If it cannot be read, the
gate stays closed. This is plain ASGI middleware, so it does not change how
exceptions or dependencies behave.
"""

from fastapi import FastAPI
from fastapi.responses import JSONResponse

from carelog.config.errors import ConfigurationError
from carelog.config.runtime_mode import get_runtime_mode
from carelog.config.runtime_mode import is_production_mode

STARTUP_CHECKED_ATTRIBUTE = "startup_checked"
SERVICE_UNAVAILABLE_DETAIL = "Service unavailable"


def record_startup_check(app: FastAPI, passed: bool) -> None:
    """Record on the application whether the startup check has passed."""
    setattr(app.state, STARTUP_CHECKED_ATTRIBUTE, passed)


def request_may_proceed(app: FastAPI) -> bool:
    """Tell whether the application may answer requests now."""
    mode = None
    try:
        mode = get_runtime_mode()
    except ConfigurationError:
        mode = None
    if mode is None:
        return False

    if not is_production_mode(mode):
        return True

    return getattr(app.state, STARTUP_CHECKED_ATTRIBUTE, False) is True


class StartupGateMiddleware:
    """Refuses HTTP requests while the startup check has not passed."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        # The lifespan scope must always pass, because it runs the check.
        if scope["type"] == "http":
            if not request_may_proceed(scope["app"]):
                response = JSONResponse(
                    status_code=503,
                    content={"detail": SERVICE_UNAVAILABLE_DETAIL},
                )
                await response(scope, receive, send)
                return

        await self.app(scope, receive, send)
