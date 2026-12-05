# HTTP error handling for the API layer.
#
# The service layer raises its own exception classes without knowing
# anything about HTTP. The handlers below turn them into HTTP responses.
# Responses never contain user data or internal error messages; only
# the exception class name is written to the server log.

import logging
from typing import Literal

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from pydantic import BaseModel

from carelog.services.exceptions import (
    InactiveUserError,
    InvalidUserRoleError,
    UserNotFoundError,
    AdminRequiredError,
    InputValidationError,
    ClientNotFoundError,
    ServiceNotFoundError,
    VisitNotFoundError,
)

# Logger named after this module (carelog.api.errors).
logger = logging.getLogger(__name__)


# The actor user ID does not match any user, so the caller is not
# a known user. 401 tells the client that authentication is needed.
# TODO: add a WWW-Authenticate header when real authentication exists.
async def user_not_found_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.warning("Request rejected: %s", type(exc).__name__)
    return JSONResponse(
        status_code=status.HTTP_401_UNAUTHORIZED,
        content={"detail": "Authentication required"},
    )


# The user is known but may not use the API: the account is inactive
# or the role is not allowed. Both get the same answer, so the client
# cannot learn which one it was.
async def forbidden_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.warning("Request rejected: %s", type(exc).__name__)
    return JSONResponse(
        status_code=status.HTTP_403_FORBIDDEN,
        content={"detail": "Forbidden"},
    )


class InvalidInputResponse(BaseModel):
    detail: Literal["Invalid input"]


# Matches the body of the 401 responses of the API: the unauthenticated
# dependency and the UserNotFoundError handler.
class AuthenticationRequiredResponse(BaseModel):
    detail: Literal["Authentication required"]


# Matches the body of the 403 responses of the API: the forbidden
# handler of InactiveUserError, InvalidUserRoleError and
# AdminRequiredError.
class ForbiddenResponse(BaseModel):
    detail: Literal["Forbidden"]


# Request and service validation errors share the same public response.
async def input_validation_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.warning("Request rejected: %s", type(exc).__name__)
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        content={"detail": "Invalid input"},
    )


# The request refers to a client that does not exist.
async def client_not_found_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.warning("Request rejected: %s", type(exc).__name__)
    return JSONResponse(
        status_code=status.HTTP_404_NOT_FOUND,
        content={"detail": "Client not found"},
    )


# The request refers to a service that does not exist.
async def service_not_found_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.warning("Request rejected: %s", type(exc).__name__)
    return JSONResponse(
        status_code=status.HTTP_404_NOT_FOUND,
        content={"detail": "Service not found"},
    )


# The request refers to a visit that does not exist or belongs to another
# worker.
async def visit_not_found_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.warning("Request rejected: %s", type(exc).__name__)
    return JSONResponse(
        status_code=status.HTTP_404_NOT_FOUND,
        content={"detail": "Visit not found"},
    )


def register_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(ClientNotFoundError, client_not_found_handler)
    app.add_exception_handler(ServiceNotFoundError, service_not_found_handler)
    app.add_exception_handler(VisitNotFoundError, visit_not_found_handler)
    app.add_exception_handler(InactiveUserError, forbidden_handler)
    app.add_exception_handler(InvalidUserRoleError, forbidden_handler)
    app.add_exception_handler(UserNotFoundError, user_not_found_handler)
    app.add_exception_handler(AdminRequiredError, forbidden_handler)
    app.add_exception_handler(InputValidationError, input_validation_handler)
    app.add_exception_handler(RequestValidationError, input_validation_handler)
