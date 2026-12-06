from fastapi import HTTPException, status
from dotenv import dotenv_values

from carelog.config.errors import ConfigurationError
from carelog.config.runtime_mode import MODE_DEVELOPMENT
from carelog.config.runtime_mode import get_runtime_mode


def get_current_user_id() -> int:
    # The runtime mode comes from the process environment. The .env file
    # can never turn production into development, and it is not read at all
    # unless the process runs in development mode.
    runtime_mode = None
    try:
        runtime_mode = get_runtime_mode()
    except ConfigurationError:
        runtime_mode = None

    if runtime_mode != MODE_DEVELOPMENT:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required"
        )

    settings = dotenv_values(".env")
    environment = settings.get("CARELOG_ENV")

    if environment != "development":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required"
        )

    user_id = settings.get("CARELOG_DEV_USER_ID")

    if not user_id or not user_id.isdecimal():
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error"
        )
    try:
        user_id = int(user_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error"
        )

    if user_id <= 0:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error"
        )

    return user_id

