from fastapi import HTTPException, status
from dotenv import dotenv_values

def get_current_user_id() -> int:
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
    