from fastapi import APIRouter, Depends, HTTPException, Path, Query, status

from carelog.services.users import (
    add_user,
    deactivate_user,
    get_user,
    get_users,
    update_user,
)
from carelog.api.errors import (
    AuthenticationRequiredResponse,
    ForbiddenResponse,
    InvalidInputResponse,
)
from carelog.api.dependencies import get_current_user_id
from carelog.api.v1.schemas.users import (
    UserCreate,
    UserCreateResponse,
    UserNotFoundResponse,
    UserResponse,
    UserUpdate,
)

router = APIRouter()


@router.get(
    "/users",
    response_model=list[UserResponse],
    status_code=status.HTTP_200_OK,
    responses={
        401: {
            "model": AuthenticationRequiredResponse,
            "description": "Authentication required",
        },
        403: {
            "model": ForbiddenResponse,
            "description": "Forbidden",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def list_users(
    role: str | None = Query(default=None),
    is_active: bool | None = Query(default=None),
    actor_user_id: int = Depends(get_current_user_id),
):
    # Admin only. Without filters every account is listed, also the
    # deactivated ones.
    return get_users(
        actor_user_id=actor_user_id,
        role=role,
        is_active=is_active,
    )


@router.post(
    "/users",
    response_model=UserCreateResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        401: {
            "model": AuthenticationRequiredResponse,
            "description": "Authentication required",
        },
        403: {
            "model": ForbiddenResponse,
            "description": "Forbidden",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input, or the email is already in use",
        },
    },
)
def create_user(
    user: UserCreate,
    actor_user_id: int = Depends(get_current_user_id),
):
    # Admin only. The new account cannot sign in: it has no password or
    # other credentials.
    user_data = user.model_dump()

    user_id = add_user(
        actor_user_id=actor_user_id,
        **user_data,
    )

    return {"id": user_id}


@router.get(
    "/users/{user_id}",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    responses={
        401: {
            "model": AuthenticationRequiredResponse,
            "description": "Authentication required",
        },
        403: {
            "model": ForbiddenResponse,
            "description": "Forbidden",
        },
        404: {
            "model": UserNotFoundResponse,
            "description": "User not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def get_user_by_id(
    user_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    # A worker gets only their own account. Another account gives the same
    # 404 as a missing one.
    user = get_user(
        actor_user_id=actor_user_id,
        user_id=user_id,
    )

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    return user


@router.patch(
    "/users/{user_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        401: {
            "model": AuthenticationRequiredResponse,
            "description": "Authentication required",
        },
        403: {
            "model": ForbiddenResponse,
            "description": "Forbidden",
        },
        404: {
            "model": UserNotFoundResponse,
            "description": "User not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": (
                "Invalid input, the email is already in use, or the last "
                "active admin would lose the role"
            ),
        },
    },
)
def update_user_by_id(
    changes: UserUpdate,
    user_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    # Admin only. A role change takes effect from the next request; future
    # server side sessions of the account will also have to be revoked.
    update_data = changes.model_dump(exclude_unset=True)

    updated = update_user(
        actor_user_id=actor_user_id,
        user_id=user_id,
        changes=update_data,
    )

    if updated is False:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    return None


@router.post(
    "/users/{user_id}/deactivate",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        401: {
            "model": AuthenticationRequiredResponse,
            "description": "Authentication required",
        },
        403: {
            "model": ForbiddenResponse,
            "description": "Forbidden",
        },
        404: {
            "model": UserNotFoundResponse,
            "description": "User not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input, or the admin's own account",
        },
    },
)
def deactivate_user_by_id(
    user_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    # Admin only. The user is not deleted. Repeating the request for an
    # inactive account also gives 204. Future server side sessions of the
    # account will also have to be revoked.
    deactivated = deactivate_user(
        actor_user_id=actor_user_id,
        user_id=user_id,
    )

    if deactivated is False:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    return None
