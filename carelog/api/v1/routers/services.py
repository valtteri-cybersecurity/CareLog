from fastapi import APIRouter, Depends, HTTPException, Path, status

from carelog.api.dependencies import get_current_user_id
from carelog.api.errors import (
    AuthenticationRequiredResponse,
    ForbiddenResponse,
    InvalidInputResponse,
)
from carelog.api.v1.schemas.services import (
    ServiceResponse,
    ServiceCreate,
    ServiceCreateResponse,
    ServiceUpdate,
    ServiceNotFoundResponse,
)
from carelog.services.services import (
    get_services,
    add_service,
    get_service,
    update_service,
)


router = APIRouter()


@router.get(
    "/services",
    response_model=list[ServiceResponse],
    status_code=status.HTTP_200_OK,
)
def list_services(
    actor_user_id: int = Depends(get_current_user_id),
):
    services = get_services(actor_user_id)

    return services


@router.post(
    "/services",
    response_model=ServiceCreateResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        }
    },
)
def create_service(
    service: ServiceCreate,
    actor_user_id: int = Depends(get_current_user_id),
):
    service_data = service.model_dump()

    service_id = add_service(
        actor_user_id=actor_user_id,
        **service_data,
    )

    return {"id": service_id}


@router.get(
    "/services/{service_id}",
    response_model=ServiceResponse,
    status_code=status.HTTP_200_OK,
    responses={
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        }
    },
)
def get_service_by_id(
    service_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    service = get_service(
        actor_user_id=actor_user_id,
        service_id=service_id,
    )

    if service is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Service not found",
        )

    return service


@router.patch(
    "/services/{service_id}",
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
            "model": ServiceNotFoundResponse,
            "description": "Service not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def update_service_by_id(
    changes: ServiceUpdate,
    service_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    # Only the fields the request actually gave are updated: a missing
    # field keeps its value, an explicit null clears an optional field
    # and a null name is rejected by the service layer.

    update_data = changes.model_dump(exclude_unset=True)

    updated = update_service(
        actor_user_id=actor_user_id,
        service_id=service_id,
        changes=update_data,
    )

    if updated is False:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Service not found",
        )

    return None