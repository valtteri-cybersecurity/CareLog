from fastapi import APIRouter, Depends, HTTPException, Path, status

from carelog.api.dependencies import get_current_user_id
from carelog.api.errors import InvalidInputResponse
from carelog.api.v1.schemas.services import (
    ServiceResponse,
    ServiceCreate,
    ServiceCreateResponse,
)
from carelog.services.services import (
    get_services,
    add_service,
    get_service,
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