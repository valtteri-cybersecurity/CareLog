from fastapi import APIRouter, Depends, status

from carelog.services.services import get_services, add_service
from carelog.api.dependencies import get_current_user_id
from carelog.api.v1.schemas.services import ServiceResponse, ServiceCreate, ServiceCreateResponse

router = APIRouter()

@router.get("/services", response_model=list[ServiceResponse], status_code=status.HTTP_200_OK)
def list_services(actor_user_id: int = Depends(get_current_user_id)):
    services = get_services(actor_user_id)
    return services


@router.post("/services", response_model=ServiceCreateResponse, status_code=status.HTTP_201_CREATED)
def create_service(service: ServiceCreate, actor_user_id: int = Depends(get_current_user_id)):
    service_data = service.model_dump()
    service_id = add_service(actor_user_id=actor_user_id, **service_data)
    return {"id": service_id}