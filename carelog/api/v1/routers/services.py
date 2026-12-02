from fastapi import APIRouter, Depends, status

from carelog.services.services import get_services
from carelog.api.dependencies import get_current_user_id
from carelog.api.v1.schemas.services import ServiceResponse

router = APIRouter()

@router.get("/services", response_model=list[ServiceResponse], status_code=status.HTTP_200_OK)
def list_services(actor_user_id: int = Depends(get_current_user_id)):
    services = get_services(actor_user_id)
    return services
