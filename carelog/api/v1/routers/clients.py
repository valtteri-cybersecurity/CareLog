from fastapi import APIRouter, Depends

from carelog.services.clients import get_clients
from carelog.api.dependencies import get_current_user_id
from carelog.api.v1.schemas.clients import ClientResponse

router = APIRouter()

@router.get("/clients", response_model=list[ClientResponse])
def list_clients(actor_user_id: int = Depends(get_current_user_id)):
    clients = get_clients(actor_user_id)
    return clients