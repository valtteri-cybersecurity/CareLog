from fastapi import APIRouter, Depends, status

from carelog.services.clients import get_clients, add_client
from carelog.api.errors import InvalidInputResponse
from carelog.api.dependencies import get_current_user_id
from carelog.api.v1.schemas.clients import ClientResponse, ClientCreate, ClientCreateResponse

router = APIRouter()

@router.get("/clients", response_model=list[ClientResponse])
def list_clients(actor_user_id: int = Depends(get_current_user_id)):
    clients = get_clients(actor_user_id)
    return clients

@router.post(
    "/clients",
    response_model=ClientCreateResponse,
    status_code=status.HTTP_201_CREATED,
    responses={422: {"model": InvalidInputResponse, "description": "Invalid input"}},
)
def create_client(client: ClientCreate, actor_user_id: int = Depends(get_current_user_id)):
    client_data = client.model_dump()
    client_id = add_client(actor_user_id=actor_user_id, **client_data)
    return {"id": client_id}