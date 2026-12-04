from fastapi import APIRouter, Depends, HTTPException, Path, status

from carelog.services.clients import (
    get_clients,
    add_client,
    get_client,
    update_client,
    archive_client,
)
from carelog.api.errors import (
    AuthenticationRequiredResponse,
    ForbiddenResponse,
    InvalidInputResponse,
)
from carelog.api.dependencies import get_current_user_id
from carelog.api.v1.schemas.clients import (
    ClientResponse,
    ClientCreate,
    ClientCreateResponse,
    ClientUpdate,
    ClientNotFoundResponse,
)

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


@router.get(
    "/clients/{client_id}",
    response_model=ClientResponse,
    status_code=status.HTTP_200_OK,
    responses={
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        }
    },
)
def get_client_by_id(
    client_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    client = get_client(
        actor_user_id=actor_user_id,
        client_id=client_id,
    )

    if client is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Client not found",
        )

    return client


@router.patch(
    "/clients/{client_id}",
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
            "model": ClientNotFoundResponse,
            "description": "Client not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def update_client_by_id(
    changes: ClientUpdate,
    client_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    # Only the fields the request actually gives are updated: a missing
    # field keeps its value, an explicit null clears an optional field
    # and a null name is rejected by the service layer.

    update_data = changes.model_dump(exclude_unset=True)

    updated = update_client(
        actor_user_id=actor_user_id,
        client_id=client_id,
        changes=update_data,
    )

    if updated is False:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Client not found",
        )

    return None


@router.post(
    "/clients/{client_id}/archive",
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
            "model": ClientNotFoundResponse,
            "description": "Client not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def archive_client_by_id(
    client_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    # Soft delete: the client row and its related records stay in the
    # database, and the client remains readable by ID but is hidden
    # from the client listing.

    archived = archive_client(
        actor_user_id=actor_user_id,
        client_id=client_id,
    )

    if archived is False:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Client not found",
        )

    return None