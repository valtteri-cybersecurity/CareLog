from fastapi import APIRouter, Depends, status

from carelog.services.visits import (
    add_completed_visit,
    add_planned_visit,
    get_planned_visits,
)
from carelog.api.errors import (
    AuthenticationRequiredResponse,
    ForbiddenResponse,
    InvalidInputResponse,
)
from carelog.api.dependencies import get_current_user_id
from carelog.api.v1.schemas.clients import ClientNotFoundResponse
from carelog.api.v1.schemas.services import ServiceNotFoundResponse
from carelog.api.v1.schemas.visits import (
    CompletedVisitCreate,
    PlannedVisitCreate,
    PlannedVisitResponse,
    VisitCreateResponse,
)

router = APIRouter()


@router.get(
    "/visits/planned",
    response_model=list[PlannedVisitResponse],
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
    },
)
def list_planned_visits(actor_user_id: int = Depends(get_current_user_id)):
    # A worker gets their own visits, an admin the visits of every worker.
    visits = get_planned_visits(actor_user_id=actor_user_id)

    return visits


@router.post(
    "/visits/planned",
    response_model=VisitCreateResponse,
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
        404: {
            "model": ClientNotFoundResponse | ServiceNotFoundResponse,
            "description": "Client or service not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def create_planned_visit(
    visit: PlannedVisitCreate,
    actor_user_id: int = Depends(get_current_user_id),
):
    visit_data = visit.model_dump()

    visit_id = add_planned_visit(
        actor_user_id=actor_user_id,
        **visit_data,
    )

    return {"id": visit_id}


@router.post(
    "/visits/completed",
    response_model=VisitCreateResponse,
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
        404: {
            "model": ClientNotFoundResponse | ServiceNotFoundResponse,
            "description": "Client or service not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def create_completed_visit(
    visit: CompletedVisitCreate,
    actor_user_id: int = Depends(get_current_user_id),
):
    visit_data = visit.model_dump()

    visit_id = add_completed_visit(
        actor_user_id=actor_user_id,
        **visit_data,
    )

    return {"id": visit_id}
