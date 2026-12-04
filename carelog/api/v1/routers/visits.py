from fastapi import APIRouter, Depends, HTTPException, Path, status

from carelog.services.visits import (
    add_completed_visit,
    add_planned_visit,
    cancel_visit,
    complete_visit,
    get_planned_visits,
    get_visit,
    update_visit,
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
    VisitCancel,
    VisitComplete,
    VisitCreateResponse,
    VisitNotFoundResponse,
    VisitResponse,
    VisitUpdate,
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


# The routes with a visit ID are declared after the fixed paths above, so
# that "planned" is never read as a visit ID.
@router.get(
    "/visits/{visit_id}",
    response_model=VisitResponse,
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
            "model": VisitNotFoundResponse,
            "description": "Visit not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def get_visit_by_id(
    visit_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    # Another worker's visit gives the same 404 as a missing one.
    visit = get_visit(
        actor_user_id=actor_user_id,
        visit_id=visit_id,
    )

    if visit is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Visit not found",
        )

    return visit


@router.patch(
    "/visits/{visit_id}",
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
            "model": VisitNotFoundResponse | ServiceNotFoundResponse,
            "description": "Visit or service not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def update_visit_by_id(
    changes: VisitUpdate,
    visit_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    # A field left out keeps its value; only the given fields are updated.
    update_data = changes.model_dump(exclude_unset=True)

    updated = update_visit(
        actor_user_id=actor_user_id,
        visit_id=visit_id,
        changes=update_data,
    )

    if updated is False:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Visit not found",
        )

    return None


@router.post(
    "/visits/{visit_id}/complete",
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
            "model": VisitNotFoundResponse,
            "description": "Visit not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def complete_visit_by_id(
    completion: VisitComplete,
    visit_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    completion_data = completion.model_dump()

    completed = complete_visit(
        actor_user_id=actor_user_id,
        visit_id=visit_id,
        **completion_data,
    )

    if completed is False:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Visit not found",
        )

    return None


@router.post(
    "/visits/{visit_id}/cancel",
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
            "model": VisitNotFoundResponse,
            "description": "Visit not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def cancel_visit_by_id(
    cancellation: VisitCancel | None = None,
    visit_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    # The visit is not deleted, only its status changes.
    cancelled = cancel_visit(
        actor_user_id=actor_user_id,
        visit_id=visit_id,
    )

    if cancelled is False:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Visit not found",
        )

    return None
