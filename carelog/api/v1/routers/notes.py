from datetime import date

from fastapi import APIRouter, Depends, HTTPException, Path, Query, status

from carelog.services.exceptions import VisitNotFoundError
from carelog.services.visit_notes import (
    add_visit_note,
    find_visit_note,
    find_visit_notes,
    get_client_notes,
    update_visit_note,
)
from carelog.api.errors import (
    AuthenticationRequiredResponse,
    ForbiddenResponse,
    InvalidInputResponse,
)
from carelog.api.dependencies import get_current_user_id
from carelog.api.v1.schemas.notes import (
    NoteCreate,
    NoteCreateResponse,
    NoteNotFoundResponse,
    NoteResponse,
    NoteUpdate,
)
from carelog.api.v1.schemas.visits import VisitNotFoundResponse

router = APIRouter()


@router.get(
    "/visits/{visit_id}/notes",
    response_model=list[NoteResponse],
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
def list_visit_notes(
    visit_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    # Oldest first. Another worker's visit gives the same 404 as a missing one.
    notes = find_visit_notes(
        actor_user_id=actor_user_id,
        visit_id=visit_id,
    )

    if notes is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Visit not found",
        )

    return notes


@router.post(
    "/visits/{visit_id}/notes",
    response_model=NoteCreateResponse,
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
            "model": VisitNotFoundResponse,
            "description": "Visit not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def create_visit_note(
    note: NoteCreate,
    visit_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    # A note can be added to a visit in any status.
    try:
        note_id = add_visit_note(
            actor_user_id=actor_user_id,
            visit_id=visit_id,
            content=note.content,
        )
    except VisitNotFoundError as error:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Visit not found",
        ) from error

    return {"id": note_id}


@router.get(
    "/notes/{note_id}",
    response_model=NoteResponse,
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
            "model": NoteNotFoundResponse,
            "description": "Note not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def read_note(
    note_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    # A note of another worker's visit gives the same 404 as a missing one.
    note = find_visit_note(
        actor_user_id=actor_user_id,
        note_id=note_id,
    )

    if note is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Note not found",
        )

    return note


@router.patch(
    "/notes/{note_id}",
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
            "model": NoteNotFoundResponse,
            "description": "Note not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def change_note(
    note: NoteUpdate,
    note_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    # The database saves the earlier text to the history of the note.
    changes = note.model_dump(exclude_unset=True)

    updated = update_visit_note(
        actor_user_id=actor_user_id,
        note_id=note_id,
        content=changes.get("content"),
    )

    if updated is False:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Note not found",
        )

    return None


@router.get(
    "/clients/{client_id}/notes",
    response_model=list[NoteResponse],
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
def list_client_notes(
    client_id: int = Path(gt=0, le=2147483647),
    start_date: date | None = Query(default=None),
    end_date: date | None = Query(default=None),
    actor_user_id: int = Depends(get_current_user_id),
):
    # The dates are the days on which the notes were written, Finnish time.
    # A worker gets only the notes of their own visits.
    notes = get_client_notes(
        actor_user_id=actor_user_id,
        client_id=client_id,
        start_date=start_date,
        end_date=end_date,
    )

    return notes
