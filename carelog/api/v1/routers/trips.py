from fastapi import APIRouter, Depends, HTTPException, Path, status

from carelog.services.trips import (
    add_trip,
    delete_trip,
    get_trip,
    get_trips,
    update_trip,
)
from carelog.api.errors import (
    AuthenticationRequiredResponse,
    ForbiddenResponse,
    InvalidInputResponse,
)
from carelog.api.dependencies import get_current_user_id
from carelog.api.v1.schemas.clients import ClientNotFoundResponse
from carelog.api.v1.schemas.trips import (
    TripCreate,
    TripCreateResponse,
    TripNotFoundResponse,
    TripResponse,
    TripUpdate,
)

router = APIRouter()


@router.get(
    "/clients/{client_id}/trips",
    response_model=list[TripResponse],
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
def list_client_trips(
    client_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    # An unknown client has no trips, so the result is an empty list.
    trips = get_trips(
        actor_user_id=actor_user_id,
        client_id=client_id,
    )

    return trips


@router.post(
    "/clients/{client_id}/trips",
    response_model=TripCreateResponse,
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
            "model": ClientNotFoundResponse,
            "description": "Client not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def create_client_trip(
    trip: TripCreate,
    client_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    trip_data = trip.model_dump()

    trip_id = add_trip(
        actor_user_id=actor_user_id,
        client_id=client_id,
        **trip_data,
    )

    return {"id": trip_id}


@router.get(
    "/trips/{trip_id}",
    response_model=TripResponse,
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
            "model": TripNotFoundResponse,
            "description": "Trip not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def get_trip_by_id(
    trip_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    trip = get_trip(
        actor_user_id=actor_user_id,
        trip_id=trip_id,
    )

    if trip is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Trip not found",
        )

    return trip


@router.patch(
    "/trips/{trip_id}",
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
            "model": TripNotFoundResponse,
            "description": "Trip not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def update_trip_by_id(
    changes: TripUpdate,
    trip_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    # A field left out keeps its value; only the given fields are updated.
    update_data = changes.model_dump(exclude_unset=True)

    updated = update_trip(
        actor_user_id=actor_user_id,
        trip_id=trip_id,
        changes=update_data,
    )

    if updated is False:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Trip not found",
        )

    return None


@router.delete(
    "/trips/{trip_id}",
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
            "model": TripNotFoundResponse,
            "description": "Trip not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def delete_trip_by_id(
    trip_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    # A worker may delete only trips they created. Another user's trip
    # gives the same 404 as a missing one.
    deleted = delete_trip(
        actor_user_id=actor_user_id,
        trip_id=trip_id,
    )

    if deleted is False:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Trip not found",
        )

    return None
