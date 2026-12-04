from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, ConfigDict


class TripCreate(BaseModel):
    # The client comes from the path and the creator from the actor.
    model_config = ConfigDict(extra="forbid")

    start_location: str
    destination: str
    distance_km: Decimal | None = None


class TripCreateResponse(BaseModel):
    id: int


class TripUpdate(BaseModel):
    # PATCH semantics: only the fields the request actually gives are
    # updated. An explicit null clears the distance, and null locations
    # are rejected by the service layer. Unknown fields are rejected.
    model_config = ConfigDict(extra="forbid")

    start_location: str | None = None
    destination: str | None = None
    distance_km: Decimal | None = None


class TripNotFoundResponse(BaseModel):
    detail: Literal["Trip not found"]


class TripResponse(BaseModel):
    # Only these fields are returned; audit columns of the row are left out.
    id: int
    client_id: int
    start_location: str
    destination: str
    distance_km: Decimal | None


class VisitTripUpdate(BaseModel):
    # PUT semantics: the list is the whole trip of the visit and replaces
    # the earlier legs. A leg has the fields of a saved trip, and its
    # position is its place in the list. The total is calculated.
    model_config = ConfigDict(extra="forbid")

    legs: list[TripCreate]


class VisitTripLegResponse(BaseModel):
    # The user who saved the leg is left out.
    position: int
    start_location: str
    destination: str
    distance_km: Decimal | None


class VisitTripResponse(BaseModel):
    # distance_km is the total stored on the visit. It is null when the
    # distance of any leg is unknown. A visit can have a total without legs.
    visit_id: int
    distance_km: Decimal | None
    legs: list[VisitTripLegResponse]
