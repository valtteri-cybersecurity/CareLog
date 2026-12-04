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
