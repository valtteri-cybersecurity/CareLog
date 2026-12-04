from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, ConfigDict


class ClientResponse(BaseModel):
    id: int
    first_name: str
    last_name: str
    phone: str | None
    email: str | None
    street_address: str | None
    postal_code: str | None
    city: str | None


class ClientCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    first_name: str
    last_name: str
    phone: str | None = None
    email: str | None = None
    street_address: str | None = None
    postal_code: str | None = None
    city: str | None = None
    distance_from_home_km: Decimal | None = None


class ClientCreateResponse(BaseModel):
    id: int


class ClientUpdate(BaseModel):
    # PATCH semantics: only the fields the request actually gives are
    # updated. A field left out keeps its value, an explicit null clears
    # an optional field, and null names are rejected by the service
    # layer. Unknown fields are rejected.
    model_config = ConfigDict(extra="forbid")

    first_name: str | None = None
    last_name: str | None = None
    phone: str | None = None
    email: str | None = None
    street_address: str | None = None
    postal_code: str | None = None
    city: str | None = None
    distance_from_home_km: Decimal | None = None


class ClientNotFoundResponse(BaseModel):
    detail: Literal["Client not found"]