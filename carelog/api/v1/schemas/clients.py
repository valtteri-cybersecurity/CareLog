from decimal import Decimal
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