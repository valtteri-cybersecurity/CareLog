from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, ConfigDict

class ServiceResponse(BaseModel):
    id: int
    name: str
    description: str | None
    default_hourly_rate: Decimal | None


class ServiceCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    description: str | None = None
    default_hourly_rate: Decimal | None = None


class ServiceCreateResponse(BaseModel):
    id: int


class ServiceUpdate(BaseModel):
    # PATCH semantics: only the fields the request actually gives are
    # updated. A field left out keeps its value, an explicit null clears
    # an optional field, and a null name is rejected by the service
    # layer. Unknown fields are rejected.
    model_config = ConfigDict(extra="forbid")

    name: str | None = None
    description: str | None = None
    default_hourly_rate: Decimal | None = None


class ServiceNotFoundResponse(BaseModel):
    detail: Literal["Service not found"]