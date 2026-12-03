from decimal import Decimal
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