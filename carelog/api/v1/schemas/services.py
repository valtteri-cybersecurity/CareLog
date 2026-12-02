from decimal import Decimal
from pydantic import BaseModel

class ServiceResponse(BaseModel):
    id: int
    name: str
    description: str | None
    default_hourly_rate: Decimal | None