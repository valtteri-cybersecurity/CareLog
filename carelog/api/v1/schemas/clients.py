from pydantic import BaseModel

class ClientResponse(BaseModel):
    id: int
    first_name: str
    last_name: str
    phone: str | None
    email: str | None
    street_address: str | None
    postal_code: str | None
    city: str | None
