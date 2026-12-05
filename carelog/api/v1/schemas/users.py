from typing import Literal

from pydantic import BaseModel, ConfigDict


class UserCreate(BaseModel):
    # Only these fields may be given. A new account is always active, and
    # passwords, ids and times cannot be set.
    model_config = ConfigDict(extra="forbid")

    email: str
    display_name: str
    role: str = "worker"


class UserCreateResponse(BaseModel):
    id: int


class UserUpdate(BaseModel):
    # Only the sent fields change. The service rejects null and an empty
    # request. is_active, passwords, ids and times cannot be changed.
    model_config = ConfigDict(extra="forbid")

    email: str | None = None
    display_name: str | None = None
    role: str | None = None


class UserNotFoundResponse(BaseModel):
    detail: Literal["User not found"]


class UserResponse(BaseModel):
    # The only user fields the API returns. Password data and the times of
    # the row are never included.
    id: int
    email: str
    display_name: str
    role: str
    is_active: bool
