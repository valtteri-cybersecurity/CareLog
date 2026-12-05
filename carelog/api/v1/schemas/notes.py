from datetime import datetime, timezone

from pydantic import BaseModel, ConfigDict, field_validator


class NoteCreate(BaseModel):
    # The writer and the visit come from the request itself, never the body.
    model_config = ConfigDict(extra="forbid")

    content: str


class NoteCreateResponse(BaseModel):
    id: int


class NoteUpdate(BaseModel):
    # Only the text of a note can be changed. A missing content and null are
    # both rejected: an empty request changes nothing and a note needs text.
    model_config = ConfigDict(extra="forbid")

    content: str | None = None


class NoteNotFoundResponse(BaseModel):
    detail: str


class NoteResponse(BaseModel):
    # The users who wrote and edited the note are left out.
    id: int
    visit_id: int
    content: str
    created_at: datetime
    updated_at: datetime

    @field_validator("created_at", "updated_at")
    @classmethod
    def mark_as_utc(cls, value: datetime) -> datetime:
        # The database columns hold UTC without a time zone.
        return value.replace(tzinfo=timezone.utc)
