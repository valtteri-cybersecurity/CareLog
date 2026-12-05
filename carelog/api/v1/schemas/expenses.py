from datetime import date
from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt

MAX_INT_VALUE = 2147483647


class ExpenseCreate(BaseModel):
    # The owner of a new expense is the user who creates it. The owner and
    # the audit users cannot be given in the body.
    model_config = ConfigDict(extra="forbid")

    expense_date: date
    amount: Decimal
    category: str
    visit_id: StrictInt | None = Field(default=None, gt=0, le=MAX_INT_VALUE)
    description: str | None = None


class ExpenseCreateResponse(BaseModel):
    id: int


class ExpenseUpdate(BaseModel):
    # Only the sent fields change. null removes the visit link or the
    # description. The service rejects null for the other fields and an
    # empty request. The owner and the audit users cannot be changed.
    model_config = ConfigDict(extra="forbid")

    expense_date: date | None = None
    amount: Decimal | None = None
    category: str | None = None
    visit_id: StrictInt | None = Field(default=None, gt=0, le=MAX_INT_VALUE)
    description: str | None = None


class ExpenseNotFoundResponse(BaseModel):
    detail: Literal["Expense not found"]


class ExpenseResponse(BaseModel):
    # user_id is the owner of the expense. The users who created and edited
    # the row are left out.
    id: int
    user_id: int
    visit_id: int | None
    expense_date: date
    amount: Decimal
    category: str
    description: str | None
