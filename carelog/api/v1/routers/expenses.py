from datetime import date

from fastapi import APIRouter, Depends, HTTPException, Path, Query, status

from carelog.services.expenses import (
    add_expense,
    get_expense,
    get_expenses,
    update_expense,
)
from carelog.api.errors import (
    AuthenticationRequiredResponse,
    ForbiddenResponse,
    InvalidInputResponse,
)
from carelog.api.dependencies import get_current_user_id
from carelog.api.v1.schemas.expenses import (
    ExpenseCreate,
    ExpenseCreateResponse,
    ExpenseNotFoundResponse,
    ExpenseResponse,
    ExpenseUpdate,
)
from carelog.api.v1.schemas.visits import VisitNotFoundResponse

router = APIRouter()


@router.get(
    "/expenses",
    response_model=list[ExpenseResponse],
    status_code=status.HTTP_200_OK,
    responses={
        401: {
            "model": AuthenticationRequiredResponse,
            "description": "Authentication required",
        },
        403: {
            "model": ForbiddenResponse,
            "description": "Forbidden",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def list_expenses(
    start_date: date | None = Query(default=None),
    end_date: date | None = Query(default=None),
    category: str | None = Query(default=None),
    actor_user_id: int = Depends(get_current_user_id),
):
    # Oldest first. A worker gets only their own expenses, an admin all.
    expenses = get_expenses(
        actor_user_id=actor_user_id,
        start_date=start_date,
        end_date=end_date,
        category=category,
    )

    return expenses


@router.post(
    "/expenses",
    response_model=ExpenseCreateResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        401: {
            "model": AuthenticationRequiredResponse,
            "description": "Authentication required",
        },
        403: {
            "model": ForbiddenResponse,
            "description": "Forbidden",
        },
        404: {
            "model": VisitNotFoundResponse,
            "description": "Visit not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def create_expense(
    expense: ExpenseCreate,
    actor_user_id: int = Depends(get_current_user_id),
):
    # A missing visit and another worker's visit give the same 404.
    expense_id = add_expense(
        actor_user_id=actor_user_id,
        expense_date=expense.expense_date,
        amount=expense.amount,
        category=expense.category,
        visit_id=expense.visit_id,
        description=expense.description,
    )

    return {"id": expense_id}


@router.get(
    "/expenses/{expense_id}",
    response_model=ExpenseResponse,
    status_code=status.HTTP_200_OK,
    responses={
        401: {
            "model": AuthenticationRequiredResponse,
            "description": "Authentication required",
        },
        403: {
            "model": ForbiddenResponse,
            "description": "Forbidden",
        },
        404: {
            "model": ExpenseNotFoundResponse,
            "description": "Expense not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def read_expense(
    expense_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    # Another worker's expense gives the same 404 as a missing one.
    expense = get_expense(
        actor_user_id=actor_user_id,
        expense_id=expense_id,
    )

    if expense is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Expense not found",
        )

    return expense


@router.patch(
    "/expenses/{expense_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        401: {
            "model": AuthenticationRequiredResponse,
            "description": "Authentication required",
        },
        403: {
            "model": ForbiddenResponse,
            "description": "Forbidden",
        },
        404: {
            "model": ExpenseNotFoundResponse | VisitNotFoundResponse,
            "description": "Expense or visit not found",
        },
        422: {
            "model": InvalidInputResponse,
            "description": "Invalid input",
        },
    },
)
def change_expense(
    expense: ExpenseUpdate,
    expense_id: int = Path(gt=0, le=2147483647),
    actor_user_id: int = Depends(get_current_user_id),
):
    changes = expense.model_dump(exclude_unset=True)

    updated = update_expense(
        actor_user_id=actor_user_id,
        expense_id=expense_id,
        changes=changes,
    )

    if updated is False:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Expense not found",
        )

    return None
