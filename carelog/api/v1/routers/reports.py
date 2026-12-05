from datetime import date

from fastapi import APIRouter, Depends, Query, status

from carelog.services.reports import (
    get_client_report,
    get_expense_report,
    get_mileage_report,
    get_monthly_summary,
    get_revenue_report,
    get_work_hours_report,
)
from carelog.api.errors import (
    AuthenticationRequiredResponse,
    ForbiddenResponse,
    InvalidInputResponse,
)
from carelog.api.dependencies import get_current_user_id
from carelog.api.v1.schemas.reports import (
    ClientReport,
    ExpenseReport,
    MileageReport,
    MonthlySummary,
    RevenueReport,
    WorkHoursReport,
)

router = APIRouter()

REPORT_RESPONSES = {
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
}


@router.get(
    "/reports/work-hours",
    response_model=WorkHoursReport,
    status_code=status.HTTP_200_OK,
    responses=REPORT_RESPONSES,
)
def read_work_hours_report(
    start_date: date = Query(),
    end_date: date = Query(),
    actor_user_id: int = Depends(get_current_user_id),
):
    # Both days are included, in Finnish local time.
    return get_work_hours_report(
        actor_user_id=actor_user_id,
        start_date=start_date,
        end_date=end_date,
    )


@router.get(
    "/reports/mileage",
    response_model=MileageReport,
    status_code=status.HTTP_200_OK,
    responses=REPORT_RESPONSES,
)
def read_mileage_report(
    start_date: date = Query(),
    end_date: date = Query(),
    actor_user_id: int = Depends(get_current_user_id),
):
    return get_mileage_report(
        actor_user_id=actor_user_id,
        start_date=start_date,
        end_date=end_date,
    )


@router.get(
    "/reports/expenses",
    response_model=ExpenseReport,
    status_code=status.HTTP_200_OK,
    responses=REPORT_RESPONSES,
)
def read_expense_report(
    start_date: date = Query(),
    end_date: date = Query(),
    actor_user_id: int = Depends(get_current_user_id),
):
    return get_expense_report(
        actor_user_id=actor_user_id,
        start_date=start_date,
        end_date=end_date,
    )


@router.get(
    "/reports/revenue",
    response_model=RevenueReport,
    status_code=status.HTTP_200_OK,
    responses=REPORT_RESPONSES,
)
def read_revenue_report(
    start_date: date = Query(),
    end_date: date = Query(),
    actor_user_id: int = Depends(get_current_user_id),
):
    return get_revenue_report(
        actor_user_id=actor_user_id,
        start_date=start_date,
        end_date=end_date,
    )


@router.get(
    "/reports/clients",
    response_model=ClientReport,
    status_code=status.HTTP_200_OK,
    responses=REPORT_RESPONSES,
)
def read_client_report(
    start_date: date = Query(),
    end_date: date = Query(),
    actor_user_id: int = Depends(get_current_user_id),
):
    return get_client_report(
        actor_user_id=actor_user_id,
        start_date=start_date,
        end_date=end_date,
    )


@router.get(
    "/reports/monthly-summary",
    response_model=MonthlySummary,
    status_code=status.HTTP_200_OK,
    responses=REPORT_RESPONSES,
)
def read_monthly_summary(
    year: int = Query(ge=1, le=9999),
    month: int = Query(ge=1, le=12),
    actor_user_id: int = Depends(get_current_user_id),
):
    return get_monthly_summary(
        actor_user_id=actor_user_id,
        year=year,
        month=month,
    )
