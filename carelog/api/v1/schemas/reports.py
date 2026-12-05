from datetime import date
from decimal import Decimal

from pydantic import BaseModel


class WorkTotals(BaseModel):
    # Minutes are summed only from known durations. The visits without one
    # are counted separately. Planned values cover the visits that are
    # still planned. A visit planned only for a week that is partly outside
    # the period is not in the planned values.
    completed_visit_count: int
    completed_minutes: int
    completed_visits_without_duration: int
    planned_visit_count: int
    planned_minutes: int
    planned_visits_without_duration: int
    partial_week_planned_visit_count: int


class WorkerWork(WorkTotals):
    user_id: int
    name: str


class ServiceWork(WorkTotals):
    service_id: int
    name: str


class WorkHoursReport(WorkTotals):
    start_date: date
    end_date: date
    workers: list[WorkerWork]
    services: list[ServiceWork]


class MileageTotals(BaseModel):
    # Kilometres of completed visits. A visit without a known distance is
    # counted separately, not as 0 km.
    completed_visit_count: int
    completed_visits_without_distance: int
    distance_km: Decimal


class WorkerMileage(MileageTotals):
    user_id: int
    name: str


class ServiceMileage(MileageTotals):
    service_id: int
    name: str


class MileageReport(MileageTotals):
    start_date: date
    end_date: date
    workers: list[WorkerMileage]
    services: list[ServiceMileage]


class ExpenseTotals(BaseModel):
    expense_count: int
    total_amount: Decimal


class CategoryExpenses(ExpenseTotals):
    category: str


class WorkerExpenses(ExpenseTotals):
    # The owner of the expenses
    user_id: int
    name: str
    categories: list[CategoryExpenses]


class ExpenseReport(ExpenseTotals):
    start_date: date
    end_date: date
    categories: list[CategoryExpenses]
    workers: list[WorkerExpenses]


class RevenueTotals(BaseModel):
    # service_value is the stored hourly rate of each completed visit times
    # its actual duration, rounded to cents per visit. It is not invoiced or
    # paid money. A visit without a rate or a duration is counted separately.
    completed_visit_count: int
    completed_visits_without_value: int
    service_value: Decimal


class ServiceRevenue(RevenueTotals):
    service_id: int
    name: str


class ClientRevenue(RevenueTotals):
    client_id: int
    name: str


class WorkerRevenue(RevenueTotals):
    user_id: int
    name: str


class RevenueReport(RevenueTotals):
    start_date: date
    end_date: date
    services: list[ServiceRevenue]
    clients: list[ClientRevenue]
    workers: list[WorkerRevenue]


class ClientSummary(BaseModel):
    # Minutes, kilometres and service value are those of the completed
    # visits, planned_minutes those of the planned ones.
    client_id: int
    name: str
    archived: bool
    planned_visit_count: int
    completed_visit_count: int
    cancelled_visit_count: int
    partial_week_planned_visit_count: int
    partial_week_cancelled_visit_count: int
    planned_minutes: int
    planned_visits_without_duration: int
    completed_minutes: int
    completed_visits_without_duration: int
    distance_km: Decimal
    completed_visits_without_distance: int
    service_value: Decimal
    completed_visits_without_value: int


class ClientReport(BaseModel):
    start_date: date
    end_date: date
    clients: list[ClientSummary]


class MonthlySummary(BaseModel):
    # Each part is the same as the single report of the month. Worker
    # breakdowns are inside the parts.
    year: int
    month: int
    start_date: date
    end_date: date
    work_hours: WorkHoursReport
    mileage: MileageReport
    expenses: ExpenseReport
    revenue: RevenueReport
