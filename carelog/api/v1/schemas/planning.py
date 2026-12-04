from datetime import date

from pydantic import BaseModel

from carelog.api.v1.schemas.visits import VisitResponse


class PlanningVisitResponse(VisitResponse):
    # A visit with the names needed for planning and the worker who owns
    # it. Addresses, contact details and audit columns are left out.
    client_first_name: str
    client_last_name: str
    service_name: str
    user_id: int
    worker_display_name: str


class WeekDayResponse(BaseModel):
    date: date
    visits: list[PlanningVisitResponse]


class WeekPlanResponse(BaseModel):
    week_start: date
    week_end: date
    days: list[WeekDayResponse]
    # Visits of the week without a day inside the week
    unscheduled: list[PlanningVisitResponse]


class VisitCountsResponse(BaseModel):
    # total_count is planned and completed visits together.
    planned_count: int
    completed_count: int
    total_count: int


class DayCountsResponse(VisitCountsResponse):
    date: date


class PriorityCountsResponse(VisitCountsResponse):
    priority: int


class VisitTotalsResponse(VisitCountsResponse):
    # Minutes are sums of the recorded durations only. Visits without a
    # duration are counted separately.
    cancelled_count: int
    planned_minutes: int
    completed_minutes: int
    planned_unknown_duration_count: int
    completed_unknown_duration_count: int
    urgent_planned_count: int


class WorkerTotalsResponse(VisitTotalsResponse):
    user_id: int
    display_name: str


class WeekSummaryResponse(VisitTotalsResponse):
    week_start: date
    week_end: date
    days: list[DayCountsResponse]
    unscheduled: VisitCountsResponse
    priorities: list[PriorityCountsResponse]
    # An admin gets every worker with visits, a worker only themselves.
    workers: list[WorkerTotalsResponse]
