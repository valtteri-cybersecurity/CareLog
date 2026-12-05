from dataclasses import dataclass
from datetime import date
from decimal import Decimal


@dataclass(frozen=True)
class ReportPeriod:
    start_date: date
    end_date: date
    is_incomplete: bool
    kind: str = "custom"
    status: str | None = None

    def __post_init__(self):
        kinds = ("custom", "day", "week", "month", "quarter", "year",
                 "rolling_7", "rolling_30", "rolling_90")
        if type(self.kind) is not str or self.kind not in kinds:
            raise ValueError("Unknown report period")
        if type(self.is_incomplete) is not bool:
            raise ValueError("Invalid report period completion flag")
        status = self.status
        if status is None:
            status = "completed"
            if self.is_incomplete:
                status = "incomplete"
            object.__setattr__(self, "status", status)
        if type(status) is not str or status not in ("completed", "incomplete", "future"):
            raise ValueError("Invalid report period status")
        if self.is_incomplete != (status != "completed"):
            raise ValueError("Inconsistent report period status")


@dataclass(frozen=True)
class ReportRequest:
    actor_user_id: int
    period: ReportPeriod


@dataclass(frozen=True)
class ReportResult:
    period: ReportPeriod
    completed_visit_count: int
    completed_minutes: int
    completed_visits_without_duration: int
    planned_visit_count: int
    planned_minutes: int
    planned_visits_without_duration: int
    cancelled_visit_count: int
    partial_week_planned_visit_count: int
    partial_week_cancelled_visit_count: int
    completed_visits_without_distance: int
    completed_visits_without_value: int
    distance_km: Decimal
    service_value: Decimal
    expense_count: int
    total_amount: Decimal

    def __post_init__(self):
        self.validate()

    def validate(self):
        count_fields = (
            "completed_visit_count", "completed_minutes", "completed_visits_without_duration",
            "planned_visit_count", "planned_minutes", "planned_visits_without_duration",
            "cancelled_visit_count", "partial_week_planned_visit_count",
            "partial_week_cancelled_visit_count", "completed_visits_without_distance",
            "completed_visits_without_value", "expense_count",
        )
        for name in count_fields:
            value = getattr(self, name)
            if type(value) is not int or value < 0:
                raise ValueError("Invalid report result")
        for name in ("distance_km", "service_value", "total_amount"):
            value = getattr(self, name)
            if type(value) is not Decimal or not value.is_finite() or value < 0:
                raise ValueError("Invalid report result")
        if not isinstance(self.period, ReportPeriod):
            raise ValueError("Invalid report result")
