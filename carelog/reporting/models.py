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
    metrics: dict | None = None
    coverage_known: bool = False
    metric_versions: dict | None = None

    def __post_init__(self):
        self.validate()

    def validate(self):
        if type(self.coverage_known) is not bool:
            raise ValueError("Invalid report coverage")
        if self.metric_versions is not None:
            if type(self.metric_versions) is not dict or self.metrics is None:
                raise ValueError("Invalid report metric versions")
            if set(self.metric_versions) != set(self.metrics):
                raise ValueError("Invalid report metric versions")
            for version in self.metric_versions.values():
                if type(version) is not str or not version or len(version) > 32:
                    raise ValueError("Invalid report metric version")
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
        if (self.completed_visits_without_duration > self.completed_visit_count
                or self.completed_visits_without_distance > self.completed_visit_count
                or self.completed_visits_without_value > self.completed_visit_count
                or self.planned_visits_without_duration > self.planned_visit_count):
            raise ValueError("Inconsistent report result")
        if self.metrics is not None:
            from carelog.reporting.data_quality import MetricValue
            from carelog.reporting.metrics import METRIC_REGISTRY

            if type(self.metrics) is not dict or set(self.metrics) != set(METRIC_REGISTRY):
                raise ValueError("Invalid report metrics")
            for identifier, metric in self.metrics.items():
                if type(metric) is not MetricValue or metric.unit != METRIC_REGISTRY[identifier].unit:
                    raise ValueError("Invalid report metric")
                metric.__post_init__()
                if metric.value is not None:
                    expected_type = int
                    if METRIC_REGISTRY[identifier].data_type == "decimal":
                        expected_type = Decimal
                    if type(metric.value) is not expected_type:
                        raise ValueError("Invalid report metric type")
                    if metric.unit == "percent" and metric.value > 100:
                        raise ValueError("Invalid report percentage")
            base_fields = (
                "completed_visit_count", "planned_visit_count", "cancelled_visit_count",
                "completed_minutes", "planned_minutes", "distance_km", "service_value",
                "expense_count",
            )
            for field in base_fields:
                value = self.metrics[field].value
                if value is not None and value != getattr(self, field):
                    raise ValueError("Inconsistent report metric")
            total_expenses = self.metrics["total_expenses"].value
            if total_expenses is not None and total_expenses != self.total_amount:
                raise ValueError("Inconsistent report metric")
