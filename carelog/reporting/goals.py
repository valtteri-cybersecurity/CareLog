"""Validated, stateless goal evaluation."""

from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal

from carelog.reporting.metrics import METRIC_REGISTRY
from carelog.reporting.models import ReportPeriod, ReportResult
from carelog.reporting.periods import HELSINKI, make_period


MAX_GOALS = 100


@dataclass(frozen=True)
class GoalDefinition:
    goal_id: str
    metric_id: str
    period: ReportPeriod
    target_value: Decimal
    goal_direction: str
    unit: str
    calculation_version: str = "1"

    def __post_init__(self):
        if type(self.goal_id) is not str or not self.goal_id or len(self.goal_id) > 64:
            raise ValueError("Invalid goal ID")
        for character in self.goal_id:
            if not character.isascii() or not (character.isalnum() or character in ("-", "_")):
                raise ValueError("Invalid goal ID")
        if type(self.metric_id) is not str or self.metric_id not in METRIC_REGISTRY:
            raise ValueError("Unknown goal metric")
        definition = METRIC_REGISTRY[self.metric_id]
        if self.unit != definition.unit or self.calculation_version != definition.calculation_version:
            raise ValueError("Incompatible goal metric")
        if type(self.target_value) is not Decimal or not self.target_value.is_finite() or self.target_value < 0:
            raise ValueError("Invalid goal target")
        if self.unit == "percent" and self.target_value > 100:
            raise ValueError("Invalid goal target")
        if self.goal_direction not in ("minimum", "maximum"):
            raise ValueError("Invalid goal direction")
        if type(self.period) is not ReportPeriod or self.period.kind not in ("day", "week", "month", "year"):
            raise ValueError("Invalid goal period")


@dataclass(frozen=True)
class GoalResult:
    goal_id: str
    metric_id: str
    period: ReportPeriod
    target_value: Decimal
    current_value: Decimal | None
    progress_percent: Decimal | None
    remaining_value: Decimal | None
    goal_direction: str
    goal_status: str
    data_quality: str
    privacy_classification: str


def evaluate_goal(goal: GoalDefinition, report: ReportResult, now: datetime) -> GoalResult:
    if type(goal) is not GoalDefinition or type(report) is not ReportResult:
        raise ValueError("Invalid goal input")
    goal.__post_init__()
    report.validate()
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ValueError("Current time must be timezone aware")
    if goal.period != report.period:
        raise ValueError("Goal period does not match report")
    canonical = make_period(goal.period.kind, now, anchor=goal.period.start_date)
    if canonical != goal.period:
        raise ValueError("Invalid goal period")
    definition = METRIC_REGISTRY[goal.metric_id]
    value = None
    progress = None
    remaining = None
    status = "unavailable"
    quality = "unavailable"
    if report.metrics is not None:
        metric = report.metrics[goal.metric_id]
        quality = metric.quality_status
        if not report.coverage_known:
            quality = "incomplete_data"
        elif (report.metric_versions is None
              or report.metric_versions[goal.metric_id] != goal.calculation_version):
            quality = "incompatible_metrics"
        elif goal.period.status == "future":
            quality = "unavailable"
        elif metric.quality_status in ("complete", "no_data") and metric.value is not None:
            value = Decimal(metric.value)
            quality = "complete"
            target = goal.target_value
            if target == 0:
                if goal.goal_direction == "minimum":
                    progress = Decimal(100)
                elif value == 0:
                    progress = Decimal(0)
            else:
                progress = value * Decimal(100) / target
            remaining = target - value
            if remaining < 0:
                remaining = Decimal(0)
            ended = goal.period.end_date < now.astimezone(HELSINKI).date()
            if goal.goal_direction == "minimum":
                status = "active"
                if value >= target:
                    status = "achieved"
                elif ended:
                    status = "ended_not_reached"
            else:
                status = "active"
                if value > target:
                    status = "exceeded"
                elif ended:
                    status = "achieved"
    return GoalResult(goal.goal_id, goal.metric_id, goal.period, goal.target_value, value,
                      progress, remaining, goal.goal_direction, status, quality,
                      definition.privacy_classification)
