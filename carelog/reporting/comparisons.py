"""Comparison arithmetic over explicitly covered reporting observations."""

from dataclasses import dataclass
from datetime import date
from decimal import Decimal

from carelog.reporting.data_quality import MetricValue
from carelog.reporting.metrics import METRIC_REGISTRY
from carelog.reporting.models import ReportPeriod


MAX_COMPARISON_PERIODS = 30


@dataclass(frozen=True)
class ComparisonObservation:
    metric_id: str
    calculation_version: str
    period: ReportPeriod
    metric: MetricValue
    coverage_known: bool


@dataclass(frozen=True)
class ComparisonResult:
    metric_id: str
    calculation_version: str
    current_period: ReportPeriod
    comparison_periods: tuple[ReportPeriod, ...]
    comparison_type: str
    current_value: Decimal | None
    baseline_value: Decimal | None
    absolute_change: Decimal | None
    percentage_change: Decimal | None
    percentage_point_change: Decimal | None
    comparison_status: str
    sample_count: int
    data_quality: str
    activity: str | None = None
    date_resolution: str = "day"
    truncated: bool = False
    normalization: str | None = None


def compare_observations(current, history, comparison_type, required_count,
                         allow_incomplete_current=False, allow_future_current=False):
    if type(current) is not ComparisonObservation:
        raise ValueError("Invalid current observation")
    if not isinstance(history, (tuple, list)) or len(history) > MAX_COMPARISON_PERIODS:
        raise ValueError("Invalid comparison observations")
    if type(required_count) is not int or not 1 <= required_count <= MAX_COMPARISON_PERIODS:
        raise ValueError("Invalid required history")
    if type(comparison_type) is not str or not comparison_type:
        raise ValueError("Invalid comparison type")
    if type(allow_incomplete_current) is not bool or type(allow_future_current) is not bool:
        raise ValueError("Invalid completion policy")
    if current.metric_id not in METRIC_REGISTRY:
        raise ValueError("Unknown metric")
    definition = METRIC_REGISTRY[current.metric_id]
    if comparison_type == "previous_month_daily_weekly":
        if definition.aggregation != "sum" or len(history) != 1:
            raise ValueError("Metric cannot be normalized to a weekly level")
    observations = [current]
    periods = []
    for observation in history:
        if type(observation) is not ComparisonObservation:
            raise ValueError("Invalid comparison observation")
        observations.append(observation)
        periods.append(observation.period)
    status = "complete"
    if len(history) < required_count:
        status = "insufficient_history"
    for observation in observations:
        if (type(observation.period) is not ReportPeriod
                or type(observation.metric) is not MetricValue
                or type(observation.coverage_known) is not bool):
            raise ValueError("Invalid observation")
        if (type(observation.period.start_date) is not date
                or type(observation.period.end_date) is not date
                or observation.period.start_date > observation.period.end_date):
            raise ValueError("Invalid observation period")
        observation.metric.__post_init__()
        if (observation.metric_id != current.metric_id
                or observation.calculation_version != definition.calculation_version
                or observation.metric.unit != definition.unit or not definition.comparable):
            status = "incompatible_metrics"
        elif not observation.coverage_known or observation.metric.quality_status in ("partial", "unavailable"):
            if status != "incompatible_metrics":
                status = "incomplete_data"
        elif observation.metric.value is None:
            if status not in ("incompatible_metrics", "incomplete_data"):
                status = "unavailable"
        elif definition.aggregation == "ratio_of_sums":
            numerator = observation.metric.numerator
            denominator = observation.metric.denominator
            if numerator is None or denominator is None or denominator <= 0:
                if status not in ("incompatible_metrics", "incomplete_data"):
                    status = "unavailable"
            elif (Decimal(numerator) * Decimal(definition.multiplier) / Decimal(denominator)
                  != observation.metric.value):
                raise ValueError("Inconsistent metric components")
        if observation.period.status != "completed" and status != "incompatible_metrics":
            allowed = observation is current and allow_incomplete_current
            if observation.period.status == "future" and not allow_future_current:
                allowed = False
            if not allowed:
                status = "incomplete_data"
    ordered = sorted(periods, key=_period_start)
    previous_end = None
    for period in ordered:
        if period.end_date >= current.period.start_date:
            raise ValueError("Comparison periods must precede the current period")
        if previous_end is not None and period.start_date <= previous_end:
            raise ValueError("Comparison periods must not overlap")
        previous_end = period.end_date
    current_value = None
    baseline = None
    absolute = None
    percentage = None
    points = None
    if status == "complete":
        current_value = Decimal(current.metric.value)
        if definition.aggregation == "ratio_of_sums":
            numerator = Decimal(0)
            denominator = Decimal(0)
            for observation in history:
                if observation.metric.numerator is None or observation.metric.denominator is None:
                    status = "unavailable"
                    break
                numerator += Decimal(observation.metric.numerator)
                denominator += Decimal(observation.metric.denominator)
            if denominator <= 0:
                status = "unavailable"
            if status == "complete":
                baseline = numerator * Decimal(definition.multiplier) / denominator
        else:
            total = Decimal(0)
            for observation in history:
                total += Decimal(observation.metric.value)
            baseline = total / Decimal(len(history))
        if status == "complete" and comparison_type == "previous_month_daily_weekly":
            period = history[0].period
            days = (period.end_date - period.start_date).days + 1
            baseline = baseline * Decimal(7) / Decimal(days)
        if status == "complete":
            absolute = current_value - baseline
            if baseline > 0:
                percentage = absolute * Decimal(100) / baseline
            if definition.unit == "percent":
                points = absolute
    return ComparisonResult(current.metric_id, definition.calculation_version, current.period,
                            tuple(periods), comparison_type, current_value, baseline, absolute,
                            percentage, points, status, len(history), status)


def _period_start(period):
    return period.start_date
