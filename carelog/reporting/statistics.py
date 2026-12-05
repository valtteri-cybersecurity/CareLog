"""Decimal-based arithmetic for reporting analysis."""

from dataclasses import dataclass
from datetime import date, datetime, timezone
from decimal import Decimal

from carelog.reporting.comparisons import ComparisonObservation
from carelog.reporting.data_quality import MetricValue
from carelog.reporting.metrics import METRIC_REGISTRY
from carelog.reporting.models import ReportPeriod
from carelog.reporting.periods import make_period


MAX_OBSERVATIONS = 366
MIN_FORECAST_OBSERVATIONS = 6
MIN_TREND_OBSERVATIONS = 3
MIN_ANOMALY_OBSERVATIONS = 8


@dataclass(frozen=True)
class AnalysisResult:
    metric_id: str
    trend_direction: str
    sample_count: int
    slope: Decimal | None
    moving_average: tuple[Decimal, ...]
    analysis_period: tuple[date, date] | None
    data_quality: str
    mean: Decimal | None = None
    median: Decimal | None = None
    minimum: Decimal | None = None
    maximum: Decimal | None = None
    standard_deviation: Decimal | None = None
    mad: Decimal | None = None
    anomaly_basis_available: bool = False
    forecast: tuple[Decimal, ...] = ()
    forecast_method: str | None = None
    forecast_coverage: str | None = None
    forecast_period: object | None = None
    forecast_status: str | None = None


def analyze_observations(observations, window=3, forecast_period=None):
    if not isinstance(observations, (list, tuple)) or not observations or len(observations) > MAX_OBSERVATIONS:
        raise ValueError("Invalid observations")
    if type(window) is not int or window < 1:
        raise ValueError("Invalid moving average window")
    first = observations[0]
    if (type(first) is not ComparisonObservation or type(first.metric_id) is not str
            or first.metric_id not in METRIC_REGISTRY):
        raise ValueError("Invalid observation")
    definition = METRIC_REGISTRY[first.metric_id]
    values = []
    numerators = []
    denominators = []
    numerator_total = Decimal(0)
    denominator_total = Decimal(0)
    status = "complete"
    previous = None
    spacing = None
    for observation in observations:
        if type(observation) is not ComparisonObservation:
            raise ValueError("Invalid observation")
        period = observation.period
        if (type(period) is not ReportPeriod or type(period.start_date) is not date
                or type(period.end_date) is not date or period.start_date > period.end_date
                or type(observation.metric) is not MetricValue):
            raise ValueError("Invalid observation period")
        if type(observation.coverage_known) is not bool:
            raise ValueError("Invalid coverage")
        if period.kind in ("day", "week", "month", "quarter", "year"):
            canonical = make_period(period.kind, datetime(2000, 1, 1, tzinfo=timezone.utc),
                                    anchor=period.start_date)
            if canonical.start_date != period.start_date or canonical.end_date != period.end_date:
                raise ValueError("Invalid observation period boundaries")
        observation.metric.__post_init__()
        if (observation.metric_id != first.metric_id or observation.calculation_version != definition.calculation_version
                or observation.metric.unit != definition.unit or not definition.comparable):
            status = "incompatible_metrics"
        elif status != "incompatible_metrics" and (not observation.coverage_known
                or period.status != "completed" or observation.metric.quality_status in ("partial", "unavailable")):
            status = "incomplete_data"
        elif status == "complete" and observation.metric.value is None:
            status = "unavailable"
        if previous is not None:
            if period.start_date <= previous.end_date or period.kind != previous.kind:
                raise ValueError("Observations must be ordered and non-overlapping")
            if period.kind in ("month", "quarter", "year"):
                interval = (period.start_date.year - previous.start_date.year) * 12
                interval += period.start_date.month - previous.start_date.month
            else:
                interval = (period.start_date - previous.start_date).days
                if (period.end_date - period.start_date) != (previous.end_date - previous.start_date):
                    if status != "incompatible_metrics":
                        status = "incomplete_data"
            if spacing is not None and interval != spacing:
                if status != "incompatible_metrics":
                    status = "incomplete_data"
            spacing = interval
        previous = period
        if observation.metric.value is not None:
            value = Decimal(observation.metric.value)
            values.append(value)
            if definition.aggregation == "ratio_of_sums" and status != "incompatible_metrics":
                numerator = observation.metric.numerator
                denominator = observation.metric.denominator
                if numerator is None or denominator is None or denominator <= 0:
                    if status == "complete":
                        status = "unavailable"
                else:
                    if Decimal(numerator) * Decimal(definition.multiplier) / Decimal(denominator) != value:
                        raise ValueError("Inconsistent metric components")
                    numerator_total += Decimal(numerator)
                    denominator_total += Decimal(denominator)
                    numerators.append(Decimal(numerator))
                    denominators.append(Decimal(denominator))
    analysis_period = (first.period.start_date, observations[-1].period.end_date)
    if status != "complete":
        forecast_status = None
        if forecast_period is not None:
            forecast_status = status
        return AnalysisResult(first.metric_id, "unknown", len(observations), None, (), analysis_period,
                              status, forecast_status=forecast_status)
    slope = None
    direction = "unknown"
    if len(values) >= MIN_TREND_OBSERVATIONS:
        slope, _ = linear_trend(values)
        direction = "stable"
        if slope > 0:
            direction = "increasing"
        elif slope < 0:
            direction = "decreasing"
    else:
        status = "insufficient_history"
    mean = arithmetic_mean(values)
    if definition.aggregation == "ratio_of_sums":
        mean = numerator_total * Decimal(definition.multiplier) / denominator_total
    averages = ()
    if window <= len(values):
        if definition.aggregation == "ratio_of_sums":
            weighted = []
            for index in range(window, len(values) + 1):
                numerator = sum(numerators[index - window:index], Decimal(0))
                denominator = sum(denominators[index - window:index], Decimal(0))
                weighted.append(numerator * Decimal(definition.multiplier) / denominator)
            averages = tuple(weighted)
        else:
            averages = moving_average(values, window)
    forecast = ()
    method = None
    coverage = None
    forecast_status = None
    if forecast_period is not None:
        if (type(forecast_period) is not ReportPeriod
                or type(forecast_period.start_date) is not date or type(forecast_period.end_date) is not date
                or forecast_period.start_date <= observations[-1].period.end_date
                or forecast_period.end_date < forecast_period.start_date
                or forecast_period.kind != previous.kind):
            raise ValueError("Invalid forecast period")
        if previous.kind in ("month", "quarter", "year"):
            canonical = make_period(forecast_period.kind, datetime(2000, 1, 1, tzinfo=timezone.utc),
                                    anchor=forecast_period.start_date)
            if (canonical.start_date != forecast_period.start_date
                    or canonical.end_date != forecast_period.end_date):
                raise ValueError("Invalid forecast period")
            interval = (forecast_period.start_date.year - previous.start_date.year) * 12
            interval += forecast_period.start_date.month - previous.start_date.month
        else:
            interval = (forecast_period.start_date - previous.start_date).days
            if forecast_period.end_date - forecast_period.start_date != previous.end_date - previous.start_date:
                raise ValueError("Invalid forecast period")
        if spacing is not None and interval != spacing:
            raise ValueError("Invalid forecast period")
        if len(values) >= MIN_FORECAST_OBSERVATIONS:
            forecast = linear_forecast(values, 1)
            method = "linear"
            coverage = "known"
            forecast_status = "complete"
        else:
            forecast_status = "insufficient_history"
    return AnalysisResult(first.metric_id, direction, len(values), slope, averages, analysis_period,
                          status, mean, median(values), minimum(values), maximum(values),
                          population_standard_deviation(values), median_absolute_deviation(values),
                          len(values) >= MIN_ANOMALY_OBSERVATIONS, forecast, method, coverage,
                          forecast_period, forecast_status)


def _values(values):
    if not isinstance(values, (tuple, list)) or not values or len(values) > MAX_OBSERVATIONS:
        raise ValueError("Invalid observations")
    result = []
    for value in values:
        if type(value) is not Decimal or not value.is_finite():
            raise ValueError("Invalid observation")
        result.append(value)
    return result


def arithmetic_mean(values):
    values = _values(values)
    return sum(values, Decimal(0)) / Decimal(len(values))


def weighted_mean(values, weights):
    values = _values(values)
    weights = _values(weights)
    if len(values) != len(weights):
        raise ValueError("Observation and weight counts differ")
    total = Decimal(0)
    weighted_total = Decimal(0)
    for value, weight in zip(values, weights):
        if weight < 0:
            raise ValueError("Invalid weight")
        total += weight
        weighted_total += value * weight
    if total == 0:
        raise ValueError("Total weight must be positive")
    return weighted_total / total


def median(values):
    values = sorted(_values(values))
    middle = len(values) // 2
    if len(values) % 2:
        return values[middle]
    return (values[middle - 1] + values[middle]) / Decimal(2)


def minimum(values):
    return min(_values(values))


def maximum(values):
    return max(_values(values))


def moving_average(values, window):
    values = _values(values)
    if type(window) is not int or window < 1 or window > len(values):
        raise ValueError("Invalid moving average window")
    result = []
    running = sum(values[:window], Decimal(0))
    result.append(running / Decimal(window))
    for index in range(window, len(values)):
        running += values[index] - values[index - window]
        result.append(running / Decimal(window))
    return tuple(result)


def population_standard_deviation(values):
    values = _values(values)
    average = arithmetic_mean(values)
    total = Decimal(0)
    for value in values:
        total += (value - average) ** 2
    return (total / Decimal(len(values))).sqrt()


def median_absolute_deviation(values):
    values = _values(values)
    center = median(values)
    deviations = []
    for value in values:
        deviations.append(abs(value - center))
    return median(deviations)


def linear_trend(values):
    values = _values(values)
    if len(values) < 3:
        raise ValueError("Insufficient observations")
    x_mean = Decimal(len(values) - 1) / Decimal(2)
    y_mean = arithmetic_mean(values)
    numerator = Decimal(0)
    denominator = Decimal(0)
    for index, value in enumerate(values):
        offset = Decimal(index) - x_mean
        numerator += offset * (value - y_mean)
        denominator += offset * offset
    slope = numerator / denominator
    return slope, y_mean - slope * x_mean


def linear_forecast(values, steps):
    values = _values(values)
    if len(values) < MIN_FORECAST_OBSERVATIONS:
        raise ValueError("Insufficient observations")
    if type(steps) is not int or steps < 1 or steps > MAX_OBSERVATIONS:
        raise ValueError("Invalid forecast horizon")
    slope, intercept = linear_trend(values)
    result = []
    for index in range(len(values), len(values) + steps):
        result.append(intercept + slope * Decimal(index))
    return tuple(result)
