from datetime import date
from decimal import Decimal

import pytest

from carelog.reporting.comparisons import ComparisonObservation, compare_observations
from carelog.reporting.data_quality import MetricValue
from carelog.reporting.models import ReportPeriod


def observation(metric_id, unit, value, day, numerator=None, denominator=None,
                quality="complete", coverage_known=True, version="1"):
    period = ReportPeriod(date(2026, 1, day), date(2026, 1, day), False, "day")
    metric = MetricValue(value, unit, quality, 1, 1, 0, Decimal("100"),
                         numerator, denominator)
    return ComparisonObservation(metric_id, version, period, metric, coverage_known)


def test_absolute_and_relative_change_with_decimal_precision():
    current = observation("service_value", "EUR", Decimal("12.35"), 3)
    baseline = observation("service_value", "EUR", Decimal("10.00"), 2)
    result = compare_observations(current, (baseline,), "previous", 1)
    assert result.comparison_status == "complete"
    assert result.current_value == Decimal("12.35")
    assert result.baseline_value == Decimal("10")
    assert result.absolute_change == Decimal("2.35")
    assert result.percentage_change == Decimal("23.5")
    assert result.percentage_point_change is None
    assert result.comparison_periods == (baseline.period,)


def test_zero_baseline_never_produces_a_percentage():
    current = observation("completed_visit_count", "visits", 3, 3)
    baseline = observation("completed_visit_count", "visits", 0, 2)
    result = compare_observations(current, (baseline,), "previous", 1)
    assert result.comparison_status == "complete"
    assert result.absolute_change == Decimal("3")
    assert result.percentage_change is None


def test_percentage_metric_exposes_percentage_points_and_relative_change():
    current = observation("visit_completion_rate", "percent", Decimal("75"), 3, 3, 4)
    baseline = observation("visit_completion_rate", "percent", Decimal("50"), 2, 1, 2)
    result = compare_observations(current, (baseline,), "previous", 1)
    assert result.absolute_change == Decimal("25")
    assert result.percentage_point_change == Decimal("25")
    assert result.percentage_change == Decimal("50")


def test_ratio_baseline_uses_original_numerators_and_denominators():
    current = observation("value_per_visit_hour", "EUR/hour", Decimal("25"), 3,
                          Decimal("25"), 60)
    first = observation("value_per_visit_hour", "EUR/hour", Decimal("10"), 1,
                        Decimal("15"), 90)
    second = observation("value_per_visit_hour", "EUR/hour", Decimal("40"), 2,
                         Decimal("20"), 30)
    result = compare_observations(current, (first, second), "average", 2)
    assert result.baseline_value == Decimal("17.5")
    assert result.absolute_change == Decimal("7.5")


def test_comparison_rejects_unknown_coverage_without_converting_it_to_zero():
    current = observation("completed_visit_count", "visits", 3, 3)
    baseline = observation("completed_visit_count", "visits", 0, 2, coverage_known=False)
    result = compare_observations(current, (baseline,), "previous", 1)
    assert result.comparison_status == "incomplete_data"
    assert result.baseline_value is None
    assert result.absolute_change is None


def test_incompatible_versions_are_not_compared():
    current = observation("completed_visit_count", "visits", 3, 3)
    baseline = observation("completed_visit_count", "visits", 2, 2, version="2")
    result = compare_observations(current, (baseline,), "previous", 1)
    assert result.comparison_status == "incompatible_metrics"
    assert result.baseline_value is None


def test_insufficient_history_is_explicit():
    current = observation("completed_visit_count", "visits", 3, 3)
    result = compare_observations(current, (), "four_weeks", 4)
    assert result.comparison_status == "insufficient_history"
    assert result.baseline_value is None
    assert result.sample_count == 0


def test_empty_covered_period_is_distinct_from_unknown_coverage():
    current = observation("completed_visit_count", "visits", 3, 3)
    period = ReportPeriod(date(2026, 1, 2), date(2026, 1, 2), False, "day")
    metric = MetricValue(0, "visits", "no_data", 0, 0, 0, None, 0, None)
    baseline = ComparisonObservation("completed_visit_count", "1", period, metric, True)
    result = compare_observations(current, (baseline,), "previous", 1)
    assert result.comparison_status == "complete"
    assert result.baseline_value == Decimal("0")
    assert result.percentage_change is None


def test_partial_history_never_generates_a_change():
    current = observation("service_value", "EUR", Decimal("12"), 3)
    period = ReportPeriod(date(2026, 1, 2), date(2026, 1, 2), False, "day")
    metric = MetricValue(Decimal("10"), "EUR", "partial", 2, 1, 1, Decimal("50"))
    baseline = ComparisonObservation("service_value", "1", period, metric, True)
    result = compare_observations(current, (baseline,), "previous", 1)
    assert result.comparison_status == "incomplete_data"
    assert result.percentage_change is None


@pytest.mark.parametrize("count", [0, -1, True, 31])
def test_invalid_history_requirement_is_rejected(count):
    current = observation("completed_visit_count", "visits", 3, 3)
    with pytest.raises(ValueError):
        compare_observations(current, (), "previous", count)
