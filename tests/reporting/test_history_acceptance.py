from dataclasses import replace
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal

import pytest

from carelog.reporting.comparisons import ComparisonObservation, compare_observations
from carelog.reporting.data_quality import MetricValue
from carelog.reporting.engine import ReportEngine
from carelog.reporting.metrics import calculate_metrics
from carelog.reporting.models import ReportPeriod, ReportRequest, ReportResult
from carelog.reporting.periods import comparison_plan, make_period
from carelog.reporting.statistics import analyze_observations
from carelog.services.reports import sum_expense_rows, sum_visit_rows


def observation(day, value, metric_id="completed_visit_count", numerator=None,
                denominator=None, quality="complete", coverage=True, incomplete=False):
    period = ReportPeriod(day, day, incomplete, "day")
    unit = "visits"
    if metric_id == "average_visit_minutes":
        unit = "minutes/visit"
    total = 1
    valid = 1
    missing = 0
    percent = Decimal(100)
    if quality == "partial":
        total = 2
        missing = 1
        percent = Decimal(50)
    metric = MetricValue(value, unit, quality, total, valid, missing, percent,
                         numerator, denominator)
    return ComparisonObservation(metric_id, "1", period, metric, coverage)


def test_comparison_and_analysis_use_ratio_of_sums():
    start = date(2026, 1, 1)
    first = observation(start, Decimal(10), "average_visit_minutes", 10, 1)
    second = observation(start + timedelta(days=1), Decimal(20),
                         "average_visit_minutes", 180, 9)
    current = observation(start + timedelta(days=2), Decimal(30),
                          "average_visit_minutes", 60, 2)
    comparison = compare_observations(current, (first, second), "previous", 2)
    assert comparison.baseline_value == Decimal(19)
    assert comparison.absolute_change == Decimal(11)
    analysis = analyze_observations((first, second, current), window=2)
    assert analysis.mean == Decimal(250) / Decimal(12)
    assert analysis.moving_average == (Decimal(19), Decimal(240) / Decimal(11))


@pytest.mark.parametrize("problem", ("partial", "unknown_coverage", "incomplete", "gap"))
def test_analysis_suppresses_trend_and_forecast_for_low_quality(problem):
    start = date(2026, 1, 1)
    observations = []
    for offset in range(6):
        day = start + timedelta(days=offset)
        if problem == "gap" and offset >= 3:
            day += timedelta(days=1)
        quality = "complete"
        coverage = True
        incomplete = False
        if offset == 2:
            if problem == "partial":
                quality = "partial"
            if problem == "unknown_coverage":
                coverage = False
            if problem == "incomplete":
                incomplete = True
        observations.append(observation(day, offset + 1, quality=quality,
                                        coverage=coverage, incomplete=incomplete))
    result = analyze_observations(observations)
    assert result.data_quality == "incomplete_data"
    assert result.slope is None
    assert result.forecast == ()


def test_forecast_requires_next_equal_period():
    start = date(2026, 1, 1)
    observations = []
    for offset in range(6):
        observations.append(observation(start + timedelta(days=offset), offset + 1))
    next_day = start + timedelta(days=6)
    forecast_period = ReportPeriod(next_day, next_day, False, "day")
    result = analyze_observations(observations, forecast_period=forecast_period)
    assert result.forecast == (Decimal(7),)
    assert result.forecast_period == forecast_period
    assert ReportEngine(None).analyze(observations, forecast_period=forecast_period) == result
    gap_day = next_day + timedelta(days=1)
    with pytest.raises(ValueError, match="forecast period"):
        analyze_observations(observations,
                             forecast_period=ReportPeriod(gap_day, gap_day, False, "day"))


def test_incomplete_actual_comparison_uses_elapsed_days_and_planned_uses_full_period():
    now = datetime(2026, 3, 15, 12, tzinfo=timezone.utc)
    current = make_period("month", now)
    actual = comparison_plan(current, "previous_3_months", now, "actual")
    assert actual.truncated is True
    assert actual.current_period.start_date == date(2026, 3, 1)
    assert actual.current_period.end_date == date(2026, 3, 15)
    assert len(actual.comparison_periods) == 3
    for period in actual.comparison_periods:
        assert (period.end_date - period.start_date).days == 14
    planned = comparison_plan(current, "previous_3_months", now, "planned")
    assert planned.truncated is False
    assert planned.current_period == current
    assert planned.comparison_periods[0].end_date == date(2026, 2, 28)


def test_incomplete_march_comparison_is_limited_by_shorter_february():
    now = datetime(2026, 3, 30, 12, tzinfo=timezone.utc)
    current = make_period("month", now)
    plan = comparison_plan(current, "previous", now, "actual")
    assert plan.truncated is True
    assert plan.current_period.start_date == date(2026, 3, 1)
    assert plan.current_period.end_date == date(2026, 3, 28)
    assert len(plan.comparison_periods) == 1
    assert plan.comparison_periods[0].start_date == date(2026, 2, 1)
    assert plan.comparison_periods[0].end_date == date(2026, 2, 28)


@pytest.mark.parametrize("kind, comparison, count", (
    ("day", "previous", 1),
    ("day", "same_weekday_previous_week", 1),
    ("day", "previous_7_days", 7),
    ("day", "previous_30_days", 30),
    ("week", "previous", 1),
    ("week", "previous_4_weeks", 4),
    ("week", "previous_12_weeks", 12),
    ("week", "previous_month_daily_weekly", 1),
    ("month", "previous", 1),
    ("month", "previous_3_months", 3),
    ("month", "previous_6_months", 6),
    ("month", "same_month_previous_year", 1),
))
def test_all_named_comparisons_produce_completed_history(kind, comparison, count):
    now = datetime(2026, 6, 15, tzinfo=timezone.utc)
    current = make_period(kind, now, anchor=date(2026, 5, 15))
    plan = comparison_plan(current, comparison, now, "actual")
    assert len(plan.comparison_periods) == count
    previous_start = current.start_date
    for period in plan.comparison_periods:
        assert period.status == "completed"
        assert period.end_date < previous_start
        previous_start = period.start_date
    if comparison == "same_weekday_previous_week":
        assert plan.comparison_periods[0].start_date == date(2026, 5, 8)
    if comparison == "same_month_previous_year":
        assert plan.comparison_periods[0].start_date == date(2025, 5, 1)


def test_comparison_and_analysis_reject_excessive_history():
    start = date(2026, 1, 1)
    observations = []
    for offset in range(367):
        observations.append(observation(start + timedelta(days=offset), 1))
    with pytest.raises(ValueError):
        analyze_observations(observations)
    with pytest.raises(ValueError):
        compare_observations(observations[-1], observations[:31], "previous", 31)


def test_analysis_rejects_forecast_overlapping_observations():
    start = date(2026, 1, 1)
    observations = []
    for offset in range(6):
        observations.append(observation(start + timedelta(days=offset), offset + 1))
    overlap = ReportPeriod(start, start, False, "day")
    with pytest.raises(ValueError, match="forecast period"):
        analyze_observations(observations, forecast_period=overlap)


def test_monthly_sum_is_normalized_to_weekly_baseline():
    monthly = observation(date(2026, 2, 1), 280)
    monthly = replace(monthly, period=ReportPeriod(date(2026, 2, 1), date(2026, 2, 28),
                                                   False, "month"))
    weekly = observation(date(2026, 3, 2), 84)
    weekly = replace(weekly, period=ReportPeriod(date(2026, 3, 2), date(2026, 3, 8),
                                                False, "week"))
    result = compare_observations(weekly, (monthly,), "previous_month_daily_weekly", 1)
    assert result.baseline_value == Decimal(70)
    assert result.absolute_change == Decimal(14)
    assert result.percentage_change == Decimal(20)


@pytest.mark.parametrize("metric_id, unit", (("unique_client_count", "clients"),
                                             ("average_visit_minutes", "minutes/visit")))
def test_monthly_weekly_normalization_rejects_distinct_and_ratio(metric_id, unit):
    metric = MetricValue(Decimal(10), unit, "complete", 1, 1, 0, Decimal(100), 10, 1)
    current_period = ReportPeriod(date(2026, 3, 2), date(2026, 3, 8), False, "week")
    previous_period = ReportPeriod(date(2026, 2, 1), date(2026, 2, 28), False, "month")
    current = ComparisonObservation(metric_id, "1", current_period, metric, True)
    previous = ComparisonObservation(metric_id, "1", previous_period, metric, True)
    with pytest.raises(ValueError, match="normalized"):
        compare_observations(current, (previous,), "previous_month_daily_weekly", 1)


def test_future_planned_period_is_allowed_but_actual_is_rejected():
    now = datetime(2026, 6, 15, tzinfo=timezone.utc)
    future = make_period("month", now, anchor=date(2026, 7, 1))
    planned = comparison_plan(future, "previous", now, "planned")
    assert planned.current_period == future
    assert planned.current_period.status == "future"
    with pytest.raises(ValueError, match="Future"):
        comparison_plan(future, "previous", now, "actual")


@pytest.mark.parametrize("known", (True, False))
def test_engine_respects_source_coverage(known):
    class Source:
        def load_many(self, requests):
            results = []
            for request in requests:
                visits = sum_visit_rows([])
                count = 2
                if request.period.start_date.month == 2:
                    count = 1
                visits["completed_visit_count"] = count
                visits["completed_visits_without_duration"] = count
                visits["completed_visits_without_distance"] = count
                visits["completed_visits_without_value"] = count
                result = ReportResult(period=request.period, **visits, **sum_expense_rows([]))
                assert result.coverage_known is False
                metrics = calculate_metrics(result, 1, Decimal(0), Decimal(0), 0, 0)
                versions = {}
                for metric_id in metrics:
                    versions[metric_id] = "1"
                results.append(replace(result, metrics=metrics, metric_versions=versions,
                                       coverage_known=known))
            return tuple(results)

    now = datetime(2026, 4, 2, tzinfo=timezone.utc)
    period = make_period("month", now, anchor=date(2026, 3, 1))
    result = ReportEngine(Source()).compare(ReportRequest(1, period), "completed_visit_count",
                                           "previous", now, "actual")
    if known:
        assert result.comparison_status == "complete"
        assert result.current_value == Decimal(2)
        assert result.baseline_value == Decimal(1)
        assert result.absolute_change == Decimal(1)
    else:
        assert result.comparison_status == "incomplete_data"
        assert result.current_value is None
        assert result.baseline_value is None


def test_incompatible_version_takes_priority_over_irregular_spacing():
    start = date(2026, 1, 1)
    first = replace(observation(start, 1), calculation_version="old")
    second = observation(start + timedelta(days=1), 2)
    third = observation(start + timedelta(days=3), 3)
    result = analyze_observations((first, second, third))
    assert result.data_quality == "incompatible_metrics"
    assert result.slope is None


def test_monthly_forecast_requires_canonical_month_boundaries():
    observations = []
    for month in range(1, 4):
        period = make_period("month", datetime(2026, 6, 1, tzinfo=timezone.utc),
                             anchor=date(2026, month, 1))
        observations.append(replace(observation(period.start_date, month), period=period))
    invalid = ReportPeriod(date(2026, 4, 2), date(2026, 4, 30), False, "month")
    with pytest.raises(ValueError, match="forecast period"):
        analyze_observations(observations, forecast_period=invalid)


@pytest.mark.parametrize("count", (1, 2))
def test_short_history_still_returns_descriptive_statistics(count):
    start = date(2026, 1, 1)
    observations = []
    for offset in range(count):
        observations.append(observation(start + timedelta(days=offset), offset + 1))
    next_day = start + timedelta(days=count)
    result = analyze_observations(
        observations, forecast_period=ReportPeriod(next_day, next_day, False, "day")
    )
    expected_mean = Decimal(count + 1) / Decimal(2)
    assert result.mean == expected_mean
    assert result.median == expected_mean
    assert result.minimum == Decimal(1)
    assert result.maximum == Decimal(count)
    assert result.data_quality == "insufficient_history"
    assert result.trend_direction == "unknown"
    assert result.slope is None
    assert result.forecast == ()
    assert result.forecast_status == "insufficient_history"
