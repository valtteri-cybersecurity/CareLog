from dataclasses import replace
from datetime import date, datetime, timezone
from decimal import Decimal

import pytest

from carelog.reporting.goals import GoalDefinition, evaluate_goal
from carelog.reporting.metrics import calculate_metrics
from carelog.reporting.models import ReportResult
from carelog.reporting.periods import make_period
from carelog.services.reports import sum_expense_rows, sum_visit_rows


def make_report(period, count=10, known=True):
    visits = sum_visit_rows([])
    visits["completed_visit_count"] = count
    visits["completed_minutes"] = count * 60
    visits["service_value"] = Decimal(count) * Decimal(10)
    visits["distance_km"] = Decimal(count)
    result = ReportResult(period=period, **visits, **sum_expense_rows([]))
    unique_count = 0
    if count:
        unique_count = 1
    metrics = calculate_metrics(result, unique_count, Decimal(0), Decimal(0), 0, count * 60)
    versions = {}
    for metric_id in metrics:
        versions[metric_id] = "1"
    return replace(result, metrics=metrics, metric_versions=versions, coverage_known=known)


@pytest.mark.parametrize("kind", ("day", "week", "month", "year"))
def test_minimum_goal_supports_calendar_periods(kind):
    now = datetime(2026, 3, 10, 12, tzinfo=timezone.utc)
    period = make_period(kind, now)
    goal = GoalDefinition("visits", "completed_visit_count", period,
                          Decimal(10), "minimum", "visits")
    result = evaluate_goal(goal, make_report(period), now)
    assert result.goal_id == "visits"
    assert result.metric_id == "completed_visit_count"
    assert result.current_value == Decimal(10)
    assert result.progress_percent == Decimal(100)
    assert result.remaining_value == Decimal(0)
    assert result.goal_status == "achieved"


@pytest.mark.parametrize("direction,target,count,expected", (
    ("minimum", "10", 9, "active"),
    ("minimum", "10", 10, "achieved"),
    ("minimum", "10", 11, "achieved"),
    ("maximum", "10", 9, "active"),
    ("maximum", "10", 10, "active"),
    ("maximum", "10", 11, "exceeded"),
))
def test_open_period_goal_status_is_direction_sensitive(direction, target, count, expected):
    now = datetime(2026, 3, 10, 12, tzinfo=timezone.utc)
    period = make_period("month", now)
    goal = GoalDefinition("visits", "completed_visit_count", period,
                          Decimal(target), direction, "visits")
    result = evaluate_goal(goal, make_report(period, count=count), now)
    assert result.goal_status == expected
    assert result.goal_direction == direction
    assert result.progress_percent == Decimal(count) * 10


@pytest.mark.parametrize("direction,count,expected", (
    ("minimum", 9, "ended_not_reached"),
    ("minimum", 10, "achieved"),
    ("maximum", 9, "achieved"),
    ("maximum", 11, "exceeded"),
))
def test_completed_period_goal_status(direction, count, expected):
    now = datetime(2026, 4, 1, 12, tzinfo=timezone.utc)
    period = make_period("month", now, anchor=date(2026, 3, 1))
    goal = GoalDefinition("visits", "completed_visit_count", period,
                          Decimal(10), direction, "visits")
    assert evaluate_goal(goal, make_report(period, count=count), now).goal_status == expected


def test_goal_progress_can_exceed_one_hundred_percent():
    now = datetime(2026, 3, 10, 12, tzinfo=timezone.utc)
    period = make_period("month", now)
    goal = GoalDefinition("visits", "completed_visit_count", period,
                          Decimal(8), "minimum", "visits")
    result = evaluate_goal(goal, make_report(period), now)
    assert result.progress_percent == Decimal(125)
    assert result.remaining_value == Decimal(0)


@pytest.mark.parametrize("direction,expected", (("minimum", "achieved"),
                                                ("maximum", "exceeded")))
def test_zero_target_does_not_divide_by_zero(direction, expected):
    now = datetime(2026, 3, 10, 12, tzinfo=timezone.utc)
    period = make_period("month", now)
    goal = GoalDefinition("zero", "completed_visit_count", period,
                          Decimal(0), direction, "visits")
    result = evaluate_goal(goal, make_report(period, count=1), now)
    assert result.goal_status == expected
    if direction == "minimum":
        assert result.progress_percent == Decimal(100)
    else:
        assert result.progress_percent is None


@pytest.mark.parametrize("target", (Decimal("NaN"), Decimal("Infinity"), Decimal("-1")))
def test_invalid_goal_target_is_rejected(target):
    now = datetime(2026, 3, 10, 12, tzinfo=timezone.utc)
    period = make_period("month", now)
    with pytest.raises(ValueError):
        goal = GoalDefinition("bad", "completed_visit_count", period, target, "minimum", "visits")
        evaluate_goal(goal, make_report(period), now)


@pytest.mark.parametrize("metric,unit,direction,version", (
    ("not_a_metric", "visits", "minimum", "1"),
    ("completed_visit_count", "EUR", "minimum", "1"),
    ("completed_visit_count", "visits", "sideways", "1"),
    ("completed_visit_count", "visits", "minimum", "unknown"),
))
def test_goal_rejects_invalid_registry_contract(metric, unit, direction, version):
    now = datetime(2026, 3, 10, 12, tzinfo=timezone.utc)
    period = make_period("month", now)
    with pytest.raises(ValueError):
        goal = GoalDefinition("bad", metric, period, Decimal(1), direction, unit, version)
        evaluate_goal(goal, make_report(period), now)


def test_unavailable_metric_is_not_treated_as_achieved_or_failed():
    now = datetime(2026, 3, 10, 12, tzinfo=timezone.utc)
    period = make_period("month", now)
    report = make_report(period, count=0, known=False)
    goal = GoalDefinition("value", "service_value", period, Decimal(10), "minimum", "EUR")
    result = evaluate_goal(goal, report, now)
    assert result.goal_status == "unavailable"
    assert result.current_value is None
    assert result.progress_percent is None


@pytest.mark.parametrize("metric,unit,target,current", (
    ("service_value", "EUR", "100", "100"),
    ("completed_visit_count", "visits", "10", "10"),
    ("completed_minutes", "minutes", "600", "600"),
    ("distance_km", "km", "10", "10"),
    ("value_per_visit_hour", "EUR/hour", "10", "10"),
    ("average_visit_minutes", "minutes/visit", "60", "60"),
))
def test_registry_goal_metrics_use_their_own_units_and_values(metric, unit, target, current):
    now = datetime(2026, 3, 10, 12, tzinfo=timezone.utc)
    period = make_period("month", now)
    goal = GoalDefinition("metric", metric, period, Decimal(target), "minimum", unit)
    result = evaluate_goal(goal, make_report(period), now)
    assert result.current_value == Decimal(current)
    assert result.goal_status == "achieved"
    assert result.privacy_classification == "deny_by_default"


def test_company_expense_budget_tracks_company_expenses():
    now = datetime(2026, 3, 10, 12, tzinfo=timezone.utc)
    period = make_period("month", now)
    visits = sum_visit_rows([])
    visits["completed_visit_count"] = 1
    visits["completed_minutes"] = 60
    visits["distance_km"] = Decimal(1)
    visits["service_value"] = Decimal(10)
    expenses = sum_expense_rows([])
    expenses["expense_count"] = 2
    expenses["total_amount"] = Decimal("100")
    report = ReportResult(period=period, **visits, **expenses)
    metrics = calculate_metrics(report, 1, Decimal(25), Decimal(75), 2, 60)
    versions = {}
    for metric_id in metrics:
        versions[metric_id] = "1"
    report = replace(report, metrics=metrics, metric_versions=versions, coverage_known=True)
    goal = GoalDefinition("budget", "company_expenses", period, Decimal(50), "maximum", "EUR")
    result = evaluate_goal(goal, report, now)
    assert result.current_value == Decimal(25)
    assert result.progress_percent == Decimal(50)
    assert result.remaining_value == Decimal(25)
    assert result.goal_status == "active"


def test_known_current_metric_requires_proven_current_period_coverage():
    now = datetime(2026, 3, 10, 12, tzinfo=timezone.utc)
    period = make_period("month", now)
    goal = GoalDefinition("visits", "completed_visit_count", period,
                          Decimal(1), "minimum", "visits")
    result = evaluate_goal(goal, make_report(period, known=False), now)
    assert result.goal_status == "unavailable"
    assert result.data_quality == "incomplete_data"
    assert result.current_value is None


def test_future_goal_does_not_claim_achievement():
    now = datetime(2026, 3, 10, 12, tzinfo=timezone.utc)
    period = make_period("month", now, anchor=date(2026, 4, 1))
    goal = GoalDefinition("visits", "completed_visit_count", period,
                          Decimal(1), "minimum", "visits")
    result = evaluate_goal(goal, make_report(period), now)
    assert result.goal_status == "unavailable"
    assert result.current_value is None


def test_goal_period_must_match_the_report():
    now = datetime(2026, 3, 10, 12, tzinfo=timezone.utc)
    current = make_period("month", now)
    previous = make_period("month", now, anchor=date(2026, 2, 1))
    goal = GoalDefinition("visits", "completed_visit_count", previous,
                          Decimal(1), "minimum", "visits")
    with pytest.raises(ValueError):
        evaluate_goal(goal, make_report(current), now)


@pytest.mark.parametrize("version", (None, "old"))
def test_unknown_or_old_metric_version_never_satisfies_goal(version):
    now = datetime(2026, 3, 10, 12, tzinfo=timezone.utc)
    period = make_period("month", now)
    report = make_report(period)
    versions = None
    if version is not None:
        versions = dict(report.metric_versions)
        versions["completed_visit_count"] = version
    report = replace(report, metric_versions=versions)
    goal = GoalDefinition("visits", "completed_visit_count", period,
                          Decimal(1), "minimum", "visits")
    result = evaluate_goal(goal, report, now)
    assert result.goal_status == "unavailable"
    assert result.data_quality == "incompatible_metrics"
    assert result.current_value is None


@pytest.mark.parametrize("goal_id", ("", "name@example.com", "free text", "line\nbreak", "a" * 65, "ä"))
def test_goal_identifier_cannot_contain_unbounded_or_free_text(goal_id):
    now = datetime(2026, 3, 10, 12, tzinfo=timezone.utc)
    period = make_period("month", now)
    with pytest.raises(ValueError):
        GoalDefinition(goal_id, "completed_visit_count", period, Decimal(10), "minimum", "visits")


@pytest.mark.parametrize("value", (Decimal("NaN"), Decimal("sNaN"),
                                    Decimal("Infinity"), Decimal("-Infinity")))
def test_non_finite_current_metric_is_rejected(value):
    now = datetime(2026, 3, 10, 12, tzinfo=timezone.utc)
    period = make_period("month", now)
    report = make_report(period)
    metric = report.metrics["service_value"]
    with pytest.raises(ValueError):
        replace(metric, value=value)


def test_all_registered_metrics_can_be_used_as_goals_with_their_own_units():
    from carelog.reporting.metrics import METRIC_REGISTRY

    now = datetime(2026, 3, 10, 12, tzinfo=timezone.utc)
    period = make_period("month", now)
    visits = sum_visit_rows([])
    visits["completed_visit_count"] = 10
    visits["completed_minutes"] = 600
    visits["planned_visit_count"] = 5
    visits["planned_minutes"] = 300
    visits["cancelled_visit_count"] = 2
    visits["distance_km"] = Decimal(10)
    visits["service_value"] = Decimal(100)
    expenses = sum_expense_rows([])
    expenses["expense_count"] = 2
    expenses["total_amount"] = Decimal(100)
    report = ReportResult(period=period, **visits, **expenses)
    metrics = calculate_metrics(report, 1, Decimal(25), Decimal(75), 2, 600)
    versions = {}
    for metric_id in metrics:
        versions[metric_id] = "1"
    report = replace(report, metrics=metrics, metric_versions=versions, coverage_known=True)
    for metric_id, definition in METRIC_REGISTRY.items():
        goal = GoalDefinition("goal_" + metric_id, metric_id, period,
                              Decimal(0), "minimum", definition.unit)
        result = evaluate_goal(goal, report, now)
        assert result.goal_status == "achieved", metric_id
        assert result.current_value == Decimal(metrics[metric_id].value), metric_id
