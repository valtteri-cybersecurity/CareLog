from dataclasses import fields, replace
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import pytest

from carelog.reporting.insights import InsightConfig, _evaluate_rule, generate_insights
from carelog.reporting.goals import GoalDefinition
from carelog.reporting.metrics import calculate_metrics
from carelog.reporting.models import ReportPeriod, ReportResult
from carelog.reporting.periods import make_period
from carelog.reporting.rules import RULE_REGISTRY
from carelog.services.reports import sum_expense_rows, sum_visit_rows


NOW = datetime(2026, 6, 15, 12, tzinfo=timezone.utc)


def make_report(day, count=10, value="100", distance="10", cancelled=0,
                expense="10", coverage=True, missing=False):
    period = make_period("day", NOW, anchor=day)
    visits = sum_visit_rows([])
    visits["completed_visit_count"] = count
    visits["completed_minutes"] = count * 60
    visits["service_value"] = Decimal(value)
    visits["distance_km"] = Decimal(distance)
    visits["cancelled_visit_count"] = cancelled
    if missing:
        visits["completed_visits_without_distance"] = 1
    expenses = sum_expense_rows([])
    expenses["expense_count"] = 1
    expenses["total_amount"] = Decimal(expense)
    report = ReportResult(period=period, **visits, **expenses)
    metrics = calculate_metrics(report, 1, Decimal(expense), Decimal(0), 1, count * 60)
    versions = {}
    for metric_id in metrics:
        versions[metric_id] = "1"
    return replace(report, metrics=metrics, metric_versions=versions, coverage_known=coverage)


def matching(results, rule_id):
    found = []
    for result in results:
        if result.rule_id == rule_id:
            found.append(result)
    return found


@pytest.mark.parametrize("rule_id,history_kwargs,current_kwargs", (
    ("SERVICE_VALUE_GROWTH", {"value": "100"}, {"value": "115"}),
    ("SERVICE_VALUE_DECLINE", {"value": "100"}, {"value": "85"}),
    ("EXPENSE_INCREASE", {"expense": "100"}, {"expense": "120"}),
    ("DISTANCE_INCREASE", {"distance": "100"}, {"distance": "120"}),
    ("VISIT_COUNT_CHANGE", {"count": 100}, {"count": 115}),
    ("CANCELLATION_INCREASE", {"count": 85, "cancelled": 15},
     {"count": 80, "cancelled": 20}),
    ("EFFICIENCY_CHANGE", {"value": "100"}, {"value": "115"}),
))
def test_business_thresholds_include_exact_boundary(rule_id, history_kwargs, current_kwargs):
    current_day = NOW.date() - timedelta(days=1)
    current = make_report(current_day, **current_kwargs)
    previous = make_report(current_day - timedelta(days=1), **history_kwargs)
    insights = generate_insights(current, history=(previous,), now=NOW)
    assert matching(insights, rule_id)


@pytest.mark.parametrize("coverage", (False,))
def test_unknown_history_never_generates_comparison_warnings(coverage):
    current_day = NOW.date() - timedelta(days=1)
    current = make_report(current_day, value="500", coverage=coverage)
    previous = make_report(current_day - timedelta(days=1), value="100", coverage=coverage)
    insights = generate_insights(current, history=(previous,), now=NOW)
    assert not matching(insights, "SERVICE_VALUE_GROWTH")
    assert not matching(insights, "SERVICE_VALUE_DECLINE")
    assert matching(insights, "INSUFFICIENT_DATA")


def test_partial_history_reports_insufficient_data_for_the_selected_metric():
    current_day = NOW.date() - timedelta(days=1)
    current = make_report(current_day, distance="100")
    previous = make_report(current_day - timedelta(days=1), distance="10", missing=True)
    config = InsightConfig(enabled_rules=("DISTANCE_INCREASE", "INSUFFICIENT_DATA"),
                           metric_ids=("distance_km",))
    insights = generate_insights(current, history=(previous,), config=config, now=NOW)
    assert not matching(insights, "DISTANCE_INCREASE")
    assert matching(insights, "INSUFFICIENT_DATA")


def test_comparison_rejects_mismatched_period_kinds():
    current_period = make_period("week", NOW, anchor=NOW.date() - timedelta(days=7))
    previous_period = make_period("day", NOW, anchor=current_period.start_date - timedelta(days=1))
    current = replace(make_report(current_period.start_date, value="200"), period=current_period)
    previous = replace(make_report(previous_period.start_date, value="100"), period=previous_period)
    config = InsightConfig(enabled_rules=("SERVICE_VALUE_GROWTH",))
    assert not generate_insights(current, history=(previous,), config=config, now=NOW)


def test_comparison_rejects_unequal_custom_period_lengths():
    current_period = ReportPeriod(NOW.date() - timedelta(days=4),
                                  NOW.date() - timedelta(days=1), False, "custom")
    previous_period = ReportPeriod(NOW.date() - timedelta(days=9),
                                   NOW.date() - timedelta(days=5), False, "custom")
    current = replace(make_report(current_period.start_date, value="200"), period=current_period)
    previous = replace(make_report(previous_period.start_date, value="100"), period=previous_period)
    config = InsightConfig(enabled_rules=("SERVICE_VALUE_GROWTH",))
    assert not generate_insights(current, history=(previous,), config=config, now=NOW)


def test_incomplete_current_period_cannot_be_compared_as_a_full_period():
    current_period = make_period("month", NOW)
    previous_period = make_period("month", NOW, anchor=current_period.start_date - timedelta(days=1))
    current = replace(make_report(current_period.start_date, value="200"), period=current_period)
    previous = replace(make_report(previous_period.start_date, value="100"), period=previous_period)
    config = InsightConfig(enabled_rules=("SERVICE_VALUE_GROWTH",))
    assert not generate_insights(current, history=(previous,), config=config, now=NOW)


@pytest.mark.parametrize("version", (None, "old"))
def test_unknown_or_old_historical_metric_version_never_produces_a_comparison(version):
    current_day = NOW.date() - timedelta(days=1)
    current = make_report(current_day, value="200")
    previous = make_report(current_day - timedelta(days=1), value="100")
    versions = None
    if version is not None:
        versions = dict(previous.metric_versions)
        versions["service_value"] = version
    previous = replace(previous, metric_versions=versions)
    config = InsightConfig(enabled_rules=("SERVICE_VALUE_GROWTH", "INSUFFICIENT_DATA"),
                           metric_ids=("service_value",))
    insights = generate_insights(current, history=(previous,), config=config, now=NOW)
    assert not matching(insights, "SERVICE_VALUE_GROWTH")
    assert matching(insights, "INSUFFICIENT_DATA")


@pytest.mark.parametrize("version", (None, "old"))
def test_unknown_or_old_historical_metric_version_never_produces_a_trend(version):
    first = NOW.date() - timedelta(days=3)
    reports = []
    for offset in range(3):
        reports.append(make_report(first + timedelta(days=offset), value=str(10 + offset)))
    versions = None
    if version is not None:
        versions = dict(reports[0].metric_versions)
        versions["service_value"] = version
    reports[0] = replace(reports[0], metric_versions=versions)
    config = InsightConfig(enabled_rules=("POSITIVE_TREND",), metric_ids=("service_value",))
    insights = generate_insights(reports[-1], history=tuple(reports[:-1]), config=config, now=NOW)
    assert not insights


def test_missing_visit_data_is_history_independent():
    report = make_report(NOW.date() - timedelta(days=1), coverage=False, missing=True)
    insights = generate_insights(report, now=NOW)
    assert matching(insights, "MISSING_VISIT_DATA")


@pytest.mark.parametrize("values,expected", (
    (("10", "20", "30"), "POSITIVE_TREND"),
    (("30", "20", "10"), "NEGATIVE_TREND"),
))
def test_monotonic_trend_uses_three_comparable_periods(values, expected):
    first = NOW.date() - timedelta(days=3)
    reports = []
    for offset in range(3):
        reports.append(make_report(first + timedelta(days=offset), value=values[offset]))
    insights = generate_insights(reports[-1], history=tuple(reports[:-1]), now=NOW)
    assert matching(insights, expected)


def test_stable_trend_does_not_claim_growth_or_decline():
    first = NOW.date() - timedelta(days=3)
    reports = []
    for offset in range(3):
        reports.append(make_report(first + timedelta(days=offset), value="10"))
    insights = generate_insights(reports[-1], history=tuple(reports[:-1]), now=NOW)
    assert not matching(insights, "POSITIVE_TREND")
    assert not matching(insights, "NEGATIVE_TREND")


def test_results_are_deterministic_structured_and_do_not_contain_personal_fields():
    current_day = NOW.date() - timedelta(days=1)
    previous = make_report(current_day - timedelta(days=1), value="100")
    current = make_report(current_day, value="125")
    first = generate_insights(current, history=(previous,), now=NOW)
    second = generate_insights(current, history=(previous,), now=NOW)
    assert first == second
    assert matching(first, "SERVICE_VALUE_GROWTH")
    for insight in first:
        names = set()
        for field in fields(insight):
            names.add(field.name)
        assert "client_id" not in names
        assert "client_name" not in names
        assert "notes" not in names
        assert insight.severity in ("info", "notice", "warning")
        assert insight.rule_id
        assert insight.message_key
        assert insight.privacy_classification == "deny_by_default"


@pytest.mark.parametrize("value,expected", (("114.99", False), ("115", True), ("115.01", True)))
def test_growth_threshold_boundary(value, expected):
    current_day = NOW.date() - timedelta(days=1)
    previous = make_report(current_day - timedelta(days=1), value="100")
    current = make_report(current_day, value=value)
    config = InsightConfig(enabled_rules=("SERVICE_VALUE_GROWTH",))
    insights = generate_insights(current, history=(previous,), config=config, now=NOW)
    assert bool(matching(insights, "SERVICE_VALUE_GROWTH")) is expected


@pytest.mark.parametrize("rule_id,history_kwargs,cases", (
    ("SERVICE_VALUE_DECLINE", {"value": "100"}, (({"value": "86"}, False),
                                                 ({"value": "85"}, True),
                                                 ({"value": "84"}, True))),
    ("EXPENSE_INCREASE", {"expense": "100"}, (({"expense": "119"}, False),
                                               ({"expense": "120"}, True),
                                               ({"expense": "121"}, True))),
    ("DISTANCE_INCREASE", {"distance": "100"}, (({"distance": "119"}, False),
                                                ({"distance": "120"}, True),
                                                ({"distance": "121"}, True))),
    ("VISIT_COUNT_CHANGE", {"count": 100}, (({"count": 114}, False),
                                           ({"count": 115}, True),
                                           ({"count": 116}, True))),
    ("CANCELLATION_INCREASE", {"count": 85, "cancelled": 15},
     (({"count": 81, "cancelled": 19}, False), ({"count": 80, "cancelled": 20}, True),
      ({"count": 79, "cancelled": 21}, True))),
    ("EFFICIENCY_CHANGE", {"value": "100"}, (({"value": "114"}, False),
                                              ({"value": "115"}, True),
                                              ({"value": "116"}, True))),
))
def test_all_comparison_thresholds_below_at_and_above(rule_id, history_kwargs, cases):
    current_day = NOW.date() - timedelta(days=1)
    previous = make_report(current_day - timedelta(days=1), **history_kwargs)
    config = InsightConfig(enabled_rules=(rule_id,))
    for current_kwargs, expected in cases:
        current = make_report(current_day, **current_kwargs)
        insights = generate_insights(current, history=(previous,), config=config, now=NOW)
        assert bool(matching(insights, rule_id)) is expected


def test_rule_configuration_changes_threshold_without_changing_report():
    current_day = NOW.date() - timedelta(days=1)
    previous = make_report(current_day - timedelta(days=1), value="100")
    current = make_report(current_day, value="115")
    config = InsightConfig(enabled_rules=("SERVICE_VALUE_GROWTH",),
                           thresholds={"SERVICE_VALUE_GROWTH": Decimal(16)})
    assert not generate_insights(current, history=(previous,), config=config, now=NOW)
    assert current.metrics["service_value"].value == Decimal(115)
    assert previous.metrics["service_value"].value == Decimal(100)


@pytest.mark.parametrize("threshold", (Decimal("NaN"), Decimal("Infinity"), Decimal("-1")))
def test_non_finite_or_negative_rule_threshold_is_rejected(threshold):
    current = make_report(NOW.date() - timedelta(days=1))
    with pytest.raises(ValueError):
        config = InsightConfig(thresholds={"SERVICE_VALUE_GROWTH": threshold})
        generate_insights(current, config=config, now=NOW)


def test_disabled_rule_does_not_change_metrics_or_quality():
    current_day = NOW.date() - timedelta(days=1)
    previous = make_report(current_day - timedelta(days=1), value="100")
    current = make_report(current_day, value="150")
    config = InsightConfig(enabled_rules=())
    assert generate_insights(current, history=(previous,), config=config, now=NOW) == ()
    assert current.metrics["service_value"].value == Decimal(150)
    assert current.metrics["service_value"].quality_status == "complete"


def test_unusual_activity_uses_eight_separate_history_points():
    first = NOW.date() - timedelta(days=9)
    values = ("10", "11", "9", "10", "11", "9", "10", "11")
    history = []
    for offset in range(8):
        history.append(make_report(first + timedelta(days=offset), value=values[offset]))
    current = make_report(first + timedelta(days=8), value="100")
    config = InsightConfig(enabled_rules=("UNUSUAL_ACTIVITY",), metric_ids=("service_value",))
    insights = generate_insights(current, history=tuple(history), config=config, now=NOW)
    findings = matching(insights, "UNUSUAL_ACTIVITY")
    assert len(findings) == 1
    assert findings[0].baseline_value == Decimal(10)
    assert findings[0].evidence["method"] == "mad"
    assert findings[0].evidence["sample_count"] == 8
    assert findings[0].evidence["reference"] == Decimal(10)
    assert findings[0].evidence["deviation"] == Decimal(90)
    assert findings[0].current_value == Decimal(100)
    assert not generate_insights(current, history=tuple(history[:-1]), config=config, now=NOW)


def test_zero_variation_equal_to_baseline_does_not_become_an_outlier():
    first = NOW.date() - timedelta(days=9)
    history = []
    for offset in range(8):
        history.append(make_report(first + timedelta(days=offset), value="10"))
    current = make_report(first + timedelta(days=8), value="10")
    config = InsightConfig(enabled_rules=("UNUSUAL_ACTIVITY",), metric_ids=("service_value",))
    assert not generate_insights(current, history=tuple(history), config=config, now=NOW)


def test_zero_variation_with_a_change_reports_the_method_without_fabricated_score():
    first = NOW.date() - timedelta(days=9)
    history = []
    for offset in range(8):
        history.append(make_report(first + timedelta(days=offset), value="10"))
    current = make_report(first + timedelta(days=8), value="11")
    config = InsightConfig(enabled_rules=("UNUSUAL_ACTIVITY",), metric_ids=("service_value",))
    insights = generate_insights(current, history=tuple(history), config=config, now=NOW)
    assert len(insights) == 1
    assert insights[0].evidence["method"] == "zero_variation"
    assert insights[0].evidence["sample_count"] == 8
    assert insights[0].evidence["deviation"] == Decimal(1)
    assert "score" not in insights[0].evidence


@pytest.mark.parametrize("value,expected", (("12.99", False), ("13", True), ("13.01", True)))
def test_anomaly_threshold_is_inclusive(value, expected):
    first = NOW.date() - timedelta(days=9)
    values = ("9", "10", "11", "9", "10", "11", "9", "11")
    history = []
    for offset in range(8):
        history.append(make_report(first + timedelta(days=offset), value=values[offset]))
    current = make_report(first + timedelta(days=8), value=value)
    config = InsightConfig(enabled_rules=("UNUSUAL_ACTIVITY",), metric_ids=("service_value",))
    insights = generate_insights(current, history=tuple(history), config=config, now=NOW)
    assert bool(insights) is expected


def test_trend_requires_consecutive_periods_not_only_equal_spacing():
    first = NOW.date() - timedelta(days=6)
    reports = []
    for offset in (0, 2, 4):
        reports.append(make_report(first + timedelta(days=offset), value=str(offset + 10)))
    config = InsightConfig(enabled_rules=("POSITIVE_TREND",), metric_ids=("service_value",))
    insights = generate_insights(reports[-1], history=tuple(reports[:-1]), config=config, now=NOW)
    assert not matching(insights, "POSITIVE_TREND")


@pytest.mark.parametrize("rule_id,direction,target,count,ended", (
    ("GOAL_REACHED", "minimum", "10", 10, False),
    ("GOAL_EXCEEDED", "maximum", "9", 10, False),
    ("GOAL_APPROACHING_LIMIT", "maximum", "10", 8, False),
    ("GOAL_BEHIND_PACE", "minimum", "100", 1, False),
    ("GOAL_NOT_REACHED", "minimum", "100", 1, True),
))
def test_goal_rules_are_triggered_by_the_corresponding_goal_state(rule_id, direction, target,
                                                                 count, ended):
    anchor = NOW.date()
    if ended:
        anchor = anchor.replace(month=5, day=1)
    period = make_period("month", NOW, anchor=anchor)
    current = make_report(period.start_date, count=count)
    current = replace(current, period=period)
    goal = GoalDefinition("goal", "completed_visit_count", period,
                          Decimal(target), direction, "visits")
    config = InsightConfig(enabled_rules=(rule_id,))
    findings = generate_insights(current, goals=(goal,), config=config, now=NOW)
    assert len(findings) == 1
    assert findings[0].rule_id == rule_id
    assert findings[0].evidence["goal_id"] == "goal"
    if rule_id == "GOAL_BEHIND_PACE":
        assert findings[0].evidence["pace_method"] == "linear_calendar_days"


def test_goal_approaching_limit_is_inclusive_and_never_reported_after_exceeding():
    period = make_period("month", NOW)
    goal = GoalDefinition("budget", "completed_visit_count", period,
                          Decimal(10), "maximum", "visits")
    config = InsightConfig(enabled_rules=("GOAL_APPROACHING_LIMIT",))
    for count, expected in ((7, False), (8, True), (10, True), (11, False)):
        report = replace(make_report(period.start_date, count=count), period=period)
        findings = generate_insights(report, goals=(goal,), config=config, now=NOW)
        assert bool(findings) is expected


def test_goal_behind_calendar_pace_requires_strict_shortfall():
    period = make_period("month", NOW)
    goal = GoalDefinition("target", "completed_visit_count", period,
                          Decimal(100), "minimum", "visits")
    config = InsightConfig(enabled_rules=("GOAL_BEHIND_PACE",))
    for count, expected in ((49, True), (50, False), (51, False)):
        report = replace(make_report(period.start_date, count=count), period=period)
        findings = generate_insights(report, goals=(goal,), config=config, now=NOW)
        assert bool(findings) is expected


@pytest.mark.parametrize("limit", (0, -1, 101, True))
def test_insight_limit_must_be_a_bounded_positive_integer(limit):
    with pytest.raises(ValueError):
        InsightConfig(max_insights=limit)


def test_minimum_severity_and_result_limit_are_applied_deterministically():
    current_day = NOW.date() - timedelta(days=1)
    previous = make_report(current_day - timedelta(days=1), value="100", expense="100")
    current = make_report(current_day, value="150", expense="150")
    config = InsightConfig(enabled_rules=("SERVICE_VALUE_GROWTH", "EXPENSE_INCREASE"),
                           max_insights=1, minimum_severity="notice")
    first = generate_insights(current, history=(previous,), config=config, now=NOW)
    second = generate_insights(current, history=(previous,), config=config, now=NOW)
    assert first == second
    assert len(first) == 1
    assert first[0].rule_id == "EXPENSE_INCREASE"
    assert first[0].severity == "notice"
    warning_only = InsightConfig(enabled_rules=("SERVICE_VALUE_GROWTH", "EXPENSE_INCREASE"),
                                 minimum_severity="warning")
    assert generate_insights(current, history=(previous,), config=warning_only, now=NOW) == ()


def test_repeated_goal_identifiers_are_rejected():
    period = make_period("month", NOW)
    goal = GoalDefinition("same", "completed_visit_count", period,
                          Decimal(10), "minimum", "visits")
    report = replace(make_report(period.start_date, count=10), period=period)
    with pytest.raises(ValueError):
        generate_insights(report, goals=(goal, goal), now=NOW)


def test_excessive_history_and_goal_counts_are_rejected():
    period = make_period("month", NOW)
    report = replace(make_report(period.start_date, count=10), period=period)
    goal = GoalDefinition("goal", "completed_visit_count", period,
                          Decimal(10), "minimum", "visits")
    with pytest.raises(ValueError, match="history"):
        generate_insights(report, history=(report,) * 31, now=NOW)
    with pytest.raises(ValueError, match="goals"):
        generate_insights(report, goals=(goal,) * 101, now=NOW)


@pytest.mark.parametrize("config_kwargs", (
    {"enabled_rules": ("UNKNOWN",)},
    {"metric_ids": ("UNKNOWN",)},
    {"minimum_severity": "critical"},
    {"thresholds": {"UNKNOWN": Decimal(1)}},
))
def test_unknown_rule_metric_severity_or_threshold_is_rejected(config_kwargs):
    with pytest.raises(ValueError):
        InsightConfig(**config_kwargs)


def test_unknown_internal_rule_evaluator_fails_closed():
    rule = replace(RULE_REGISTRY["INSUFFICIENT_DATA"], evaluator="unknown_evaluator")
    report = make_report(NOW.date() - timedelta(days=1))
    with pytest.raises(ValueError):
        _evaluate_rule(rule, None, report, (), (), ("service_value",), NOW)


def test_report_with_noncanonical_calendar_month_is_rejected():
    period = ReportPeriod(NOW.date().replace(month=5, day=1),
                          NOW.date().replace(month=5, day=30), False, "month")
    report = replace(make_report(period.start_date), period=period)
    with pytest.raises(ValueError):
        generate_insights(report, now=NOW)


def test_future_period_cannot_be_falsely_declared_complete():
    period = ReportPeriod(NOW.date().replace(month=7, day=1),
                          NOW.date().replace(month=7, day=31), False, "month")
    report = replace(make_report(NOW.date() - timedelta(days=1)), period=period)
    with pytest.raises(ValueError):
        generate_insights(report, now=NOW)
