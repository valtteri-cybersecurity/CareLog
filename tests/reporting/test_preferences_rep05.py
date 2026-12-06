from dataclasses import FrozenInstanceError, replace
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from unittest.mock import Mock

import pytest

from carelog.reporting.preference_resolution import PreferenceResolver
from carelog.reporting.engine import ReportEngine
from carelog.reporting.goals import GoalDefinition
from carelog.reporting.models import ReportPeriod, ReportRequest
from carelog.reporting.periods import make_period
from carelog.reporting.preferences import (
    MemoryPreferenceStore,
    PreferencePatch,
    REPORT_PROFILES,
    ReportPreferences,
)
from tests.reporting.test_insights_rep04 import make_report


def patch(values):
    return PreferencePatch.from_dict(values)


def test_preference_priority_is_deterministic_and_reports_sources():
    system = patch({"language": "fi", "money_precision": 1})
    organization = patch({"language": "en", "money_precision": 2})
    user = patch({"language": "sv"})
    resolver = PreferenceResolver()
    first = resolver.resolve(system=system, organization=organization, user=user)
    second = resolver.resolve(system=system, organization=organization, user=user)
    assert first == second
    assert first.values.language == "sv"
    assert first.values.money_precision == 2
    sources = dict(first.sources)
    assert sources["language"] == "user"
    assert sources["money_precision"] == "organization"
    assert patch({"language": "en", "money_precision": 2}) == organization


def test_explicit_empty_selection_replaces_instead_of_merging():
    system = patch({"active_rules": ("SERVICE_VALUE_GROWTH", "DISTANCE_INCREASE")})
    organization = patch({"active_rules": ("DISTANCE_INCREASE",)})
    user = patch({"active_rules": ()})
    resolved = PreferenceResolver().resolve(system=system, organization=organization, user=user)
    assert resolved.values.active_rules == ()
    assert dict(resolved.sources)["active_rules"] == "user"
    assert PreferenceResolver().resolve(system=system, organization=organization,
                                        user=patch({})).values.active_rules == ("DISTANCE_INCREASE",)


def test_preferences_are_immutable():
    preferences = ReportPreferences()
    with pytest.raises(FrozenInstanceError):
        preferences.language = "en"


@pytest.mark.parametrize("name,value", (
    ("timezone", "Europe/Helsinki"),
    ("language", "en"),
    ("detail_level", "detailed"),
    ("history_length", 12),
    ("moving_average_window", 4),
    ("trend_periods", 6),
    ("show_forecast", True),
    ("show_statistics", False),
    ("insight_metrics", ("service_value",)),
    ("max_insights", 10),
    ("minimum_severity", "warning"),
    ("show_goal_insights", False),
    ("money_precision", 3),
    ("metric_precision", 4),
    ("show_percentages", False),
    ("show_comparisons", False),
    ("show_trends", False),
    ("show_quality_details", False),
))
def test_supported_preference_values_survive_resolution(name, value):
    result = PreferenceResolver().resolve(user=patch({name: value}))
    assert getattr(result.values, name) == value


@pytest.mark.parametrize("name", (
    "daily_overview", "weekly_overview", "monthly_business_review", "financial_overview",
    "workload_overview", "mileage_overview", "data_quality_overview", "custom_report",
))
def test_all_builtin_profiles_resolve(name):
    assert name in REPORT_PROFILES
    result = PreferenceResolver().resolve(profile=name)
    assert isinstance(result.values, ReportPreferences)
    assert result.values.timezone == "Europe/Helsinki"


@pytest.mark.parametrize("name,field,expected", (
    ("daily_overview", "default_period", "day"),
    ("weekly_overview", "default_period", "week"),
    ("monthly_business_review", "default_period", "month"),
    ("financial_overview", "selected_metrics", ("service_value", "company_expenses", "customer_expenses", "total_expenses")),
    ("workload_overview", "selected_metrics", ("completed_visit_count", "planned_visit_count", "completed_minutes", "planned_minutes")),
    ("mileage_overview", "selected_metrics", ("distance_km", "distance_per_visit")),
    ("data_quality_overview", "report_sections", ("quality",)),
))
def test_builtin_profiles_select_expected_report_content(name, field, expected):
    preferences = PreferenceResolver().resolve(profile=name).values
    assert getattr(preferences, field) == expected


@pytest.mark.parametrize("values", (
    {"organization_id": 1},
    {"schema_version": 2},
    {"actor_user_id": 1},
    {"authorization": "admin"},
    {"privacy_policy": "allow_all"},
    {"unknown_setting": True},
    {"timezone": "UTC"},
    {"selected_metrics": ("nonexistent_metric",)},
    {"active_rules": ("NONEXISTENT_RULE",)},
    {"history_length": -1},
    {"history_length": 9999},
    {"moving_average_window": 0},
    {"trend_periods": 2},
    {"max_insights": 101},
    {"max_insights": True},
    {"minimum_severity": "critical"},
    {"money_precision": -1},
    {"show_statistics": "yes"},
))
def test_invalid_or_privileged_settings_are_rejected(values):
    with pytest.raises((ValueError, TypeError)):
        PreferenceResolver().resolve(user=patch(values))


def test_missing_profile_is_rejected():
    with pytest.raises((ValueError, KeyError)):
        PreferenceResolver().resolve(profile="nonexistent_profile")


def test_incompatible_default_period_and_comparison_are_rejected():
    settings = patch({"default_period": "day", "default_comparison": "previous_12_weeks"})
    with pytest.raises(ValueError):
        PreferenceResolver().resolve(user=settings)


def test_invalid_cross_layer_forecast_settings_are_rejected():
    organization = patch({"trend_periods": 3})
    user = patch({"show_forecast": True})
    with pytest.raises(ValueError):
        PreferenceResolver().resolve(organization=organization, user=user)


def test_patch_detaches_mutable_input():
    selected = ["service_value"]
    original = {"selected_metrics": selected}
    saved = patch(original)
    selected.append("distance_km")
    original["selected_metrics"] = ["company_expenses"]
    resolved = PreferenceResolver().resolve(user=saved)
    assert resolved.values.selected_metrics == ("service_value",)


def test_valid_goals_and_rule_thresholds_are_preserved():
    now = datetime(2026, 6, 15, 12, tzinfo=timezone.utc)
    period = make_period("month", now)
    goal = GoalDefinition("target", "service_value", period, Decimal("100.00"), "minimum", "EUR")
    thresholds = {"SERVICE_VALUE_GROWTH": Decimal("17.5")}
    preferences = patch({"goals": (goal,), "rule_thresholds": thresholds})
    thresholds["SERVICE_VALUE_GROWTH"] = Decimal("100")
    result = PreferenceResolver().resolve(user=preferences)
    assert result.values.goals == (goal,)
    assert dict(result.values.rule_thresholds)["SERVICE_VALUE_GROWTH"] == Decimal("17.5")


def test_noncanonical_monthly_goal_period_is_rejected():
    invalid_period = ReportPeriod(date(2026, 5, 1), date(2026, 5, 30), False, "month")
    goal = GoalDefinition("target", "service_value", invalid_period, Decimal("100"), "minimum", "EUR")
    with pytest.raises(ValueError):
        patch({"goals": (goal,)})


@pytest.mark.parametrize("threshold", (Decimal("NaN"), Decimal("Infinity"), Decimal("-1")))
def test_nonfinite_or_negative_rule_threshold_is_rejected(threshold):
    with pytest.raises(ValueError):
        patch({"rule_thresholds": {"SERVICE_VALUE_GROWTH": threshold}})


def authorize(actor_id):
    if actor_id != 1:
        raise PermissionError("denied")
    return True


def test_memory_store_versions_reset_and_authorization():
    store = MemoryPreferenceStore(authorize)
    empty, version = store.load(1)
    assert empty == patch({})
    chosen = patch({"language": "en"})
    saved, next_version = store.save(1, chosen, version)
    assert saved == chosen
    assert next_version > version
    assert store.load(1) == (chosen, next_version)
    with pytest.raises(ValueError):
        store.save(1, patch({"language": "sv"}), version)
    assert store.load(1) == (chosen, next_version)
    with pytest.raises(PermissionError):
        store.load(2)
    with pytest.raises(PermissionError):
        store.save(2, chosen, next_version)
    with pytest.raises(PermissionError):
        store.reset(2, next_version)
    reset, final_version = store.reset(1, next_version)
    assert reset == patch({})
    assert final_version > next_version
    assert store.load(1) == (reset, final_version)


def test_memory_store_authorization_error_fails_closed_without_exposing_message():
    def broken_authorization(actor_id):
        raise RuntimeError("sensitive authorization detail")

    store = MemoryPreferenceStore(broken_authorization)
    with pytest.raises(PermissionError) as failure:
        store.load(1)
    assert "sensitive authorization detail" not in str(failure.value)


def test_presentation_preferences_do_not_change_decimal_calculation_or_quality():
    now = datetime(2026, 6, 15, 12, tzinfo=timezone.utc)
    report = make_report(now.date() - timedelta(days=1), value="123.45")
    source = Mock()
    source.load.return_value = report
    settings = patch({"selected_metrics": ("service_value",), "money_precision": 0,
                      "show_quality_details": False, "show_comparisons": False,
                      "show_trends": False, "show_statistics": False,
                      "active_rules": (), "goals": ()})
    resolved = PreferenceResolver().resolve(user=settings)
    result = ReportEngine(source).generate_preferred(ReportRequest(1, report.period),
                                                     resolved, now)
    assert dict(result.metrics)["service_value"].value == Decimal("123.45")
    assert dict(result.quality)["service_value"].quality_status == report.metrics["service_value"].quality_status
    assert report.metrics["service_value"].value == Decimal("123.45")


def test_disabled_history_features_do_not_query_historical_periods():
    now = datetime(2026, 6, 15, 12, tzinfo=timezone.utc)
    report = make_report(now.date() - timedelta(days=1))
    previous = make_report(now.date() - timedelta(days=2))
    source = Mock()
    source.load.return_value = report
    settings = patch({"selected_metrics": ("completed_visit_count",),
                      "show_comparisons": False, "show_trends": False,
                      "show_statistics": False, "show_forecast": False,
                      "active_rules": (), "goals": ()})
    resolved = PreferenceResolver().resolve(user=settings)
    ReportEngine(source).generate_preferred(ReportRequest(1, report.period), resolved, now,
                                           history_periods=(previous.period,))
    source.load.assert_called_once()
    source.load_many.assert_not_called()


def test_unselected_insight_metrics_do_not_trigger_history_queries():
    now = datetime(2026, 6, 15, 12, tzinfo=timezone.utc)
    report = make_report(now.date() - timedelta(days=1))
    previous = make_report(now.date() - timedelta(days=2))
    source = Mock()
    source.load.return_value = report
    settings = patch({"selected_metrics": ("completed_visit_count",),
                      "insight_metrics": (), "show_comparisons": False,
                      "show_trends": False, "show_statistics": False,
                      "show_forecast": False, "active_rules": ("SERVICE_VALUE_GROWTH",),
                      "goals": ()})
    resolved = PreferenceResolver().resolve(user=settings)
    result = ReportEngine(source).generate_preferred(ReportRequest(1, report.period),
                                                     resolved, now, history_periods=(previous.period,))
    assert result.insights == ()
    source.load.assert_called_once()
    source.load_many.assert_not_called()


def test_profile_default_period_uses_helsinki_local_date():
    now = datetime(2026, 6, 15, 21, 30, tzinfo=timezone.utc)
    profile = PreferenceResolver().resolve(profile="daily_overview")
    request = ReportEngine(Mock()).make_preferred_request(1, profile, now)
    assert request.actor_user_id == 1
    assert request.period.kind == "day"
    assert request.period.start_date.isoformat() == "2026-06-16"
    assert request.period.end_date == request.period.start_date


def test_enabled_previous_comparison_loads_one_snapshot_and_uses_decimal_values():
    now = datetime(2026, 6, 15, 12, tzinfo=timezone.utc)
    current = make_report(now.date() - timedelta(days=1), value="115")
    previous = make_report(now.date() - timedelta(days=2), value="100")
    source = Mock()
    source.load_many.return_value = (current, previous)
    settings = patch({"selected_metrics": ("service_value",), "show_comparisons": True,
                      "comparison_types": ("previous",), "show_trends": False,
                      "show_statistics": False, "show_forecast": False,
                      "active_rules": (), "goals": ()})
    resolved = PreferenceResolver().resolve(user=settings)
    result = ReportEngine(source).generate_preferred(ReportRequest(1, current.period), resolved, now)
    source.load_many.assert_called_once()
    source.load.assert_not_called()
    assert len(result.comparisons) == 1
    assert result.comparisons[0].absolute_change == Decimal("15")
    assert result.comparisons[0].percentage_change == Decimal("15")


def test_default_comparison_is_first_without_losing_other_selected_comparisons():
    now = datetime(2026, 6, 15, 12, tzinfo=timezone.utc)
    current = make_report(now.date() - timedelta(days=1), value="115")
    previous = make_report(now.date() - timedelta(days=2), value="100")
    weekday = make_report(now.date() - timedelta(days=8), value="90")
    source = Mock()
    source.load_many.return_value = (current, weekday, previous)
    settings = patch({"default_period": "day", "default_comparison": "same_weekday_previous_week",
                      "comparison_types": ("previous", "same_weekday_previous_week"),
                      "selected_metrics": ("service_value",), "show_comparisons": True,
                      "show_trends": False, "show_statistics": False,
                      "active_rules": (), "goals": ()})
    resolved = PreferenceResolver().resolve(user=settings)
    result = ReportEngine(source).generate_preferred(ReportRequest(1, current.period), resolved, now)
    assert len(result.comparisons) == 2
    assert result.comparisons[0].comparison_type == "same_weekday_previous_week"
    assert result.comparisons[1].comparison_type == "previous"
    assert result.comparisons[0].baseline_value == Decimal("90")
    assert result.comparisons[1].baseline_value == Decimal("100")


@pytest.mark.parametrize("threshold,expected", ((Decimal("15"), True), (Decimal("16"), False)))
def test_hidden_insight_dependency_and_custom_threshold_are_applied(threshold, expected):
    now = datetime(2026, 6, 15, 12, tzinfo=timezone.utc)
    current = make_report(now.date() - timedelta(days=1), value="115")
    previous = make_report(now.date() - timedelta(days=2), value="100")
    source = Mock()
    source.load_many.return_value = (current, previous)
    settings = patch({"selected_metrics": ("completed_visit_count",),
                      "insight_metrics": ("service_value",), "show_comparisons": False,
                      "show_trends": False, "show_statistics": False,
                      "show_forecast": False, "active_rules": ("SERVICE_VALUE_GROWTH",),
                      "rule_thresholds": {"SERVICE_VALUE_GROWTH": threshold}})
    resolved = PreferenceResolver().resolve(user=settings)
    result = ReportEngine(source).generate_preferred(ReportRequest(1, current.period),
                                                     resolved, now, history_periods=(previous.period,))
    assert tuple(dict(result.metrics)) == ("completed_visit_count",)
    assert bool(result.insights) is expected
    if expected:
        assert result.insights[0].rule_id == "SERVICE_VALUE_GROWTH"


def test_hidden_comparison_section_avoids_comparison_queries():
    now = datetime(2026, 6, 15, 12, tzinfo=timezone.utc)
    report = make_report(now.date() - timedelta(days=1))
    previous = make_report(now.date() - timedelta(days=2))
    source = Mock()
    source.load.return_value = report
    settings = patch({"selected_metrics": ("service_value",), "report_sections": ("metrics", "quality"),
                      "comparison_types": ("previous",), "show_comparisons": True,
                      "show_trends": False, "show_statistics": False,
                      "show_forecast": False, "active_rules": (), "goals": ()})
    resolved = PreferenceResolver().resolve(user=settings)
    result = ReportEngine(source).generate_preferred(ReportRequest(1, report.period),
                                                     resolved, now, history_periods=(previous.period,))
    assert result.comparisons == ()
    source.load.assert_called_once()
    source.load_many.assert_not_called()


def test_selected_metric_order_is_explicit_and_never_changes_values():
    now = datetime(2026, 6, 15, 12, tzinfo=timezone.utc)
    report = make_report(now.date() - timedelta(days=1), count=10, value="123.45")
    source = Mock()
    source.load.return_value = report
    settings = patch({"selected_metrics": ("completed_visit_count", "service_value"),
                      "metric_order": ("service_value", "completed_visit_count"),
                      "language": "en", "show_comparisons": False,
                      "show_trends": False, "show_statistics": False,
                      "active_rules": (), "goals": ()})
    result = ReportEngine(source).generate_preferred(ReportRequest(1, report.period),
                                                     PreferenceResolver().resolve(user=settings), now)
    assert result.metrics[0][0] == "service_value"
    assert result.metrics[0][1].value == Decimal("123.45")
    assert result.metrics[1][0] == "completed_visit_count"
    assert result.metrics[1][1].value == 10


def test_empty_metric_selection_stays_empty_even_when_statistics_are_enabled():
    now = datetime(2026, 6, 15, 12, tzinfo=timezone.utc)
    report = make_report(now.date() - timedelta(days=1))
    previous = make_report(now.date() - timedelta(days=2))
    source = Mock()
    source.load.return_value = report
    settings = patch({"selected_metrics": (), "insight_metrics": (), "show_comparisons": False,
                      "show_trends": True, "show_statistics": True,
                      "show_forecast": False, "active_rules": (), "goals": ()})
    resolved = PreferenceResolver().resolve(user=settings)
    result = ReportEngine(source).generate_preferred(ReportRequest(1, report.period),
                                                     resolved, now, history_periods=(previous.period,))
    assert result.metrics == ()
    assert result.analyses == ()
    source.load.assert_called_once()
    source.load_many.assert_not_called()


@pytest.mark.parametrize("show_statistics,show_trends,show_forecast", (
    (False, True, True),
    (True, False, False),
))
def test_statistics_trends_and_forecasts_respect_display_preferences(show_statistics,
                                                                      show_trends,
                                                                      show_forecast):
    now = datetime(2026, 6, 15, 12, tzinfo=timezone.utc)
    reports = []
    for offset in range(6):
        reports.append(make_report(now.date() - timedelta(days=6 - offset),
                                   value=str(10 + offset)))
    current = reports[-1]
    history = tuple(reports[:-1])
    response = [current]
    history_periods = []
    for report in history:
        response.append(report)
        history_periods.append(report.period)
    source = Mock()
    source.load_many.return_value = tuple(response)
    settings = patch({"selected_metrics": ("service_value",), "report_sections": ("metrics", "trends", "quality"),
                      "show_comparisons": False, "show_statistics": show_statistics,
                      "show_trends": show_trends, "show_forecast": show_forecast,
                      "trend_periods": 6, "active_rules": (), "goals": ()})
    resolved = PreferenceResolver().resolve(user=settings)
    result = ReportEngine(source).generate_preferred(ReportRequest(1, current.period), resolved, now,
                                                     history_periods=tuple(history_periods))
    assert len(result.analyses) == 1
    analysis = result.analyses[0]
    if show_statistics:
        assert analysis.mean == Decimal("12.5")
        assert analysis.median == Decimal("12.5")
    else:
        assert analysis.mean is None
        assert analysis.median is None
    if show_trends:
        assert analysis.trend_direction == "increasing"
        assert analysis.slope == Decimal("1")
    else:
        assert analysis.trend_direction == "unknown"
        assert analysis.slope is None
    if show_forecast:
        assert analysis.forecast == (Decimal("16"),)
    else:
        assert analysis.forecast == ()


@pytest.mark.parametrize("show_goal_insights", (False, True))
def test_goals_use_existing_engine_with_independent_goal_insight_visibility(show_goal_insights):
    now = datetime(2026, 6, 15, 12, tzinfo=timezone.utc)
    period = make_period("month", now)
    report = replace(make_report(period.start_date, count=10), period=period)
    goal = GoalDefinition("target", "completed_visit_count", period,
                          Decimal("5"), "minimum", "visits")
    source = Mock()
    source.load.return_value = report
    settings = patch({"selected_metrics": ("service_value",), "insight_metrics": ("completed_visit_count",),
                      "report_sections": ("insights", "goals", "quality"),
                      "show_comparisons": False, "show_trends": False,
                      "show_statistics": False, "active_rules": ("GOAL_REACHED",),
                      "show_goal_insights": show_goal_insights, "goals": (goal,)})
    resolved = PreferenceResolver().resolve(user=settings)
    result = ReportEngine(source).generate_preferred(ReportRequest(1, period), resolved, now)
    assert len(result.goals) == 1
    assert result.goals[0].goal_id == "target"
    assert result.goals[0].goal_status == "achieved"
    assert bool(result.insights) is show_goal_insights
    if show_goal_insights:
        assert result.insights[0].rule_id == "GOAL_REACHED"
