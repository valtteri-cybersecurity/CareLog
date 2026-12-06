"""Validation for preference values; security policy is never configurable here."""

from dataclasses import fields
from datetime import datetime, timezone
from decimal import Decimal

from carelog.reporting.goals import GoalDefinition, MAX_GOALS
from carelog.reporting.insights import InsightConfig
from carelog.reporting.metrics import METRIC_REGISTRY
from carelog.reporting.periods import make_period
from carelog.reporting.rules import RULE_REGISTRY


PERIODS = ("day", "week", "month", "quarter", "year", "custom", "rolling_7", "rolling_30", "rolling_90")
COMPARISONS = ("previous", "same_weekday_previous_week", "previous_7_days", "previous_30_days",
               "previous_4_weeks", "previous_12_weeks", "previous_month_daily_weekly",
               "previous_3_months", "previous_6_months", "same_month_previous_year")
SECTIONS = ("summary", "metrics", "comparisons", "insights", "goals", "quality", "trends")


def _names():
    from carelog.reporting.preferences import ReportPreferences
    result = set()
    for field in fields(ReportPreferences):
        result.add(field.name)
    return result


def _tuple_values(value, allowed, limit):
    if type(value) is not tuple or len(value) > limit:
        raise ValueError("Invalid preference selection")
    seen = set()
    for item in value:
        if type(item) is not str or item not in allowed or item in seen:
            raise ValueError("Invalid preference selection")
        seen.add(item)


def validate_value(name, value):
    if name == "schema_version":
        if type(value) is not int or value != 1:
            raise ValueError("Unsupported preference version")
    elif name == "default_period":
        if type(value) is not str or value not in PERIODS:
            raise ValueError("Invalid default period")
    elif name == "default_comparison":
        if type(value) is not str or value not in COMPARISONS:
            raise ValueError("Invalid default comparison")
    elif name == "timezone":
        if value != "Europe/Helsinki" or type(value) is not str:
            raise ValueError("Unsupported reporting timezone")
    elif name == "language":
        if type(value) is not str or len(value) < 2 or len(value) > 16:
            raise ValueError("Invalid language")
        parts = value.split("-")
        for part in parts:
            if not part or not part.isascii() or not part.isalnum():
                raise ValueError("Invalid language")
    elif name in ("metric_order", "selected_metrics", "insight_metrics"):
        _tuple_values(value, METRIC_REGISTRY, len(METRIC_REGISTRY))
    elif name == "comparison_types":
        _tuple_values(value, COMPARISONS, len(COMPARISONS))
    elif name == "active_rules":
        _tuple_values(value, RULE_REGISTRY, len(RULE_REGISTRY))
    elif name == "report_sections":
        _tuple_values(value, SECTIONS, len(SECTIONS))
    elif name == "detail_level":
        if type(value) is not str or value not in ("summary", "standard", "detailed"):
            raise ValueError("Invalid detail level")
    elif name in ("history_length", "moving_average_window", "trend_periods"):
        minimum = 1
        if name == "trend_periods":
            minimum = 3
        if type(value) is not int or not minimum <= value <= 30:
            raise ValueError("Invalid historical limit")
    elif name == "max_insights":
        if type(value) is not int or not 1 <= value <= 100:
            raise ValueError("Invalid insight limit")
    elif name in ("money_precision", "metric_precision"):
        if type(value) is not int or not 0 <= value <= 6:
            raise ValueError("Invalid display precision")
    elif name == "minimum_severity":
        if type(value) is not str or value not in ("info", "notice", "warning"):
            raise ValueError("Invalid severity")
    elif name == "insight_order":
        if type(value) is not str or value not in ("severity", "rule_id"):
            raise ValueError("Invalid insight order")
    elif name in ("show_forecast", "show_statistics", "show_goal_insights", "show_percentages",
                  "show_comparisons", "show_trends", "show_quality_details"):
        if type(value) is not bool:
            raise ValueError("Invalid preference flag")
    elif name == "rule_thresholds":
        if type(value) is not tuple or len(value) > len(RULE_REGISTRY):
            raise ValueError("Invalid rule thresholds")
        thresholds = {}
        for item in value:
            if type(item) is not tuple or len(item) != 2:
                raise ValueError("Invalid rule thresholds")
            key, threshold = item
            if type(key) is not str or key in thresholds or type(threshold) is not Decimal:
                raise ValueError("Invalid rule thresholds")
            thresholds[key] = threshold
        InsightConfig(thresholds=thresholds)
    elif name == "goals":
        if type(value) is not tuple or len(value) > MAX_GOALS:
            raise ValueError("Invalid goals")
        identifiers = set()
        for goal in value:
            if type(goal) is not GoalDefinition or goal.goal_id in identifiers:
                raise ValueError("Invalid goals")
            goal.__post_init__()
            canonical = make_period(goal.period.kind, datetime(2000, 1, 1, tzinfo=timezone.utc),
                                    anchor=goal.period.start_date)
            if (canonical.start_date != goal.period.start_date
                    or canonical.end_date != goal.period.end_date):
                raise ValueError("Invalid goal period")
            identifiers.add(goal.goal_id)
    else:
        raise ValueError("Unknown preference")


def validate_preferences(preferences):
    for name in _names():
        validate_value(name, getattr(preferences, name))
    if preferences.show_forecast and preferences.trend_periods < 6:
        raise ValueError("Forecast requires at least six observations")
    if preferences.moving_average_window > preferences.history_length:
        raise ValueError("Moving average exceeds history length")
    compatible = ("previous",)
    if preferences.default_period == "day":
        compatible = ("previous", "same_weekday_previous_week", "previous_7_days", "previous_30_days")
    elif preferences.default_period == "week":
        compatible = ("previous", "previous_4_weeks", "previous_12_weeks", "previous_month_daily_weekly")
    elif preferences.default_period == "month":
        compatible = ("previous", "previous_3_months", "previous_6_months", "same_month_previous_year")
    if preferences.default_comparison not in compatible:
        raise ValueError("Comparison is incompatible with the default period")
    if preferences.comparison_types and preferences.default_comparison not in preferences.comparison_types:
        raise ValueError("Default comparison is not enabled")
    for comparison in preferences.comparison_types:
        if comparison not in compatible:
            raise ValueError("Comparison is incompatible with the default period")
        required = {"previous_7_days": 7, "previous_30_days": 30, "previous_4_weeks": 4,
                    "previous_12_weeks": 12, "previous_3_months": 3, "previous_6_months": 6}
        if comparison in required and required[comparison] > preferences.history_length:
            raise ValueError("Comparison exceeds configured history")


def validate_patch(values):
    if type(values) is not tuple or len(values) > len(_names()):
        raise ValueError("Invalid preference patch")
    names = set()
    for item in values:
        if type(item) is not tuple or len(item) != 2:
            raise ValueError("Invalid preference patch")
        name, value = item
        if type(name) is not str or name not in _names() or name in names:
            raise ValueError("Unknown or duplicate preference")
        names.add(name)
        validate_value(name, value)


def freeze_patch(values):
    if type(values) is not dict:
        raise ValueError("Invalid preference patch")
    result = []
    for name, value in values.items():
        if type(value) is list:
            value = tuple(value)
        if name == "rule_thresholds" and type(value) is dict:
            value = tuple(sorted(value.items()))
        result.append((name, value))
    validate_patch(tuple(result))
    result.sort()
    frozen = tuple(result)
    return frozen
