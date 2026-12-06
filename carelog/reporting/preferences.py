"""Immutable reporting preferences and a test-only preference store."""

from dataclasses import dataclass
from threading import Lock
from types import MappingProxyType
from typing import Protocol

from carelog.reporting.metrics import METRIC_REGISTRY
from carelog.reporting.rules import RULE_REGISTRY


@dataclass(frozen=True)
class ReportPreferences:
    schema_version: int = 1
    default_period: str = "month"
    default_comparison: str = "previous"
    timezone: str = "Europe/Helsinki"
    language: str = "fi"
    metric_order: tuple[str, ...] = tuple(METRIC_REGISTRY)
    selected_metrics: tuple[str, ...] = tuple(METRIC_REGISTRY)
    detail_level: str = "standard"
    comparison_types: tuple[str, ...] = ("previous",)
    history_length: int = 12
    moving_average_window: int = 3
    trend_periods: int = 6
    show_forecast: bool = False
    show_statistics: bool = True
    active_rules: tuple[str, ...] = tuple(RULE_REGISTRY)
    rule_thresholds: tuple = ()
    insight_metrics: tuple[str, ...] = tuple(METRIC_REGISTRY)
    max_insights: int = 100
    minimum_severity: str = "info"
    insight_order: str = "severity"
    goals: tuple = ()
    show_goal_insights: bool = True
    report_sections: tuple[str, ...] = ("summary", "metrics", "comparisons", "insights", "goals", "quality")
    money_precision: int = 2
    metric_precision: int = 2
    show_percentages: bool = True
    show_comparisons: bool = True
    show_trends: bool = True
    show_quality_details: bool = True

    def __post_init__(self):
        from carelog.reporting.preference_validation import validate_preferences
        validate_preferences(self)


@dataclass(frozen=True)
class PreferencePatch:
    values: tuple

    @classmethod
    def from_dict(cls, values):
        from carelog.reporting.preference_validation import freeze_patch
        return cls(freeze_patch(values))

    def __post_init__(self):
        from carelog.reporting.preference_validation import validate_patch
        validate_patch(self.values)


@dataclass(frozen=True)
class PreferredReport:
    period: object
    coverage_known: bool
    metrics: tuple
    quality: tuple
    comparisons: tuple
    insights: tuple
    goals: tuple
    analyses: tuple
    preferences: ReportPreferences


class PreferenceStore(Protocol):
    # The implementation must authorize the actor using trusted server context.
    # Organization scope requires separately authenticated tenant context.
    def load(self, actor_id: int) -> tuple[PreferencePatch, int]:
        ...

    def save(self, actor_id: int, patch: PreferencePatch, expected_version: int) -> tuple[PreferencePatch, int]:
        ...

    def reset(self, actor_id: int, expected_version: int) -> tuple[PreferencePatch, int]:
        ...


class MemoryPreferenceStore:
    """Test adapter; not durable or suitable for serverless production."""

    def __init__(self, authorize):
        if not callable(authorize):
            raise ValueError("An authorization function is required")
        self._authorize = authorize
        self._items = {}
        self._lock = Lock()

    def _check(self, actor_id):
        if type(actor_id) is not int or actor_id <= 0:
            raise PermissionError("Preference access denied")
        try:
            allowed = self._authorize(actor_id)
        except Exception:
            raise PermissionError("Preference access denied") from None
        if allowed is not True:
            raise PermissionError("Preference access denied")

    def load(self, actor_id):
        self._check(actor_id)
        with self._lock:
            return self._items.get(actor_id, (PreferencePatch.from_dict({}), 0))

    def save(self, actor_id, patch, expected_version):
        self._check(actor_id)
        if type(patch) is not PreferencePatch or type(expected_version) is not int or expected_version < 0:
            raise ValueError("Invalid preference update")
        with self._lock:
            current = self._items.get(actor_id, (None, 0))
            if current[1] != expected_version:
                raise ValueError("Preference version conflict")
            if actor_id not in self._items and len(self._items) >= 10000:
                raise ValueError("Preference store capacity exceeded")
            result = (patch, expected_version + 1)
            self._items[actor_id] = result
            return result

    def reset(self, actor_id, expected_version):
        return self.save(actor_id, PreferencePatch.from_dict({}), expected_version)


def _profile(**values):
    return PreferencePatch.from_dict(values)


REPORT_PROFILES = MappingProxyType({
    "daily_overview": _profile(default_period="day"),
    "weekly_overview": _profile(default_period="week"),
    "monthly_business_review": _profile(default_period="month"),
    "financial_overview": _profile(selected_metrics=("service_value", "company_expenses", "customer_expenses", "total_expenses")),
    "workload_overview": _profile(selected_metrics=("completed_visit_count", "planned_visit_count", "completed_minutes", "planned_minutes")),
    "mileage_overview": _profile(selected_metrics=("distance_km", "distance_per_visit")),
    "data_quality_overview": _profile(report_sections=("quality",)),
    "custom_report": _profile(),
})
