"""Built-in insight rule definitions and safe default thresholds."""

from dataclasses import dataclass
from decimal import Decimal
from types import MappingProxyType


@dataclass(frozen=True)
class InsightRule:
    rule_id: str
    version: str
    metrics: tuple[str, ...]
    periods: tuple[str, ...]
    minimum_history: int
    quality: str
    threshold: Decimal | None
    minimum_threshold: Decimal | None
    maximum_threshold: Decimal | None
    enabled: bool
    insight_type: str
    severity: str
    privacy_classification: str
    evaluator: str


PERIODS = ("day", "week", "month", "quarter", "year", "custom",
           "rolling_7", "rolling_30", "rolling_90")


def _rule(identifier, metrics, history, threshold, kind, severity, evaluator,
          upper=Decimal("10000"), quality="complete"):
    lower = None
    if threshold is not None:
        lower = Decimal("0.000001")
    return InsightRule(identifier, "1", metrics, PERIODS, history, quality, threshold,
                       lower, upper, True, kind, severity, "deny_by_default", evaluator)


_RULES = (
    _rule("SERVICE_VALUE_GROWTH", ("service_value",), 1, Decimal(15), "change", "notice", "increase"),
    _rule("SERVICE_VALUE_DECLINE", ("service_value",), 1, Decimal(15), "change", "notice", "decrease"),
    _rule("EXPENSE_INCREASE", ("company_expenses",), 1, Decimal(20), "change", "notice", "increase"),
    _rule("DISTANCE_INCREASE", ("distance_km",), 1, Decimal(20), "change", "notice", "increase"),
    _rule("VISIT_COUNT_CHANGE", ("completed_visit_count",), 1, Decimal(15), "change", "notice", "absolute"),
    _rule("CANCELLATION_INCREASE", ("visit_cancellation_rate",), 1, Decimal(5), "change", "notice", "points", Decimal(100)),
    _rule("EFFICIENCY_CHANGE", ("value_per_visit_hour", "distance_per_visit"), 1, Decimal(15), "change", "notice", "absolute"),
    _rule("POSITIVE_TREND", (), 2, None, "trend", "info", "increasing"),
    _rule("NEGATIVE_TREND", (), 2, None, "trend", "info", "decreasing"),
    _rule("UNUSUAL_ACTIVITY", (), 8, Decimal(3), "anomaly", "notice", "anomaly"),
    _rule("MISSING_VISIT_DATA", ("service_value", "completed_minutes", "distance_km"), 0, None, "quality", "notice", "missing", quality="observed_missing"),
    _rule("INSUFFICIENT_DATA", (), 0, None, "quality", "info", "insufficient", quality="incomplete"),
    _rule("GOAL_REACHED", (), 0, None, "goal", "info", "goal_reached"),
    _rule("GOAL_EXCEEDED", (), 0, None, "goal", "warning", "goal_exceeded"),
    _rule("GOAL_APPROACHING_LIMIT", (), 0, Decimal(80), "goal", "notice", "goal_approaching", Decimal(100)),
    _rule("GOAL_BEHIND_PACE", (), 0, Decimal(100), "goal", "notice", "goal_pace", Decimal(100)),
    _rule("GOAL_NOT_REACHED", (), 0, None, "goal", "notice", "goal_not_reached"),
)

_registry = {}
for _item in _RULES:
    if _item.rule_id in _registry:
        raise ValueError("Duplicate insight rule")
    _registry[_item.rule_id] = _item
RULE_REGISTRY = MappingProxyType(_registry)
