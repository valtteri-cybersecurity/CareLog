"""Deterministic insights over already authorized report aggregates."""

from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal

from carelog.reporting.comparisons import ComparisonObservation, compare_observations
from carelog.reporting.goals import GoalDefinition, MAX_GOALS, evaluate_goal
from carelog.reporting.metrics import METRIC_REGISTRY
from carelog.reporting.models import ReportResult
from carelog.reporting.periods import HELSINKI, make_period
from carelog.reporting.rules import RULE_REGISTRY
from carelog.reporting.statistics import analyze_observations, median, median_absolute_deviation, population_standard_deviation


MAX_HISTORY = 30
MAX_INSIGHTS = 100
SEVERITY = {"info": 0, "notice": 1, "warning": 2}


@dataclass(frozen=True)
class InsightConfig:
    enabled_rules: tuple[str, ...] | None = None
    thresholds: dict | None = None
    metric_ids: tuple[str, ...] | None = None
    max_insights: int = MAX_INSIGHTS
    minimum_severity: str = "info"

    def __post_init__(self):
        if self.enabled_rules is not None:
            if type(self.enabled_rules) is not tuple or len(self.enabled_rules) > len(RULE_REGISTRY):
                raise ValueError("Invalid enabled rules")
            for name in self.enabled_rules:
                if type(name) is not str or name not in RULE_REGISTRY:
                    raise ValueError("Unknown insight rule")
        if self.thresholds is not None:
            if type(self.thresholds) is not dict or len(self.thresholds) > len(RULE_REGISTRY):
                raise ValueError("Invalid insight thresholds")
            for name, threshold in self.thresholds.items():
                if type(name) is not str or name not in RULE_REGISTRY:
                    raise ValueError("Unknown insight rule")
                rule = RULE_REGISTRY[name]
                if (rule.threshold is None or type(threshold) is not Decimal or not threshold.is_finite()
                        or threshold < rule.minimum_threshold or threshold > rule.maximum_threshold):
                    raise ValueError("Invalid insight threshold")
        if self.metric_ids is not None:
            if type(self.metric_ids) is not tuple or len(self.metric_ids) > len(METRIC_REGISTRY):
                raise ValueError("Invalid insight metrics")
            for name in self.metric_ids:
                if type(name) is not str or name not in METRIC_REGISTRY:
                    raise ValueError("Unknown insight metric")
        if type(self.max_insights) is not int or not 1 <= self.max_insights <= MAX_INSIGHTS:
            raise ValueError("Invalid insight limit")
        if type(self.minimum_severity) is not str or self.minimum_severity not in SEVERITY:
            raise ValueError("Invalid minimum severity")


@dataclass(frozen=True)
class InsightResult:
    insight_id: str
    rule_id: str
    rule_version: str
    metric_ids: tuple[str, ...]
    insight_type: str
    severity: str
    period: object
    current_value: Decimal | None
    baseline_value: Decimal | None
    absolute_change: Decimal | None
    percentage_change: Decimal | None
    percentage_point_change: Decimal | None
    threshold: Decimal | None
    evidence: dict
    data_quality: str
    message_key: str
    message_parameters: dict
    privacy_classification: str


def _result(rule, report, metric_id, threshold, evidence, current=None, baseline=None,
            absolute=None, percentage=None, points=None, quality="complete", suffix=""):
    metrics = ()
    privacy = rule.privacy_classification
    if type(metric_id) is tuple:
        metrics = metric_id
    elif metric_id is not None:
        metrics = (metric_id,)
        privacy = METRIC_REGISTRY[metric_id].privacy_classification
    identifier = rule.rule_id + ":" + str(metric_id) + ":" + suffix
    return InsightResult(identifier, rule.rule_id, rule.version, metrics, rule.insight_type,
                         rule.severity, report.period, current, baseline, absolute, percentage,
                         points, threshold, evidence, quality, "insight." + rule.rule_id.lower(),
                         {"current_value": current, "baseline_value": baseline, "threshold": threshold}, privacy)


def _observation(report, metric_id):
    version = "unknown"
    if report.metric_versions is not None:
        version = report.metric_versions[metric_id]
    return ComparisonObservation(metric_id, version, report.period,
                                 report.metrics[metric_id], report.coverage_known)


def _comparison(report, history, metric_id):
    if not history:
        return None
    current_period = report.period
    previous_period = history[-1].period
    if current_period.status != "completed" or previous_period.status != "completed":
        return None
    if current_period.kind != previous_period.kind:
        return None
    if (current_period.start_date - previous_period.end_date).days != 1:
        return None
    if current_period.kind not in ("month", "quarter", "year"):
        if (current_period.end_date - current_period.start_date) != (previous_period.end_date - previous_period.start_date):
            return None
    return compare_observations(_observation(report, metric_id),
                                (_observation(history[-1], metric_id),), "previous", 1, True)


def _series(report, history, metric_id):
    observations = []
    for item in history:
        observations.append(_observation(item, metric_id))
    observations.append(_observation(report, metric_id))
    return observations


def _sort_key(result):
    return (-SEVERITY[result.severity], result.rule_id, result.insight_id)


def _validate_period(period, now):
    anchor = period.start_date
    if period.kind in ("rolling_7", "rolling_30", "rolling_90"):
        anchor = period.end_date
    expected = make_period(period.kind, now, anchor=anchor,
                           start_date=period.start_date, end_date=period.end_date)
    if expected != period:
        raise ValueError("Invalid insight report period")


def generate_insights(report, history=(), goals=(), config=None, now=None):
    if type(report) is not ReportResult or report.metrics is None:
        raise ValueError("Report metrics are required")
    report.validate()
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ValueError("Current time must be timezone aware")
    _validate_period(report.period, now)
    if not isinstance(history, (tuple, list)) or len(history) > MAX_HISTORY:
        raise ValueError("Invalid history")
    if not isinstance(goals, (tuple, list)) or len(goals) > MAX_GOALS:
        raise ValueError("Invalid goals")
    if config is None:
        config = InsightConfig()
    if type(config) is not InsightConfig:
        raise ValueError("Invalid insight configuration")
    config.__post_init__()
    previous_end = None
    for item in history:
        if type(item) is not ReportResult or item.metrics is None:
            raise ValueError("Invalid history report")
        item.validate()
        _validate_period(item.period, now)
        if item.period.end_date >= report.period.start_date:
            raise ValueError("History must precede the report")
        if previous_end is not None and item.period.start_date <= previous_end:
            raise ValueError("History must be ordered and non-overlapping")
        previous_end = item.period.end_date
    goal_results = []
    goal_ids = set()
    for goal in goals:
        if type(goal) is not GoalDefinition or goal.goal_id in goal_ids:
            raise ValueError("Invalid or duplicate goal")
        goal_ids.add(goal.goal_id)
        goal_results.append(evaluate_goal(goal, report, now))
    selected_metrics = config.metric_ids
    if selected_metrics is None:
        selected_metrics = tuple(METRIC_REGISTRY)
    results = []
    seen = set()
    for rule in RULE_REGISTRY.values():
        if config.enabled_rules is not None and rule.rule_id not in config.enabled_rules:
            continue
        if config.enabled_rules is None and not rule.enabled:
            continue
        if SEVERITY[rule.severity] < SEVERITY[config.minimum_severity]:
            continue
        threshold = rule.threshold
        if config.thresholds is not None and rule.rule_id in config.thresholds:
            threshold = config.thresholds[rule.rule_id]
        generated = _evaluate_rule(rule, threshold, report, history, goal_results, selected_metrics, now)
        for result in generated:
            if result.insight_id not in seen:
                results.append(result)
                seen.add(result.insight_id)
    results.sort(key=_sort_key)
    return tuple(results[:config.max_insights])


def _evaluate_rule(rule, threshold, report, history, goals, metrics, now):
    output = []
    if rule.evaluator in ("increase", "decrease", "absolute", "points"):
        for metric_id in rule.metrics:
            if metric_id not in metrics or not history:
                continue
            comparison = _comparison(report, history, metric_id)
            if comparison is None or comparison.comparison_status != "complete":
                continue
            change = comparison.percentage_change
            if rule.evaluator == "points":
                change = comparison.percentage_point_change
            if change is None:
                continue
            triggered = False
            if rule.evaluator in ("increase", "points") and change >= threshold:
                triggered = True
            elif rule.evaluator == "decrease" and change <= -threshold:
                triggered = True
            elif rule.evaluator == "absolute" and abs(change) >= threshold:
                triggered = True
            if triggered:
                evidence = {"sample_count": comparison.sample_count, "comparison_type": comparison.comparison_type}
                output.append(_result(rule, report, metric_id, threshold, evidence,
                                      comparison.current_value, comparison.baseline_value,
                                      comparison.absolute_change, comparison.percentage_change,
                                      comparison.percentage_point_change))
    elif rule.evaluator in ("increasing", "decreasing", "anomaly"):
        if len(history) < rule.minimum_history:
            return output
        for metric_id in metrics:
            observations = _series(report, history, metric_id)
            if rule.evaluator in ("increasing", "decreasing"):
                observations = observations[-3:]
            analysis = analyze_observations(observations)
            if analysis.data_quality != "complete":
                continue
            if rule.evaluator in ("increasing", "decreasing"):
                direction = rule.evaluator
                if analysis.trend_direction != direction:
                    continue
                monotonic = True
                previous = None
                previous_period = None
                for observation in observations:
                    value = Decimal(observation.metric.value)
                    if previous_period is not None:
                        if (observation.period.start_date - previous_period.end_date).days != 1:
                            monotonic = False
                    previous_period = observation.period
                    if previous is not None:
                        if direction == "increasing" and value <= previous:
                            monotonic = False
                        if direction == "decreasing" and value >= previous:
                            monotonic = False
                    previous = value
                if monotonic:
                    output.append(_result(rule, report, metric_id, None,
                                          {"sample_count": analysis.sample_count, "slope": analysis.slope},
                                          Decimal(observations[-1].metric.value)))
            else:
                values = []
                for observation in observations[:-1]:
                    values.append(Decimal(observation.metric.value))
                center = median(values)
                deviation = abs(Decimal(observations[-1].metric.value) - center)
                scale = median_absolute_deviation(values)
                method = "mad"
                if scale == 0:
                    scale = population_standard_deviation(values)
                    method = "population_standard_deviation"
                triggered = False
                if scale == 0:
                    method = "zero_variation"
                    triggered = deviation > 0
                elif deviation >= threshold * scale:
                    triggered = True
                if triggered:
                    evidence = {"method": method, "reference": center, "sample_count": len(values),
                                "deviation": deviation, "scale": scale}
                    output.append(_result(rule, report, metric_id, threshold, evidence,
                                          Decimal(observations[-1].metric.value), center,
                                          Decimal(observations[-1].metric.value) - center))
    elif rule.evaluator == "missing":
        counts = {}
        affected = []
        if "completed_minutes" in metrics:
            counts["duration"] = report.completed_visits_without_duration
            if report.completed_visits_without_duration:
                affected.append("completed_minutes")
        if "service_value" in metrics:
            counts["value"] = report.completed_visits_without_value
            if report.completed_visits_without_value:
                affected.append("service_value")
        if "distance_km" in metrics:
            counts["distance"] = report.completed_visits_without_distance
            if report.completed_visits_without_distance:
                affected.append("distance_km")
        if report.completed_visit_count and any(counts.values()):
            output.append(_result(rule, report, tuple(affected), None, counts, quality="partial"))
    elif rule.evaluator == "insufficient":
        quality = None
        if not history:
            quality = "insufficient_history"
        elif (report.period.status != "completed" or history[-1].period.kind != report.period.kind
              or (report.period.start_date - history[-1].period.end_date).days != 1):
            quality = "incomplete_data"
        elif report.period.kind not in ("month", "quarter", "year"):
            if (report.period.end_date - report.period.start_date) != (history[-1].period.end_date - history[-1].period.start_date):
                quality = "incomplete_data"
        if not report.coverage_known:
            quality = "incomplete_data"
        for item in history:
            if not item.coverage_known:
                quality = "incomplete_data"
                break
            for metric_id in metrics:
                if item.metrics[metric_id].quality_status in ("partial", "unavailable"):
                    quality = "incomplete_data"
                    break
                if (item.metric_versions is None
                        or item.metric_versions[metric_id] != METRIC_REGISTRY[metric_id].calculation_version):
                    quality = "incompatible_metrics"
                    break
        for metric_id in metrics:
            if report.metrics[metric_id].quality_status in ("partial", "unavailable"):
                quality = "incomplete_data"
                break
            if (report.metric_versions is None
                    or report.metric_versions[metric_id] != METRIC_REGISTRY[metric_id].calculation_version):
                quality = "incompatible_metrics"
                break
        if quality is not None:
            output.append(_result(rule, report, None, None, {"history_count": len(history)},
                                  quality=quality))
    elif rule.evaluator in ("goal_reached", "goal_exceeded", "goal_approaching",
                            "goal_pace", "goal_not_reached"):
        _goal_rules(output, rule, threshold, report, goals, metrics, now)
    else:
        raise ValueError("Unknown insight rule evaluator")
    return output


def _goal_rules(output, rule, threshold, report, goals, metrics, now):
    for goal in goals:
        if goal.metric_id not in metrics or goal.goal_status == "unavailable":
            continue
        triggered = False
        evidence = {"goal_id": goal.goal_id}
        if rule.evaluator == "goal_reached":
            triggered = goal.goal_direction == "minimum" and goal.goal_status == "achieved"
        elif rule.evaluator == "goal_exceeded":
            triggered = goal.goal_direction == "maximum" and goal.goal_status == "exceeded"
        elif rule.evaluator == "goal_approaching":
            triggered = (goal.goal_direction == "maximum" and goal.goal_status != "exceeded"
                         and goal.progress_percent is not None and goal.progress_percent >= threshold)
        elif rule.evaluator == "goal_not_reached":
            triggered = goal.goal_status == "ended_not_reached"
        elif rule.evaluator == "goal_pace":
            definition = METRIC_REGISTRY[goal.metric_id]
            if (goal.goal_direction == "minimum" and goal.goal_status == "active"
                    and definition.aggregation == "sum" and goal.period.status == "incomplete"):
                today = now.astimezone(HELSINKI).date()
                elapsed = (today - goal.period.start_date).days + 1
                total = (goal.period.end_date - goal.period.start_date).days + 1
                expected = goal.target_value * Decimal(elapsed) / Decimal(total)
                triggered = goal.current_value * Decimal(100) < expected * threshold
                evidence.update({"pace_method": "linear_calendar_days", "elapsed_days": elapsed,
                                 "period_days": total, "expected_value": expected})
        if triggered:
            output.append(_result(rule, report, goal.metric_id, threshold, evidence,
                                  goal.current_value, goal.target_value, suffix=goal.goal_id))
