"""Deterministic replacement-based resolution of preference layers."""

from dataclasses import dataclass, fields, replace
from datetime import datetime, timedelta

from carelog.reporting.comparisons import ComparisonObservation, compare_observations
from carelog.reporting.goals import evaluate_goal
from carelog.reporting.insights import InsightConfig, generate_insights
from carelog.reporting.metrics import METRIC_REGISTRY
from carelog.reporting.models import ReportRequest
from carelog.reporting.periods import comparison_plan, make_period
from carelog.reporting.preferences import PreferencePatch, PreferredReport, REPORT_PROFILES, ReportPreferences
from carelog.reporting.rules import RULE_REGISTRY
from carelog.reporting.statistics import analyze_observations


@dataclass(frozen=True)
class ResolvedPreferences:
    values: ReportPreferences
    sources: tuple[tuple[str, str], ...]


class PreferenceResolver:
    def resolve(self, system=None, organization=None, user=None, profile=None):
        values = ReportPreferences()
        sources = {}
        for field in fields(ReportPreferences):
            sources[field.name] = "system"
        layers = []
        if profile is not None:
            if type(profile) is not str or profile not in REPORT_PROFILES:
                raise ValueError("Unknown report profile")
            layers.append(("profile", REPORT_PROFILES[profile]))
        layers.append(("system", system))
        layers.append(("organization", organization))
        layers.append(("user", user))
        merged = {}
        for field in fields(ReportPreferences):
            merged[field.name] = getattr(values, field.name)
        for source, patch in layers:
            if patch is None:
                continue
            if type(patch) is not PreferencePatch:
                raise ValueError("Invalid preference layer")
            patch.__post_init__()
            for name, value in patch.values:
                merged[name] = value
                sources[name] = source
        values = replace(values, **merged)
        return ResolvedPreferences(values, tuple(sorted(sources.items())))


def _observation(report, metric_id):
    version = "unknown"
    if report.metric_versions is not None:
        version = report.metric_versions[metric_id]
    return ComparisonObservation(metric_id, version, report.period, report.metrics[metric_id],
                                 report.coverage_known)


def _insight_key(insight):
    return insight.rule_id, insight.insight_id


def generate_preferred(engine, request, resolved, now, history_periods=()):
    if type(resolved) is not ResolvedPreferences or type(resolved.values) is not ReportPreferences:
        raise ValueError("Resolved preferences are required")
    preferences = resolved.values
    preferences.__post_init__()
    engine._validate_request(request)
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ValueError("Current time must be timezone aware")
    if not isinstance(history_periods, (tuple, list)) or len(history_periods) > preferences.history_length:
        raise ValueError("Invalid report history")
    periods = [request.period]
    plans = []
    if preferences.show_comparisons and "comparisons" in preferences.report_sections:
        comparison_order = []
        if preferences.default_comparison in preferences.comparison_types:
            comparison_order.append(preferences.default_comparison)
        for comparison_type in preferences.comparison_types:
            if comparison_type not in comparison_order:
                comparison_order.append(comparison_type)
        for comparison_type in comparison_order:
            for metric_id in preferences.selected_metrics:
                definition = METRIC_REGISTRY[metric_id]
                if comparison_type == "previous_month_daily_weekly" and definition.aggregation != "sum":
                    continue
                activity = "actual"
                if metric_id in ("planned_visit_count", "planned_minutes"):
                    activity = "planned"
                plan = comparison_plan(request.period, comparison_type, now, activity)
                if len(plan.comparison_periods) > preferences.history_length:
                    raise ValueError("Comparison exceeds configured history")
                plans.append((metric_id, comparison_type, plan))
                if plan.current_period not in periods:
                    periods.append(plan.current_period)
                for period in plan.comparison_periods:
                    if period not in periods:
                        periods.append(period)
    rules = []
    needs_history = False
    if "insights" in preferences.report_sections:
        for rule_id in preferences.active_rules:
            if not preferences.show_goal_insights and rule_id.startswith("GOAL_"):
                continue
            rules.append(rule_id)
            if RULE_REGISTRY[rule_id].minimum_history:
                if not RULE_REGISTRY[rule_id].metrics and preferences.insight_metrics:
                    needs_history = True
                for metric_id in RULE_REGISTRY[rule_id].metrics:
                    if metric_id in preferences.insight_metrics:
                        needs_history = True
    if (preferences.show_statistics or preferences.show_trends or preferences.show_forecast):
        if (preferences.selected_metrics
                and ("trends" in preferences.report_sections or "metrics" in preferences.report_sections)):
            needs_history = True
    if needs_history:
        for period in history_periods:
            if period not in periods:
                periods.append(period)
    if len(periods) > 31:
        raise ValueError("Too many report periods")
    if len(periods) == 1:
        reports = (engine.generate(request),)
    else:
        requests = []
        for period in periods:
            requests.append(ReportRequest(request.actor_user_id, period))
        reports = engine.generate_many(tuple(requests))
    report = reports[0]
    if report.metrics is None:
        raise ValueError("Report metrics are unavailable")
    by_period = {}
    for result in reports:
        if result.metrics is None:
            raise ValueError("Report metrics are unavailable")
        by_period[result.period] = result
    selected = []
    ordered = []
    for metric_id in preferences.metric_order:
        if metric_id in preferences.selected_metrics:
            ordered.append(metric_id)
    for metric_id in preferences.selected_metrics:
        if metric_id not in ordered:
            ordered.append(metric_id)
    for metric_id in ordered:
        selected.append((metric_id, report.metrics[metric_id]))
    metrics = ()
    if "metrics" in preferences.report_sections:
        metrics = tuple(selected)
    comparisons = []
    for metric_id, comparison_type, plan in plans:
        current = _observation(by_period[plan.current_period], metric_id)
        history = []
        for period in plan.comparison_periods:
            history.append(_observation(by_period[period], metric_id))
        result = compare_observations(current, history, comparison_type, len(history), True,
                                      plan.activity == "planned")
        normalization = None
        if comparison_type == "previous_month_daily_weekly":
            normalization = "previous_month_daily_to_weekly"
        comparisons.append(replace(result, activity=plan.activity, date_resolution=plan.date_resolution,
                                   truncated=plan.truncated, normalization=normalization))
    history = []
    if needs_history:
        for period in history_periods:
            history.append(by_period[period])
    insights = ()
    if "insights" in preferences.report_sections:
        thresholds = {}
        for name, value in preferences.rule_thresholds:
            thresholds[name] = value
        config = InsightConfig(enabled_rules=tuple(rules), thresholds=thresholds,
                               metric_ids=preferences.insight_metrics,
                               max_insights=preferences.max_insights,
                               minimum_severity=preferences.minimum_severity)
        active_goals = []
        if preferences.show_goal_insights:
            for goal in preferences.goals:
                if goal.period == request.period:
                    active_goals.append(goal)
        insights = generate_insights(report, history, tuple(active_goals), config, now)
        if preferences.insight_order == "rule_id":
            insights = tuple(sorted(insights, key=_insight_key))
    goals = []
    if "goals" in preferences.report_sections:
        for goal in preferences.goals:
            if goal.period == request.period:
                goals.append(evaluate_goal(goal, report, now))
    analyses = []
    if (history and ("metrics" in preferences.report_sections or "trends" in preferences.report_sections)
            and (preferences.show_statistics or preferences.show_trends or preferences.show_forecast)):
        samples = history[-(preferences.trend_periods - 1):]
        forecast_period = None
        if preferences.show_forecast:
            try:
                anchor = request.period.end_date + timedelta(days=1)
                end = anchor + (request.period.end_date - request.period.start_date)
                if request.period.kind in ("rolling_7", "rolling_30", "rolling_90"):
                    anchor = end
                forecast_period = make_period(request.period.kind, now, anchor=anchor,
                                              start_date=request.period.end_date + timedelta(days=1), end_date=end)
            except OverflowError as exc:
                raise ValueError("Forecast period is out of range") from exc
        for metric_id in preferences.selected_metrics:
            observations = []
            for item in samples:
                observations.append(_observation(item, metric_id))
            observations.append(_observation(report, metric_id))
            analysis = analyze_observations(observations, preferences.moving_average_window,
                                            forecast_period)
            if not preferences.show_statistics:
                analysis = replace(analysis, mean=None, median=None, minimum=None, maximum=None,
                                   standard_deviation=None, mad=None, anomaly_basis_available=False)
            if not preferences.show_trends:
                analysis = replace(analysis, trend_direction="unknown", slope=None, moving_average=())
            analyses.append(analysis)
    return PreferredReport(report.period, report.coverage_known, metrics, tuple(selected), tuple(comparisons), insights,
                           tuple(goals), tuple(analyses), preferences)
