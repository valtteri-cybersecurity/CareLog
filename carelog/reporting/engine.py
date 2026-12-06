from dataclasses import replace
from datetime import date

from carelog.reporting.contracts import ReportDataSource
from carelog.reporting.comparisons import ComparisonObservation, compare_observations
from carelog.reporting.metrics import METRIC_REGISTRY
from carelog.reporting.models import ReportPeriod, ReportRequest, ReportResult
from carelog.reporting.periods import MAX_PERIOD_DAYS, comparison_plan
from carelog.reporting.statistics import analyze_observations


MAX_REPORT_SPAN_DAYS = MAX_PERIOD_DAYS * 2


class ReportEngine:
    def __init__(self, source: ReportDataSource):
        self.source = source

    def generate(self, request: ReportRequest) -> ReportResult:
        self._validate_request(request)
        result = self.source.load(request)
        self._validate_result(request, result)
        return result

    def analyze(self, observations, window=3, forecast_period=None):
        return analyze_observations(observations, window, forecast_period)

    def generate_preferred(self, request, resolved, now, history_periods=()):
        from carelog.reporting.preference_resolution import generate_preferred

        return generate_preferred(self, request, resolved, now, history_periods)

    def make_preferred_request(self, actor_user_id, resolved, now, anchor=None,
                               start_date=None, end_date=None):
        from carelog.reporting.periods import make_period
        from carelog.reporting.preference_resolution import ResolvedPreferences
        from carelog.reporting.preferences import ReportPreferences

        if type(resolved) is not ResolvedPreferences or type(resolved.values) is not ReportPreferences:
            raise ValueError("Resolved preferences are required")
        resolved.values.__post_init__()
        period = make_period(resolved.values.default_period, now, anchor, start_date, end_date)
        request = ReportRequest(actor_user_id, period)
        self._validate_request(request)
        return request

    def generate_insights(self, request, history_periods=(), goals=(), config=None, now=None):
        from carelog.reporting.insights import generate_insights

        self._validate_request(request)
        if not isinstance(history_periods, (tuple, list)) or len(history_periods) > 30:
            raise ValueError("Invalid insight history")
        requests = []
        for period in history_periods:
            requests.append(ReportRequest(request.actor_user_id, period))
        requests.append(request)
        reports = self.generate_many(tuple(requests))
        return generate_insights(reports[-1], reports[:-1], goals, config, now)

    def compare(self, request, metric_id, comparison_type, now, activity):
        self._validate_request(request)
        if type(metric_id) is not str or metric_id not in METRIC_REGISTRY:
            raise ValueError("Unknown metric")
        definition = METRIC_REGISTRY[metric_id]
        planned = metric_id in ("planned_visit_count", "planned_minutes")
        if (activity == "planned") != planned:
            raise ValueError("Metric does not match comparison activity")
        plan = comparison_plan(request.period, comparison_type, now, activity)
        normalization = None
        if comparison_type == "previous_month_daily_weekly":
            if definition.aggregation != "sum":
                raise ValueError("Metric cannot be normalized to a weekly level")
            normalization = "previous_month_daily_to_weekly"
        requests = [ReportRequest(request.actor_user_id, plan.current_period)]
        for period in plan.comparison_periods:
            requests.append(ReportRequest(request.actor_user_id, period))
        results = self.generate_many(tuple(requests))
        observations = []
        for result in results:
            if result.metrics is None:
                raise ValueError("Report metrics are unavailable")
            version = "unknown"
            if result.metric_versions is not None:
                version = result.metric_versions[metric_id]
            observations.append(ComparisonObservation(metric_id, version,
                                                      result.period, result.metrics[metric_id],
                                                      result.coverage_known))
        result = compare_observations(observations[0], observations[1:], comparison_type,
                                      len(plan.comparison_periods), True, activity == "planned")
        return replace(result, activity=activity, date_resolution=plan.date_resolution,
                       truncated=plan.truncated, normalization=normalization)

    def generate_many(self, requests: tuple[ReportRequest, ...]) -> tuple[ReportResult, ...]:
        if not isinstance(requests, (tuple, list)) or not requests or len(requests) > 31:
            raise ValueError("Invalid report requests")
        actor_id = None
        earliest = None
        latest = None
        for request in requests:
            self._validate_request(request)
            if actor_id is None:
                actor_id = request.actor_user_id
            elif request.actor_user_id != actor_id:
                raise ValueError("Report requests must have the same actor")
            if earliest is None or request.period.start_date < earliest:
                earliest = request.period.start_date
            if latest is None or request.period.end_date > latest:
                latest = request.period.end_date
        if (latest - earliest).days + 1 > MAX_REPORT_SPAN_DAYS:
            raise ValueError("Report span is too long")
        results = self.source.load_many(tuple(requests))
        if not isinstance(results, (tuple, list)) or len(results) != len(requests):
            raise ValueError("Invalid report results")
        for request, result in zip(requests, results):
            self._validate_result(request, result)
        return tuple(results)

    def _validate_request(self, request):
        if not isinstance(request, ReportRequest):
            raise ValueError("Invalid report request")
        if type(request.actor_user_id) is not int or request.actor_user_id <= 0:
            raise ValueError("Actor ID must be a positive integer")
        period = request.period
        if not isinstance(period, ReportPeriod):
            raise ValueError("Invalid report period")
        if type(period.start_date) is not date or type(period.end_date) is not date:
            raise ValueError("Period limits must be dates")
        if period.start_date > period.end_date:
            raise ValueError("Start date cannot be after end date")
        if (period.end_date - period.start_date).days + 1 > MAX_PERIOD_DAYS:
            raise ValueError("Report period is too long")

    def _validate_result(self, request, result):
        period = request.period
        if not isinstance(result, ReportResult) or result.period != period:
            raise ValueError("Invalid report result")
        result.validate()
