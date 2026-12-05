from datetime import date

from carelog.reporting.contracts import ReportDataSource
from carelog.reporting.models import ReportRequest, ReportResult
from carelog.reporting.periods import MAX_PERIOD_DAYS


class ReportEngine:
    def __init__(self, source: ReportDataSource):
        self.source = source

    def generate(self, request: ReportRequest) -> ReportResult:
        if type(request.actor_user_id) is not int or request.actor_user_id <= 0:
            raise ValueError("Actor ID must be a positive integer")
        period = request.period
        if type(period.start_date) is not date or type(period.end_date) is not date:
            raise ValueError("Period limits must be dates")
        if period.start_date > period.end_date:
            raise ValueError("Start date cannot be after end date")
        if (period.end_date - period.start_date).days + 1 > MAX_PERIOD_DAYS:
            raise ValueError("Report period is too long")
        result = self.source.load(request)
        if not isinstance(result, ReportResult) or result.period != period:
            raise ValueError("Invalid report result")
        result.validate()
        return result
