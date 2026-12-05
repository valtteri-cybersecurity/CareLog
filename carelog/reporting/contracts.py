from typing import Protocol

from carelog.reporting.models import ReportRequest, ReportResult


class ReportDataSource(Protocol):
    # The implementation must authorize the actor before reading report data,
    # apply ownership scope, and use one consistent snapshot for all totals.
    # Future tenant scope must be established by a trusted integration.
    def load(self, request: ReportRequest) -> ReportResult:
        ...
