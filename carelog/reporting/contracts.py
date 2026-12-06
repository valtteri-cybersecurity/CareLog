from typing import Protocol

from carelog.reporting.models import ReportRequest, ReportResult


class ReportDataSource(Protocol):
    # The implementation must authorize the actor before reading report data,
    # apply ownership scope, and use one consistent snapshot for all totals.
    # Set coverage_known only when the whole requested period is demonstrably covered.
    # Future tenant scope must be established by a trusted integration.
    def load(self, request: ReportRequest) -> ReportResult:
        ...

    def load_many(self, requests: tuple[ReportRequest, ...]) -> tuple[ReportResult, ...]:
        # All requests must be authorized and read from one consistent snapshot.
        ...
