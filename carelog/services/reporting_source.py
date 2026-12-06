from dataclasses import replace
from datetime import date
from decimal import Decimal

from carelog.database.postgres_connection import get_postgres_connection
from carelog.database.repositories.select_expense_report_rows import select_expense_report_rows
from carelog.database.repositories.select_visit_report_rows import select_visit_report_rows
from carelog.reporting.metrics import METRIC_REGISTRY, calculate_metrics
from carelog.reporting.models import ReportPeriod, ReportRequest, ReportResult
from carelog.reporting.periods import MAX_PERIOD_DAYS
from carelog.services.reports import sum_expense_rows, sum_visit_rows
from carelog.services.user_validation import get_active_user, get_owner_filter, validate_user_id


class PostgresReportDataSource:
    def load(self, request: ReportRequest) -> ReportResult:
        return self.load_many((request,))[0]

    def load_many(self, requests: tuple[ReportRequest, ...]) -> tuple[ReportResult, ...]:
        if not isinstance(requests, (tuple, list)) or not requests or len(requests) > 31:
            raise ValueError("Invalid report requests")
        if not isinstance(requests[0], ReportRequest):
            raise ValueError("Invalid report request")
        actor_id = requests[0].actor_user_id
        validate_user_id(actor_id)
        earliest = None
        latest = None
        for request in requests:
            if (not isinstance(request, ReportRequest)
                    or type(request.actor_user_id) is not int
                    or request.actor_user_id != actor_id):
                raise ValueError("Report requests must have the same actor")
            period = request.period
            if (not isinstance(period, ReportPeriod)
                    or type(period.start_date) is not date or type(period.end_date) is not date
                    or period.start_date > period.end_date
                    or (period.end_date - period.start_date).days + 1 > MAX_PERIOD_DAYS):
                raise ValueError("Invalid report period")
            if earliest is None or period.start_date < earliest:
                earliest = period.start_date
            if latest is None or period.end_date > latest:
                latest = period.end_date
        if (latest - earliest).days + 1 > MAX_PERIOD_DAYS * 2:
            raise ValueError("Report span is too long")
        connection = get_postgres_connection()
        cursor = None
        try:
            cursor = connection.cursor()
            cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            actor = get_active_user(cursor, actor_id)
            owner_user_id = get_owner_filter(actor, None)
            results = []
            for request in requests:
                results.append(self._load_period(cursor, request, owner_user_id))
            return tuple(results)
        finally:
            if cursor is not None:
                cursor.close()
            connection.close()

    def _load_period(self, cursor, request, owner_user_id):
        start = request.period.start_date
        end = request.period.end_date
        visits = select_visit_report_rows(cursor, start, end, owner_user_id, summary_only=True)
        expenses = select_expense_report_rows(cursor, start, end, owner_user_id, summary_only=True)
        visit_totals = sum_visit_rows(visits)
        expense_totals = sum_expense_rows(expenses)
        result = ReportResult(period=request.period, **visit_totals, **expense_totals)
        unique_client_count = 0
        value_duration_minutes = 0
        for row in visits:
            if unique_client_count and unique_client_count != row["unique_client_count"]:
                raise ValueError("Inconsistent unique client count")
            unique_client_count = row["unique_client_count"]
            value_duration_minutes += row["value_duration_minutes"]
        company_expenses = Decimal("0.00")
        customer_expenses = Decimal("0.00")
        classified_expense_count = 0
        for row in expenses:
            if row["category"] == "company":
                company_expenses += row["total_amount"]
                classified_expense_count += row["expense_count"]
            elif row["category"] == "customer":
                customer_expenses += row["total_amount"]
                classified_expense_count += row["expense_count"]
        metrics = calculate_metrics(result, unique_client_count, company_expenses,
                                    customer_expenses, classified_expense_count,
                                    value_duration_minutes)
        versions = {}
        for identifier, definition in METRIC_REGISTRY.items():
            versions[identifier] = definition.calculation_version
        return replace(result, metrics=metrics, metric_versions=versions)
