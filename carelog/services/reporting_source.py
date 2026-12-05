from dataclasses import replace
from decimal import Decimal

from carelog.database.postgres_connection import get_postgres_connection
from carelog.database.repositories.select_expense_report_rows import select_expense_report_rows
from carelog.database.repositories.select_visit_report_rows import select_visit_report_rows
from carelog.reporting.metrics import calculate_metrics
from carelog.reporting.models import ReportRequest, ReportResult
from carelog.services.reports import sum_expense_rows, sum_visit_rows
from carelog.services.user_validation import get_active_user, get_owner_filter, validate_user_id


class PostgresReportDataSource:
    def load(self, request: ReportRequest) -> ReportResult:
        validate_user_id(request.actor_user_id)
        connection = get_postgres_connection()
        cursor = None
        try:
            cursor = connection.cursor()
            cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            actor = get_active_user(cursor, request.actor_user_id)
            owner_user_id = get_owner_filter(actor, None)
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
            return replace(result, metrics=metrics)
        finally:
            if cursor is not None:
                cursor.close()
            connection.close()
