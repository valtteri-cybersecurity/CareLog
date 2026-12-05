from carelog.database.postgres_connection import get_postgres_connection
from carelog.database.repositories.select_expense_report_rows import select_expense_report_rows
from carelog.database.repositories.select_visit_report_rows import select_visit_report_rows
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
            visits = select_visit_report_rows(cursor, start, end, owner_user_id)
            expenses = select_expense_report_rows(cursor, start, end, owner_user_id)
            visit_totals = sum_visit_rows(visits)
            expense_totals = sum_expense_rows(expenses)
            return ReportResult(period=request.period, **visit_totals, **expense_totals)
        finally:
            if cursor is not None:
                cursor.close()
            connection.close()
