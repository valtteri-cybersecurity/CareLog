from dataclasses import replace
from datetime import date, datetime, timezone
from decimal import Decimal
from unittest.mock import Mock

import pytest

from carelog.reporting.engine import ReportEngine
from carelog.reporting.models import ReportPeriod, ReportRequest, ReportResult
from carelog.reporting.periods import make_period
from carelog.services import reporting_source, reports
from carelog.services.exceptions import InactiveUserError, UserNotFoundError
from tests.api.test_reports_api import insert_expense_row, insert_named_service, insert_report_visit


@pytest.fixture
def report_database(migrated_cursor, connect_to_test_postgres, monkeypatch):
    database = migrated_cursor.connection.info.dbname

    def connect():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr(reporting_source, "get_postgres_connection", connect)
    monkeypatch.setattr(reports, "get_postgres_connection", connect)
    return migrated_cursor


def test_period_kind_and_status():
    now = datetime(2026, 3, 15, 12, tzinfo=timezone.utc)
    for anchor, status in ((date(2026, 2, 1), "completed"),
                           (date(2026, 3, 1), "incomplete"),
                           (date(2026, 4, 1), "future")):
        period = make_period("month", now, anchor)
        assert period.kind == "month"
        assert period.status == status
    with pytest.raises(ValueError):
        ReportPeriod(date(2026, 1, 1), date(2026, 1, 2), False, kind="invalid")


def valid_result():
    period = ReportPeriod(date(2026, 3, 1), date(2026, 3, 31), False)
    return ReportResult(period, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        Decimal("0"), Decimal("0"), 0, Decimal("0"))


@pytest.mark.parametrize("field,value", [
    ("completed_visit_count", -1), ("planned_minutes", True),
    ("expense_count", Decimal("1")), ("distance_km", -1),
    ("distance_km", Decimal("-0.01")), ("service_value", Decimal("NaN")),
    ("total_amount", Decimal("Infinity")),
])
def test_result_rejects_invalid_values(field, value):
    with pytest.raises(ValueError):
        result = replace(valid_result(), **{field: value})
        source = Mock()
        source.load.return_value = result
        ReportEngine(source).generate(ReportRequest(1, result.period))


def test_postgres_totals_and_authorization(report_database, user_ids):
    cursor = report_database
    worker = user_ids["worker"]
    other = user_ids["other_worker"]
    admin = user_ids["admin"]
    service = insert_named_service(cursor, "Historical service", worker)
    insert_report_visit(cursor, worker, service, "completed", completed_date=date(2026, 3, 5),
                        duration_minutes=45, distance_km=Decimal("12.50"), price=Decimal("30.00"))
    insert_report_visit(cursor, worker, service, "completed", completed_date=date(2026, 3, 6))
    insert_report_visit(cursor, other, service, "completed", completed_date=date(2026, 3, 7),
                        duration_minutes=20, distance_km=Decimal("4.00"), price=Decimal("70.00"))
    insert_expense_row(cursor, worker, date(2026, 3, 5), Decimal("2.00"), "travel")
    insert_expense_row(cursor, other, date(2026, 3, 6), Decimal("3.00"), "travel")
    cursor.execute("UPDATE services SET default_hourly_rate = 999 WHERE id = %s", (service,))
    period = ReportPeriod(date(2026, 3, 1), date(2026, 3, 31), False)
    engine = ReportEngine(reporting_source.PostgresReportDataSource())
    for actor, count, distance, value, amount in (
        (worker, 2, Decimal("12.50"), Decimal("22.50"), Decimal("2.00")),
        (admin, 3, Decimal("16.50"), Decimal("45.83"), Decimal("5.00")),
    ):
        result = engine.generate(ReportRequest(actor, period))
        assert result.completed_visit_count == count
        assert result.distance_km == distance
        assert result.service_value == value
        assert result.total_amount == amount
        assert result.completed_visits_without_duration == 1
        assert result.completed_visits_without_distance == 1
        assert result.completed_visits_without_value == 1
        work = reports.get_work_hours_report(actor, period.start_date, period.end_date)
        mileage = reports.get_mileage_report(actor, period.start_date, period.end_date)
        revenue = reports.get_revenue_report(actor, period.start_date, period.end_date)
        expenses = reports.get_expense_report(actor, period.start_date, period.end_date)
        for report in (work, mileage, revenue):
            for field in reports.VISIT_COUNT_FIELDS + reports.VISIT_DECIMAL_FIELDS:
                assert getattr(result, field) == report[field]
        assert result.expense_count == expenses["expense_count"]
        assert result.total_amount == expenses["total_amount"]
    with pytest.raises(UserNotFoundError):
        engine.generate(ReportRequest(999999999, period))
    cursor.execute("UPDATE users SET is_active = false WHERE id = %s", (worker,))
    with pytest.raises(InactiveUserError):
        engine.generate(ReportRequest(worker, period))


def test_postgres_snapshot_survives_concurrent_write(report_database, user_ids, monkeypatch):
    cursor = report_database
    worker = user_ids["worker"]
    service = insert_named_service(cursor, "Snapshot service", worker)
    insert_report_visit(cursor, worker, service, "completed", completed_date=date(2026, 3, 5))
    insert_expense_row(cursor, worker, date(2026, 3, 5), Decimal("2.00"), "travel")
    original = reporting_source.select_visit_report_rows

    def insert_after_visits(*args, **kwargs):
        rows = original(*args, **kwargs)
        insert_report_visit(cursor, worker, service, "completed", completed_date=date(2026, 3, 6))
        insert_expense_row(cursor, worker, date(2026, 3, 6), Decimal("3.00"), "travel")
        return rows

    monkeypatch.setattr(reporting_source, "select_visit_report_rows", insert_after_visits)
    period = ReportPeriod(date(2026, 3, 1), date(2026, 3, 31), False)
    result = ReportEngine(reporting_source.PostgresReportDataSource()).generate(ReportRequest(worker, period))
    assert result.completed_visit_count == 1
    assert result.expense_count == 1
    assert result.total_amount == Decimal("2.00")
