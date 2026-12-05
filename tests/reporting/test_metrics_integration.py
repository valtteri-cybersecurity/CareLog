from dataclasses import fields
from datetime import date
from decimal import Decimal

import pytest

from carelog.reporting.engine import ReportEngine
from carelog.reporting.models import ReportPeriod, ReportRequest
from carelog.services import reporting_source
from tests.api.test_reports_api import insert_expense_row, insert_named_service, insert_report_visit


@pytest.fixture
def report_database(migrated_cursor, connect_to_test_postgres, monkeypatch):
    database = migrated_cursor.connection.info.dbname

    def connect():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr(reporting_source, "get_postgres_connection", connect)
    return migrated_cursor


def report(actor):
    period = ReportPeriod(date(2026, 3, 1), date(2026, 3, 31), False)
    return ReportEngine(reporting_source.PostgresReportDataSource()).generate(
        ReportRequest(actor, period)
    )


def test_metrics_postgres_record_sets_ownership_and_rounding(report_database, user_ids):
    cursor = report_database
    worker = user_ids["worker"]
    other = user_ids["other_worker"]
    admin = user_ids["admin"]
    service = insert_named_service(cursor, "Metrics service", worker)
    first = insert_report_visit(
        cursor, worker, service, "completed", completed_date=date(2026, 3, 1),
        duration_minutes=60, price=Decimal("60.00"), distance_km=Decimal("0"),
    )
    cursor.execute("SELECT client_id FROM visits WHERE id = %s", (first,))
    client = cursor.fetchone()[0]
    insert_report_visit(
        cursor, worker, service, "completed", completed_date=date(2026, 3, 2),
        duration_minutes=30, distance_km=Decimal("4"), client_id=client,
    )
    third = insert_report_visit(
        cursor, worker, service, "completed", completed_date=date(2026, 3, 3),
        price=Decimal("120.00"),
    )
    cursor.execute("SELECT client_id FROM visits WHERE id = %s", (third,))
    other_client = cursor.fetchone()[0]
    insert_report_visit(
        cursor, worker, service, "completed", completed_date=date(2026, 3, 4),
        duration_minutes=30, price=Decimal("120.00"), distance_km=Decimal("2"),
        client_id=other_client,
    )
    insert_report_visit(cursor, worker, service, "planned", planned_date=date(2026, 3, 5),
                        planned_minutes=45, client_id=client)
    insert_report_visit(cursor, worker, service, "cancelled", planned_date=date(2026, 3, 6),
                        client_id=client)
    insert_report_visit(cursor, other, service, "completed", completed_date=date(2026, 3, 7),
                        duration_minutes=1, price=Decimal("0.30"), distance_km=Decimal("1"),
                        client_id=client)
    insert_expense_row(cursor, worker, date(2026, 3, 4), Decimal("2.10"), "company")
    insert_expense_row(cursor, worker, date(2026, 3, 4), Decimal("3.20"), "customer")
    insert_expense_row(cursor, other, date(2026, 3, 4), Decimal("4.30"), "company")

    worker_report = report(worker)
    metrics = worker_report.metrics
    expected = {
        "completed_visit_count": 4,
        "planned_visit_count": 1,
        "cancelled_visit_count": 1,
        "unique_client_count": 2,
        "completed_minutes": 120,
        "planned_minutes": 45,
        "distance_km": Decimal("6"),
        "service_value": Decimal("120.00"),
        "company_expenses": Decimal("2.10"),
        "customer_expenses": Decimal("3.20"),
        "total_expenses": Decimal("5.30"),
        "expense_count": 2,
        "average_visit_minutes": Decimal("40"),
        "average_visit_value": Decimal("60"),
        "value_per_visit_hour": Decimal("80"),
        "distance_per_visit": Decimal("2"),
        "visit_completion_rate": Decimal("80"),
        "visit_cancellation_rate": Decimal("20"),
    }
    assert set(metrics) == set(expected)
    for name, value in expected.items():
        assert metrics[name].value == value, name
    assert metrics["distance_km"].quality_status == "partial"
    assert metrics["distance_km"].total_record_count == 4
    assert metrics["distance_km"].valid_record_count == 3
    assert metrics["distance_km"].missing_record_count == 1
    assert metrics["distance_km"].coverage_percent == Decimal("75")
    assert metrics["value_per_visit_hour"].valid_record_count == 2
    assert worker_report.completed_visits_without_duration == 1
    assert worker_report.completed_visits_without_distance == 1
    assert worker_report.completed_visits_without_value == 2
    assert worker_report.service_value == Decimal("120.00")
    assert worker_report.total_amount == Decimal("5.30")

    admin_metrics = report(admin).metrics
    assert admin_metrics["unique_client_count"].value == 2
    assert admin_metrics["completed_visit_count"].value == 5
    assert admin_metrics["service_value"].value == Decimal("120.01")
    assert admin_metrics["company_expenses"].value == Decimal("6.40")
    assert admin_metrics["customer_expenses"].value == Decimal("3.20")
    assert admin_metrics["total_expenses"].value == Decimal("9.60")
    for metric in admin_metrics.values():
        names = set()
        for field in fields(metric):
            names.add(field.name)
        assert "client_id" not in names
        assert "client_name" not in names
        assert "worker_name" not in names
        assert "notes" not in names


def test_metrics_empty_period_and_zero_distance_are_distinct(report_database, user_ids):
    cursor = report_database
    worker = user_ids["worker"]
    empty = report(worker).metrics
    assert empty["average_visit_minutes"].quality_status == "no_data"
    assert empty["average_visit_minutes"].value is None
    service = insert_named_service(cursor, "Zero distance", worker)
    insert_report_visit(cursor, worker, service, "completed", completed_date=date(2026, 3, 3),
                        duration_minutes=30, price=Decimal("0"), distance_km=Decimal("0"))
    metrics = report(worker).metrics
    assert metrics["distance_km"].value == Decimal("0")
    assert metrics["distance_km"].quality_status == "complete"
    assert metrics["distance_km"].valid_record_count == 1
    assert metrics["service_value"].value == Decimal("0")
    assert metrics["average_visit_value"].value == Decimal("0")


def test_metrics_all_missing_and_partial_week(report_database, user_ids):
    cursor = report_database
    worker = user_ids["worker"]
    service = insert_named_service(cursor, "Missing values", worker)
    insert_report_visit(cursor, worker, service, "completed", completed_date=date(2026, 3, 3))
    insert_report_visit(cursor, worker, service, "planned", planned_week=date(2026, 2, 23))
    result = report(worker)
    assert result.partial_week_planned_visit_count == 1
    assert result.metrics["planned_visit_count"].value == 0
    for name in ("average_visit_minutes", "average_visit_value", "distance_per_visit",
                 "value_per_visit_hour"):
        assert result.metrics[name].value is None
        assert result.metrics[name].quality_status == "unavailable"
        assert result.metrics[name].valid_record_count == 0
        assert result.metrics[name].missing_record_count == 1
