from datetime import date, datetime, timezone
from decimal import Decimal

import pytest

from carelog.reporting.engine import ReportEngine
from carelog.reporting.models import ReportPeriod, ReportRequest
from carelog.services import reporting_source
from tests.api.test_reports_api import insert_named_service, insert_report_visit


@pytest.fixture
def report_database(migrated_cursor, connect_to_test_postgres, monkeypatch):
    database = migrated_cursor.connection.info.dbname

    def connect():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr(reporting_source, "get_postgres_connection", connect)
    return migrated_cursor


def test_postgres_insights_use_worker_scope_and_do_not_invent_history(report_database, user_ids):
    cursor = report_database
    worker = user_ids["worker"]
    other = user_ids["other_worker"]
    service = insert_named_service(cursor, "Insights service", worker)
    insert_report_visit(cursor, worker, service, "completed", completed_date=date(2026, 3, 5))
    insert_report_visit(cursor, other, service, "completed", completed_date=date(2026, 3, 6),
                        duration_minutes=60, price=Decimal("100"), distance_km=Decimal("10"))
    period = ReportPeriod(date(2026, 3, 1), date(2026, 3, 31), False, "month")
    previous = ReportPeriod(date(2026, 2, 1), date(2026, 2, 28), False, "month")
    now = datetime(2026, 4, 2, tzinfo=timezone.utc)
    engine = ReportEngine(reporting_source.PostgresReportDataSource())
    report = engine.generate(ReportRequest(worker, period))
    assert report.completed_visit_count == 1
    assert report.coverage_known is False
    insights = engine.generate_insights(ReportRequest(worker, period), history_periods=(previous,), now=now)
    rule_ids = set()
    for insight in insights:
        rule_ids.add(insight.rule_id)
        assert insight.privacy_classification == "deny_by_default"
    assert "MISSING_VISIT_DATA" in rule_ids
    assert "INSUFFICIENT_DATA" in rule_ids
    assert "SERVICE_VALUE_GROWTH" not in rule_ids
    assert "SERVICE_VALUE_DECLINE" not in rule_ids
    other_insights = engine.generate_insights(ReportRequest(other, period),
                                              history_periods=(previous,), now=now)
    other_ids = set()
    for insight in other_insights:
        other_ids.add(insight.rule_id)
    assert "MISSING_VISIT_DATA" not in other_ids
    assert "INSUFFICIENT_DATA" in other_ids
    admin = user_ids["admin"]
    admin_report = engine.generate(ReportRequest(admin, period))
    assert admin_report.completed_visit_count == 2
    admin_insights = engine.generate_insights(ReportRequest(admin, period),
                                              history_periods=(previous,), now=now)
    admin_ids = set()
    for insight in admin_insights:
        admin_ids.add(insight.rule_id)
    assert "MISSING_VISIT_DATA" in admin_ids
    assert "INSUFFICIENT_DATA" in admin_ids
