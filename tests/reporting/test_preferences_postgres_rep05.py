from datetime import date, datetime, timezone

import pytest

from carelog.reporting.engine import ReportEngine
from carelog.reporting.models import ReportPeriod, ReportRequest
from carelog.reporting.preference_resolution import PreferenceResolver
from carelog.reporting.preferences import PreferencePatch
from carelog.services import reporting_source
from tests.api.test_reports_api import insert_named_service, insert_report_visit


@pytest.fixture
def report_database(migrated_cursor, connect_to_test_postgres, monkeypatch):
    database = migrated_cursor.connection.info.dbname

    def connect():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr(reporting_source, "get_postgres_connection", connect)
    return migrated_cursor


def test_preferences_do_not_expand_postgres_owner_scope(report_database, user_ids):
    worker = user_ids["worker"]
    other = user_ids["other_worker"]
    admin = user_ids["admin"]
    service = insert_named_service(report_database, "Preferences test", worker)
    insert_report_visit(report_database, worker, service, "completed", completed_date=date(2026, 3, 5))
    insert_report_visit(report_database, other, service, "completed", completed_date=date(2026, 3, 6))
    period = ReportPeriod(date(2026, 3, 1), date(2026, 3, 31), False, "month")
    now = datetime(2026, 4, 2, tzinfo=timezone.utc)
    changes = {"selected_metrics": ("completed_visit_count",), "show_comparisons": False,
               "show_trends": False, "show_statistics": False, "active_rules": (), "goals": ()}
    settings = PreferenceResolver().resolve(user=PreferencePatch.from_dict(changes))
    engine = ReportEngine(reporting_source.PostgresReportDataSource())
    worker_result = engine.generate_preferred(ReportRequest(worker, period), settings, now)
    other_result = engine.generate_preferred(ReportRequest(other, period), settings, now)
    admin_result = engine.generate_preferred(ReportRequest(admin, period), settings, now)
    assert dict(worker_result.metrics)["completed_visit_count"].value == 1
    assert dict(other_result.metrics)["completed_visit_count"].value == 1
    assert dict(admin_result.metrics)["completed_visit_count"].value == 2
    assert worker_result.period == period
