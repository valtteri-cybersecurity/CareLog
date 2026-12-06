from datetime import date, datetime, timezone
from decimal import Decimal
from unittest.mock import Mock

import pytest

from carelog.reporting.engine import ReportEngine
from carelog.reporting.models import ReportPeriod, ReportRequest
from carelog.reporting.periods import historical_periods, make_period
from carelog.services import reporting_source
from carelog.services.reports import sum_expense_rows, sum_visit_rows


NOW = datetime(2024, 3, 31, 12, tzinfo=timezone.utc)


@pytest.mark.parametrize(
    "kind,anchor,first,last",
    [
        ("day", date(2024, 2, 29), date(2024, 2, 29), date(2024, 2, 29)),
        ("week", date(2021, 1, 1), date(2020, 12, 28), date(2021, 1, 3)),
        ("month", date(2024, 2, 10), date(2024, 2, 1), date(2024, 2, 29)),
        ("quarter", date(2024, 12, 31), date(2024, 10, 1), date(2024, 12, 31)),
        ("year", date(2024, 6, 1), date(2024, 1, 1), date(2024, 12, 31)),
        ("rolling_7", date(2024, 3, 3), date(2024, 2, 26), date(2024, 3, 3)),
        ("rolling_30", date(2024, 3, 1), date(2024, 2, 1), date(2024, 3, 1)),
        ("rolling_90", date(2024, 3, 31), date(2024, 1, 2), date(2024, 3, 31)),
    ],
)
def test_period_boundaries(kind, anchor, first, last):
    period = make_period(kind, NOW, anchor)
    assert period.start_date == first
    assert period.end_date == last


def test_custom_period_inclusive_and_maximum():
    period = make_period("custom", NOW, start_date=date(2024, 1, 1), end_date=date(2024, 12, 31))
    assert period.start_date == date(2024, 1, 1)
    assert period.end_date == date(2024, 12, 31)
    assert period.is_incomplete


@pytest.mark.parametrize("start,end", [
    (date(2024, 2, 1), date(2024, 1, 1)),
    (date(2024, 1, 1), date(2025, 1, 1)),
    (None, date(2024, 1, 1)),
    (datetime(2024, 1, 1), date(2024, 1, 1)),
])
def test_invalid_custom_period(start, end):
    with pytest.raises(ValueError):
        make_period("custom", NOW, start_date=start, end_date=end)


def test_timezone_and_dst_dates():
    before_midnight = datetime(2024, 3, 30, 21, 59, tzinfo=timezone.utc)
    after_midnight = datetime(2024, 3, 30, 22, 0, tzinfo=timezone.utc)
    assert make_period("day", before_midnight).start_date == date(2024, 3, 30)
    assert make_period("day", after_midnight).start_date == date(2024, 3, 31)
    autumn = datetime(2024, 10, 27, 21, 59, tzinfo=timezone.utc)
    assert make_period("day", autumn).start_date == date(2024, 10, 27)
    later = datetime(2024, 10, 27, 22, 0, tzinfo=timezone.utc)
    assert make_period("day", later).start_date == date(2024, 10, 28)


def test_completion_and_clock_validation():
    assert make_period("day", NOW, date(2024, 3, 30)).is_incomplete is False
    assert make_period("day", NOW, date(2024, 3, 31)).is_incomplete is True
    assert make_period("week", NOW, date(2024, 4, 1)).is_incomplete is True
    with pytest.raises(ValueError):
        make_period("day", datetime(2024, 1, 1))
    with pytest.raises(ValueError):
        make_period("invalid", NOW)


@pytest.mark.parametrize("kind,anchor,comparison,expected", [
    ("day", date(2024, 3, 5), "same_weekday_previous_week", (date(2024, 2, 27), date(2024, 2, 27))),
    ("week", date(2024, 3, 4), "previous", (date(2024, 2, 26), date(2024, 3, 3))),
    ("week", date(2021, 1, 4), "previous", (date(2020, 12, 28), date(2021, 1, 3))),
    ("week", date(2024, 3, 4), "previous_month_daily_weekly", (date(2024, 2, 1), date(2024, 2, 29))),
    ("month", date(2024, 3, 1), "previous", (date(2024, 2, 1), date(2024, 2, 29))),
    ("month", date(2024, 2, 1), "same_month_previous_year", (date(2023, 2, 1), date(2023, 2, 28))),
    ("quarter", date(2024, 1, 1), "previous", (date(2023, 10, 1), date(2023, 12, 31))),
    ("year", date(2023, 1, 1), "previous", (date(2022, 1, 1), date(2022, 12, 31))),
    ("rolling_7", date(2024, 3, 7), "previous", (date(2024, 2, 23), date(2024, 2, 29))),
])
def test_historical_periods_follow_calendar_boundaries(kind, anchor, comparison, expected):
    now = datetime(2025, 1, 2, tzinfo=timezone.utc)
    period = make_period(kind, now, anchor)
    history = historical_periods(period, comparison, now)
    assert len(history) == 1
    assert (history[0].start_date, history[0].end_date) == expected


def test_historical_average_periods_are_individual_completed_days():
    period = make_period("day", NOW, date(2024, 3, 2))
    history = historical_periods(period, "previous_30_days", NOW)
    assert len(history) == 30
    assert history[0].start_date == date(2024, 3, 1)
    assert history[-1].start_date == date(2024, 2, 1)


def test_history_rejects_future_current_period():
    period = make_period("month", NOW, date(2024, 4, 1))
    with pytest.raises(ValueError):
        historical_periods(period, "previous", NOW)


def visit_row():
    return {
        "unique_client_count": 2,
        "value_duration_minutes": 60,
        "completed_visit_count": 2,
        "completed_minutes": 60,
        "completed_visits_without_duration": 1,
        "planned_visit_count": 3,
        "planned_minutes": 45,
        "planned_visits_without_duration": 2,
        "cancelled_visit_count": 4,
        "partial_week_planned_visit_count": 5,
        "partial_week_cancelled_visit_count": 6,
        "completed_visits_without_distance": 1,
        "completed_visits_without_value": 1,
        "distance_km": Decimal("1.23"),
        "service_value": Decimal("99.99"),
    }


def install_source(monkeypatch, role="worker", visits=None, expenses=None, failure=None):
    if visits is None:
        visits = []
    if expenses is None:
        expenses = []
    connection = Mock()
    cursor = connection.cursor.return_value
    calls = []

    def get_actor(actual_cursor, actor_id):
        calls.append("authorize")
        assert actual_cursor is cursor
        if failure is not None:
            raise failure
        return {"id": actor_id, "role": role, "is_active": True}

    def load_visits(actual_cursor, start, end, owner, summary_only=False):
        assert summary_only is True
        calls.append("visits")
        assert actual_cursor is cursor
        assert (start, end) == (date(2024, 2, 1), date(2024, 2, 29))
        return visits

    def load_expenses(actual_cursor, start, end, owner, summary_only=False):
        assert summary_only is True
        calls.append("expenses")
        assert actual_cursor is cursor
        assert (start, end) == (date(2024, 2, 1), date(2024, 2, 29))
        return expenses

    monkeypatch.setattr(reporting_source, "get_postgres_connection", Mock(return_value=connection))
    monkeypatch.setattr(reporting_source, "get_active_user", get_actor)
    visit_mock = Mock(side_effect=load_visits)
    expense_mock = Mock(side_effect=load_expenses)
    monkeypatch.setattr(reporting_source, "select_visit_report_rows", visit_mock)
    monkeypatch.setattr(reporting_source, "select_expense_report_rows", expense_mock)
    return connection, calls, visit_mock, expense_mock


def request():
    return ReportRequest(42, ReportPeriod(date(2024, 2, 1), date(2024, 2, 29), False))


@pytest.mark.parametrize("role,owner", [("admin", None), ("worker", 42)])
def test_source_authorizes_and_uses_same_read_snapshot(monkeypatch, role, owner):
    connection, calls, visits, expenses = install_source(monkeypatch, role)
    result = ReportEngine(reporting_source.PostgresReportDataSource()).generate(request())
    cursor = connection.cursor.return_value
    cursor.execute.assert_called_once_with("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
    assert calls == ["authorize", "visits", "expenses"]
    assert visits.call_args.args[3] == owner
    assert expenses.call_args.args[3] == owner
    assert result.completed_visit_count == 0
    assert result.total_amount == Decimal("0.00")
    assert result.distance_km == Decimal("0.00")
    cursor.close.assert_called_once()
    connection.close.assert_called_once()


def test_unauthorized_user_never_reads_data(monkeypatch):
    connection, calls, visits, expenses = install_source(monkeypatch, failure=PermissionError("denied"))
    with pytest.raises(PermissionError):
        ReportEngine(reporting_source.PostgresReportDataSource()).generate(request())
    assert calls == ["authorize"]
    visits.assert_not_called()
    expenses.assert_not_called()
    connection.close.assert_called_once()


def test_source_failure_is_not_converted_to_empty_result(monkeypatch):
    connection, calls, visits, expenses = install_source(monkeypatch)
    expenses.side_effect = RuntimeError("unavailable")
    with pytest.raises(RuntimeError):
        ReportEngine(reporting_source.PostgresReportDataSource()).generate(request())
    connection.close.assert_called_once()


def test_totals_match_existing_aggregates_and_are_deterministic(monkeypatch):
    visits = [visit_row(), visit_row()]
    expenses = [{"category": "company", "expense_count": 2, "total_amount": Decimal("0.10")},
                {"category": "customer", "expense_count": 1, "total_amount": Decimal("0.20")}]
    install_source(monkeypatch, visits=visits, expenses=expenses)
    engine = ReportEngine(reporting_source.PostgresReportDataSource())
    result = engine.generate(request())
    assert result == engine.generate(request())
    expected_visits = sum_visit_rows(visits)
    expected_expenses = sum_expense_rows(expenses)
    for key, value in expected_visits.items():
        assert getattr(result, key) == value
    for key, value in expected_expenses.items():
        assert getattr(result, key) == value
    assert result.service_value == Decimal("199.98")
    assert result.total_amount == Decimal("0.30")
    assert result.partial_week_planned_visit_count == 10
    assert result.cancelled_visit_count == 8
    assert result.completed_visits_without_duration == 2


def test_engine_rejects_bad_request_before_reading():
    source = Mock()
    engine = ReportEngine(source)
    with pytest.raises(ValueError):
        engine.generate(ReportRequest(True, request().period))
    with pytest.raises(ValueError):
        engine.generate(ReportRequest(1, ReportPeriod(date(2024, 1, 1), date(2025, 1, 1), False)))
    source.load.assert_not_called()


def test_engine_rejects_invalid_source_result():
    source = Mock()
    source.load.return_value = None
    with pytest.raises(ValueError):
        ReportEngine(source).generate(request())


def test_multiple_reports_share_one_authorized_snapshot(monkeypatch):
    connection, calls, visits, expenses = install_source(monkeypatch)
    results = ReportEngine(reporting_source.PostgresReportDataSource()).generate_many(
        (request(), request())
    )
    assert len(results) == 2
    assert calls == ["authorize", "visits", "expenses", "visits", "expenses"]
    connection.cursor.return_value.execute.assert_called_once_with(
        "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"
    )
    assert visits.call_count == 2
    assert expenses.call_count == 2
    connection.close.assert_called_once()


def test_multiple_reports_reject_different_actors_before_loading():
    source = Mock()
    other = ReportRequest(43, request().period)
    with pytest.raises(ValueError):
        ReportEngine(source).generate_many((request(), other))
    source.load_many.assert_not_called()
