from calendar import monthrange
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from zoneinfo import ZoneInfo

from carelog.reporting.models import ReportPeriod


MAX_PERIOD_DAYS = 366
FOUR_WEEK_HISTORY = 4
TWELVE_WEEK_HISTORY = 12
HELSINKI = ZoneInfo("Europe/Helsinki")


@dataclass(frozen=True)
class ComparisonPlan:
    current_period: ReportPeriod
    comparison_periods: tuple[ReportPeriod, ...]
    activity: str
    date_resolution: str
    truncated: bool


def make_period(kind: str, now: datetime, anchor: date | None = None,
                start_date: date | None = None, end_date: date | None = None) -> ReportPeriod:
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ValueError("Current time must be timezone aware")
    today = now.astimezone(HELSINKI).date()
    if anchor is None:
        anchor = today
    if type(anchor) is not date:
        raise ValueError("Anchor must be a date")
    try:
        if kind == "custom":
            first = start_date
            last = end_date
        elif kind == "day":
            first = anchor
            last = anchor
        elif kind == "week":
            first = anchor - timedelta(days=anchor.weekday())
            last = first + timedelta(days=6)
        elif kind == "month":
            first = date(anchor.year, anchor.month, 1)
            last = date(anchor.year, anchor.month, monthrange(anchor.year, anchor.month)[1])
        elif kind == "quarter":
            first_month = ((anchor.month - 1) // 3) * 3 + 1
            last_month = first_month + 2
            first = date(anchor.year, first_month, 1)
            last = date(anchor.year, last_month, monthrange(anchor.year, last_month)[1])
        elif kind == "year":
            first = date(anchor.year, 1, 1)
            last = date(anchor.year, 12, 31)
        elif kind in ("rolling_7", "rolling_30", "rolling_90"):
            days = {"rolling_7": 7, "rolling_30": 30, "rolling_90": 90}[kind]
            first = anchor - timedelta(days=days - 1)
            last = anchor
        else:
            raise ValueError("Unknown report period")
    except (OverflowError, TypeError) as exc:
        raise ValueError("Report period is out of range") from exc
    if type(first) is not date or type(last) is not date:
        raise ValueError("Period limits must be dates")
    if first > last:
        raise ValueError("Start date cannot be after end date")
    if (last - first).days + 1 > MAX_PERIOD_DAYS:
        raise ValueError("Report period is too long")
    status = "completed"
    if first > today:
        status = "future"
    elif last >= today:
        status = "incomplete"
    return ReportPeriod(first, last, status != "completed", kind, status)


def historical_periods(period: ReportPeriod, comparison: str, now: datetime,
                       allow_future: bool = False) -> tuple[ReportPeriod, ...]:
    """Build completed historical periods using the existing period boundaries."""
    if not isinstance(period, ReportPeriod):
        raise ValueError("Invalid report period")
    if type(allow_future) is not bool:
        raise ValueError("Invalid future period policy")
    if period.status == "future" and not allow_future:
        raise ValueError("Future report periods cannot be compared")
    anchor = period.start_date
    if period.kind in ("rolling_7", "rolling_30", "rolling_90"):
        anchor = period.end_date
    expected = make_period(period.kind, now, anchor=anchor,
                           start_date=period.start_date, end_date=period.end_date)
    if (expected.start_date != period.start_date or expected.end_date != period.end_date
            or expected.status != period.status):
        raise ValueError("Invalid completed report period")
    count = 1
    kind = period.kind
    if kind == "day":
        if comparison == "same_weekday_previous_week":
            count = 1
        elif comparison == "previous_7_days":
            count = 7
        elif comparison == "previous_30_days":
            count = 30
        elif comparison != "previous":
            raise ValueError("Unknown comparison")
    elif kind == "week":
        if comparison == "previous_4_weeks":
            count = FOUR_WEEK_HISTORY
        elif comparison == "previous_12_weeks":
            count = TWELVE_WEEK_HISTORY
        elif comparison == "previous_month_daily_weekly":
            kind = "month"
        elif comparison != "previous":
            raise ValueError("Unknown comparison")
    elif kind == "month":
        if comparison == "previous_3_months":
            count = 3
        elif comparison == "previous_6_months":
            count = 6
        elif comparison not in ("previous", "same_month_previous_year"):
            raise ValueError("Unknown comparison")
    elif comparison != "previous":
        raise ValueError("Unknown comparison")
    try:
        if comparison == "same_weekday_previous_week":
            anchor = period.start_date - timedelta(days=7)
        elif comparison == "same_month_previous_year":
            anchor = date(period.start_date.year - 1, period.start_date.month, 1)
        elif comparison == "previous_month_daily_weekly":
            month = make_period("month", now, anchor=period.start_date)
            anchor = month.start_date - timedelta(days=1)
        else:
            anchor = period.start_date - timedelta(days=1)
        results = []
        for index in range(count):
            if kind in ("custom", "rolling_7", "rolling_30", "rolling_90"):
                length = (period.end_date - period.start_date).days + 1
                first = anchor - timedelta(days=length - 1)
                result = make_period("custom", now, start_date=first, end_date=anchor)
            else:
                result = make_period(kind, now, anchor=anchor)
            results.append(result)
            if index + 1 < count:
                anchor = result.start_date - timedelta(days=1)
        return tuple(results)
    except (OverflowError, ValueError) as exc:
        raise ValueError("Historical period is out of range") from exc


def comparison_plan(period: ReportPeriod, comparison: str, now: datetime, activity: str) -> ComparisonPlan:
    if activity not in ("actual", "planned"):
        raise ValueError("Invalid comparison activity")
    history = historical_periods(period, comparison, now, activity == "planned")
    if activity == "planned" or period.status == "completed":
        return ComparisonPlan(period, history, activity, "day", False)
    today = now.astimezone(HELSINKI).date()
    elapsed_end = min(today, period.end_date)
    days = (elapsed_end - period.start_date).days + 1
    if comparison == "previous_month_daily_weekly":
        raise ValueError("Monthly normalization requires a complete week")
    comparable_days = days
    for item in history:
        length = (item.end_date - item.start_date).days + 1
        if length < comparable_days:
            comparable_days = length
    current_end = period.start_date + timedelta(days=comparable_days - 1)
    current = make_period("custom", now, start_date=period.start_date, end_date=current_end)
    periods = []
    for item in history:
        end = item.start_date + timedelta(days=comparable_days - 1)
        periods.append(make_period("custom", now, start_date=item.start_date, end_date=end))
    truncated = current_end != period.end_date or comparable_days != days
    return ComparisonPlan(current, tuple(periods), activity, "day", truncated)
