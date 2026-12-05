from calendar import monthrange
from datetime import date, datetime, timedelta
from zoneinfo import ZoneInfo

from carelog.reporting.models import ReportPeriod


MAX_PERIOD_DAYS = 366
HELSINKI = ZoneInfo("Europe/Helsinki")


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
