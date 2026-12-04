from datetime import date, datetime, timedelta, timezone

from carelog.services.exceptions import InputValidationError
from carelog.services.visits import (
    LOCAL_TIMEZONE,
    get_planned_visits,
    get_week_visits,
)


# The first and the last year of the calendar are left out: a week at the
# very edge cannot be converted to UTC.
MIN_ISO_YEAR = 2
MAX_ISO_YEAR = 9998


def get_week_start(iso_year: int, iso_week: int) -> date:

    # Returns the Monday of an ISO week. The ISO year can differ from the
    # calendar year around New Year, and only some years have a week 53.

    if type(iso_year) is not int or type(iso_week) is not int:
        raise InputValidationError("Year and week must be integers")

    if iso_year < MIN_ISO_YEAR or iso_year > MAX_ISO_YEAR:
        raise InputValidationError("Year is out of range")

    # Checked first, because a huge number raises OverflowError below.
    if iso_week < 1 or iso_week > 53:
        raise InputValidationError("Week is out of range")

    try:
        return date.fromisocalendar(iso_year, iso_week, 1)
    except ValueError as error:
        raise InputValidationError("Week does not exist in the year") from error


def get_visit_day(visit: dict) -> date | None:

    # Returns the local calendar day of a visit, or None if the visit
    # has no day yet. TIMESTAMP values come from the database in UTC
    # without a time zone, so UTC is attached before converting.

    if visit["status"] == "completed":

        # A completed visit is shown on the day it was done, never on
        # the planned day.
        if visit["completed_date"] is not None:
            return visit["completed_date"]

        if visit["started_at"] is not None:
            started_at = visit["started_at"].replace(tzinfo=timezone.utc)
            return started_at.astimezone(LOCAL_TIMEZONE).date()

        return None

    # A planned visit
    if visit["planned_date"] is not None:
        return visit["planned_date"]

    if visit["planned_at"] is not None:
        planned_at = visit["planned_at"].replace(tzinfo=timezone.utc)
        return planned_at.astimezone(LOCAL_TIMEZONE).date()

    return None


def group_visits_by_day(week_start: date, visits: list[dict]) -> tuple:

    # Returns (days, unscheduled): seven days from Monday to Sunday, also
    # the empty ones, and the visits without a day inside the week. The
    # order of the visits is kept, and the dictionaries are not changed.

    week_end = week_start + timedelta(days=6)
    days = []

    for day_number in range(7):
        day = week_start + timedelta(days=day_number)
        days.append({"date": day, "visits": []})

    unscheduled = []

    for visit in visits:
        visit_day = get_visit_day(visit)

        if visit_day is None:
            # Planned for the week, but no day chosen yet
            unscheduled.append(visit)

        elif visit_day < week_start or visit_day > week_end:
            # An old or inconsistent row whose day is outside this week.
            # It is not dropped, so the user can still see and fix it.
            unscheduled.append(visit)

        else:
            day_index = (visit_day - week_start).days
            days[day_index]["visits"].append(visit)

    return days, unscheduled


def get_week_plan(
    actor_user_id: int,
    week_start: date,
    user_id: int | None = None
) -> dict:

    # The visits are limited by get_week_visits(): a worker sees only
    # their own visits, an admin every worker's, or the worker user_id's.

    # Week start validation
    # A datetime is also a date in Python, so type() is used to reject it.

    if type(week_start) is not date:
        raise ValueError("Week start must be a date")

    if week_start.weekday() != 0:
        raise ValueError("Week start must be a Monday")

    week_end = week_start + timedelta(days=6)

    # The visits come already in order, and the order is kept inside
    # each day.
    visits = get_week_visits(actor_user_id, week_start, user_id)
    days, unscheduled = group_visits_by_day(week_start, visits)

    return {
        "week_start": week_start,
        "week_end": week_end,
        "days": days,
        "unscheduled": unscheduled,
    }


def count_visits(visits: list[dict]) -> dict:

    # Counts planned and completed visits and their known minutes.
    # Cancelled visits are not counted here.

    planned_count = 0
    completed_count = 0

    planned_minutes = 0
    completed_minutes = 0

    planned_unknown_duration_count = 0
    completed_unknown_duration_count = 0

    urgent_planned_count = 0

    for visit in visits:

        if visit["status"] == "planned":
            planned_count += 1

            # Remaining work: only known planned durations are added.
            # A missing duration is counted, not treated as 0 minutes.
            if visit["planned_duration_minutes"] is None:
                planned_unknown_duration_count += 1
            else:
                planned_minutes += visit["planned_duration_minutes"]

            # 1 = urgent
            if visit["priority"] == 1:
                urgent_planned_count += 1

        elif visit["status"] == "completed":
            completed_count += 1

            # Actual work: the planned duration is never used instead.
            if visit["duration_minutes"] is None:
                completed_unknown_duration_count += 1
            else:
                completed_minutes += visit["duration_minutes"]

    return {
        "planned_count": planned_count,
        "completed_count": completed_count,
        "total_count": planned_count + completed_count,
        "planned_minutes": planned_minutes,
        "completed_minutes": completed_minutes,
        "planned_unknown_duration_count": planned_unknown_duration_count,
        "completed_unknown_duration_count": completed_unknown_duration_count,
        "urgent_planned_count": urgent_planned_count,
    }


def get_week_summary(
    actor_user_id: int,
    week_start: date,
    user_id: int | None = None
) -> dict:

    # The visits are limited as in get_week_plan().

    # Week start validation, the same rule as in get_week_plan()

    if type(week_start) is not date:
        raise ValueError("Week start must be a date")

    if week_start.weekday() != 0:
        raise ValueError("Week start must be a Monday")

    week_end = week_start + timedelta(days=6)

    # get_week_visits() already puts planned visits in their planned
    # week and completed visits in the week they were done, and leaves
    # cancelled visits out. Each visit comes only once.

    visits = get_week_visits(actor_user_id, week_start, user_id)

    result = {"week_start": week_start, "week_end": week_end}
    result.update(count_visits(visits))

    return result


def count_cancelled_visits(visits: list[dict]) -> int:

    cancelled_count = 0

    for visit in visits:
        if visit["status"] == "cancelled":
            cancelled_count += 1

    return cancelled_count


def summarize_workers(visits: list[dict]) -> list[dict]:

    # One summary for each worker who has visits in the list, ordered by
    # name. The list is already limited to what the actor may see.

    visits_by_worker = {}
    names = []

    for visit in visits:
        worker_id = visit["user_id"]

        if worker_id not in visits_by_worker:
            visits_by_worker[worker_id] = []
            names.append((visit["worker_display_name"], worker_id))

        visits_by_worker[worker_id].append(visit)

    workers = []

    for display_name, worker_id in sorted(names):
        worker_visits = visits_by_worker[worker_id]
        worker = {"user_id": worker_id, "display_name": display_name}
        worker.update(count_visits(worker_visits))
        worker["cancelled_count"] = count_cancelled_visits(worker_visits)
        workers.append(worker)

    return workers


def get_week_report(actor_user_id: int, week_start: date) -> dict:

    # The counts of get_week_summary() with cancelled visits and the
    # distribution by day, priority and worker. Everything comes from one
    # query, with the same limits and days as get_week_plan(). total_count
    # is the number of visits in the week plan, so it leaves cancelled
    # visits out. Only recorded durations are added.

    if type(week_start) is not date:
        raise ValueError("Week start must be a date")

    if week_start.weekday() != 0:
        raise ValueError("Week start must be a Monday")

    visits = get_week_visits(actor_user_id, week_start, include_cancelled=True)

    active_visits = []

    for visit in visits:
        if visit["status"] != "cancelled":
            active_visits.append(visit)

    days, unscheduled = group_visits_by_day(week_start, active_visits)

    day_counts = []

    for day in days:
        counts = {"date": day["date"]}
        counts.update(count_visits(day["visits"]))
        day_counts.append(counts)

    # 1 = urgent, 2 = normal, 3 = low
    priority_counts = []

    for priority in (1, 2, 3):
        priority_visits = []

        for visit in active_visits:
            if visit["priority"] == priority:
                priority_visits.append(visit)

        counts = {"priority": priority}
        counts.update(count_visits(priority_visits))
        priority_counts.append(counts)

    report = {"week_start": week_start, "week_end": week_start + timedelta(days=6)}
    report.update(count_visits(active_visits))
    report["cancelled_count"] = count_cancelled_visits(visits)
    report["days"] = day_counts
    report["unscheduled"] = count_visits(unscheduled)
    report["priorities"] = priority_counts
    report["workers"] = summarize_workers(visits)

    return report


def get_overdue_planned_visits(
    actor_user_id: int,
    reference_date: date | None = None,
    user_id: int | None = None
) -> list[dict]:

    # Returns the planned visits whose day or week has already passed.
    # This only reads data; the user decides later what to do with them.
    # The visits are limited by get_planned_visits(), as in get_week_plan().

    # Reference date validation
    # Without a date, today in Helsinki is used, not the UTC date.

    if reference_date is None:
        reference_date = datetime.now(LOCAL_TIMEZONE).date()

    elif type(reference_date) is not date:
        raise InputValidationError("Reference date must be a date")

    overdue_visits = []

    visits = get_planned_visits(actor_user_id, user_id)

    for visit in visits:

        # An exact day comes first. get_visit_day() also turns an old
        # planned_at value into the local day.
        visit_day = get_visit_day(visit)

        if visit_day is not None:

            # The day has passed. A visit planned for today is not late,
            # because times of day are not compared.
            if visit_day < reference_date:
                overdue_visits.append(visit)

        elif visit["planned_week"] is not None:

            # Planned only for a week: late once the whole week has ended.
            # Written as a difference, because adding days to the last
            # week of the calendar would raise OverflowError.
            if reference_date - visit["planned_week"] > timedelta(days=6):
                overdue_visits.append(visit)

    return overdue_visits
