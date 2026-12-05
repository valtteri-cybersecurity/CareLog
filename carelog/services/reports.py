from calendar import monthrange
from datetime import date
from decimal import Decimal

from carelog.database.postgres_connection import get_postgres_connection
from carelog.database.repositories.select_expense_report_rows import (
    select_expense_report_rows,
)
from carelog.database.repositories.select_visit_report_rows import (
    select_visit_report_rows,
)
from carelog.services.exceptions import InputValidationError
from carelog.services.user_validation import (
    get_active_user,
    get_owner_filter,
    validate_user_id,
)


# Numeric columns of the aggregated visit rows
VISIT_COUNT_FIELDS = (
    "completed_visit_count",
    "completed_minutes",
    "completed_visits_without_duration",
    "planned_visit_count",
    "planned_minutes",
    "planned_visits_without_duration",
    "cancelled_visit_count",
    "partial_week_planned_visit_count",
    "partial_week_cancelled_visit_count",
    "completed_visits_without_distance",
    "completed_visits_without_value",
)
VISIT_DECIMAL_FIELDS = ("distance_km", "service_value")

# A group is listed in the work hours report if any of these is not zero
WORK_HOURS_GROUP_FIELDS = (
    "completed_visit_count",
    "planned_visit_count",
    "partial_week_planned_visit_count",
)

# Mileage and value reports cover completed visits only
COMPLETED_GROUP_FIELDS = ("completed_visit_count",)

# The client report lists a client with a visit in any status
CLIENT_GROUP_FIELDS = (
    "completed_visit_count",
    "planned_visit_count",
    "cancelled_visit_count",
    "partial_week_planned_visit_count",
    "partial_week_cancelled_visit_count",
)


def validate_report_period(start_date: date, end_date: date) -> None:

    # Both days are included. A datetime is also a date in Python, so
    # type() is used to reject it.

    if type(start_date) is not date:
        raise InputValidationError("Start date must be a date")

    if type(end_date) is not date:
        raise InputValidationError("End date must be a date")

    if start_date > end_date:
        raise InputValidationError("Start date cannot be after end date")


def sum_visit_rows(rows: list[dict]) -> dict:

    # Without rows every total is zero.
    totals = {}

    for field in VISIT_COUNT_FIELDS:
        totals[field] = 0

    for field in VISIT_DECIMAL_FIELDS:
        totals[field] = Decimal("0.00")

    for row in rows:
        for field in VISIT_COUNT_FIELDS:
            totals[field] += int(row[field])

        for field in VISIT_DECIMAL_FIELDS:
            totals[field] += row[field]

    return totals


def group_rows(rows: list[dict], id_field: str) -> list[list[dict]]:

    # The rows of each ID, in the order of the IDs
    groups = {}

    for row in rows:
        group_id = row[id_field]

        if group_id not in groups:
            groups[group_id] = []

        groups[group_id].append(row)

    ordered_groups = []

    for group_id in sorted(groups):
        ordered_groups.append(groups[group_id])

    return ordered_groups


def build_visit_groups(
    rows: list[dict],
    id_field: str,
    name_field: str,
    required_fields: tuple
) -> list[dict]:

    # The totals of each worker, service or client. A group with only
    # zeros in required_fields is left out.
    result = []

    for group in group_rows(rows, id_field):
        totals = sum_visit_rows(group)
        has_content = False

        for field in required_fields:
            if totals[field] > 0:
                has_content = True

        if has_content:
            totals[id_field] = group[0][id_field]
            totals["name"] = group[0][name_field]
            result.append(totals)

    return result


def build_work_hours_report(
    start_date: date,
    end_date: date,
    rows: list[dict]
) -> dict:

    report = sum_visit_rows(rows)
    report["start_date"] = start_date
    report["end_date"] = end_date
    report["workers"] = build_visit_groups(
        rows, "user_id", "worker_name", WORK_HOURS_GROUP_FIELDS
    )
    report["services"] = build_visit_groups(
        rows, "service_id", "service_name", WORK_HOURS_GROUP_FIELDS
    )

    return report


def build_mileage_report(
    start_date: date,
    end_date: date,
    rows: list[dict]
) -> dict:

    # The only source of kilometres is visits.distance_km. The legs of a
    # trip are already summed into it, so they are never added again. No
    # compensation is calculated: no rate is stored.
    report = sum_visit_rows(rows)
    report["start_date"] = start_date
    report["end_date"] = end_date
    report["workers"] = build_visit_groups(
        rows, "user_id", "worker_name", COMPLETED_GROUP_FIELDS
    )
    report["services"] = build_visit_groups(
        rows, "service_id", "service_name", COMPLETED_GROUP_FIELDS
    )

    return report


def build_revenue_report(
    start_date: date,
    end_date: date,
    rows: list[dict]
) -> dict:

    # The value of completed work from the hourly rate stored on each
    # visit, never from the current rate of the service. It is not invoiced
    # or paid revenue, and no VAT is applied.
    report = sum_visit_rows(rows)
    report["start_date"] = start_date
    report["end_date"] = end_date
    report["services"] = build_visit_groups(
        rows, "service_id", "service_name", COMPLETED_GROUP_FIELDS
    )
    report["clients"] = build_visit_groups(
        rows, "client_id", "client_name", COMPLETED_GROUP_FIELDS
    )
    report["workers"] = build_visit_groups(
        rows, "user_id", "worker_name", COMPLETED_GROUP_FIELDS
    )

    return report


def build_client_report(
    start_date: date,
    end_date: date,
    rows: list[dict]
) -> dict:

    # Only the ID, name and archive state of a client are reported. A
    # worker's rows hold only their own visits, so a client's totals never
    # include the work of others.
    clients = build_visit_groups(
        rows, "client_id", "client_name", CLIENT_GROUP_FIELDS
    )
    archived_ids = set()

    for row in rows:
        if row["client_archived"]:
            archived_ids.add(row["client_id"])

    for client in clients:
        client["archived"] = client["client_id"] in archived_ids

    return {"start_date": start_date, "end_date": end_date, "clients": clients}


def sum_expense_rows(rows: list[dict]) -> dict:

    totals = {"expense_count": 0, "total_amount": Decimal("0.00")}

    for row in rows:
        totals["expense_count"] += row["expense_count"]
        totals["total_amount"] += row["total_amount"]

    return totals


def build_category_totals(rows: list[dict]) -> list[dict]:

    # Only categories that have expenses, in alphabetical order
    categories = []

    for group in group_rows(rows, "category"):
        totals = sum_expense_rows(group)
        totals["category"] = group[0]["category"]
        categories.append(totals)

    return categories


def build_expense_report(
    start_date: date,
    end_date: date,
    rows: list[dict]
) -> dict:

    # Expenses cannot be cancelled or deleted, and a correction changes the
    # row itself. So every row counts once, with its current values.
    report = sum_expense_rows(rows)
    report["start_date"] = start_date
    report["end_date"] = end_date
    report["categories"] = build_category_totals(rows)
    workers = []

    for group in group_rows(rows, "user_id"):
        totals = sum_expense_rows(group)
        totals["user_id"] = group[0]["user_id"]
        totals["name"] = group[0]["worker_name"]
        totals["categories"] = build_category_totals(group)
        workers.append(totals)

    report["workers"] = workers

    return report


def load_visit_report_rows(
    actor_user_id: int,
    start_date: date,
    end_date: date
) -> list[dict]:

    # A worker's reports are built only from their own visits, an admin's
    # from the visits of every worker. Reading changes nothing.

    validate_user_id(actor_user_id)
    validate_report_period(start_date, end_date)

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        actor = get_active_user(cursor, actor_user_id)
        owner_user_id = get_owner_filter(actor, None)

        return select_visit_report_rows(
            cursor,
            start_date,
            end_date,
            owner_user_id
        )

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


def get_work_hours_report(
    actor_user_id: int,
    start_date: date,
    end_date: date
) -> dict:

    rows = load_visit_report_rows(actor_user_id, start_date, end_date)

    return build_work_hours_report(start_date, end_date, rows)


def get_mileage_report(
    actor_user_id: int,
    start_date: date,
    end_date: date
) -> dict:

    rows = load_visit_report_rows(actor_user_id, start_date, end_date)

    return build_mileage_report(start_date, end_date, rows)


def load_expense_report_rows(
    actor_user_id: int,
    start_date: date,
    end_date: date
) -> list[dict]:

    # A worker's report is built only from their own expenses, an admin's
    # from the expenses of every worker.

    validate_user_id(actor_user_id)
    validate_report_period(start_date, end_date)

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        actor = get_active_user(cursor, actor_user_id)
        owner_user_id = get_owner_filter(actor, None)

        return select_expense_report_rows(
            cursor,
            start_date,
            end_date,
            owner_user_id
        )

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


def get_expense_report(
    actor_user_id: int,
    start_date: date,
    end_date: date
) -> dict:

    rows = load_expense_report_rows(actor_user_id, start_date, end_date)

    return build_expense_report(start_date, end_date, rows)


def get_revenue_report(
    actor_user_id: int,
    start_date: date,
    end_date: date
) -> dict:

    rows = load_visit_report_rows(actor_user_id, start_date, end_date)

    return build_revenue_report(start_date, end_date, rows)


def get_client_report(
    actor_user_id: int,
    start_date: date,
    end_date: date
) -> dict:

    rows = load_visit_report_rows(actor_user_id, start_date, end_date)

    return build_client_report(start_date, end_date, rows)


def get_month_limits(year: int, month: int) -> tuple[date, date]:

    # The first and the last day of a calendar month

    if type(year) is not int:
        raise InputValidationError("Year must be an integer")

    if type(month) is not int:
        raise InputValidationError("Month must be an integer")

    if year < date.min.year or year > date.max.year:
        raise InputValidationError("Year is out of range")

    if month < 1 or month > 12:
        raise InputValidationError("Month must be between 1 and 12")

    day_count = monthrange(year, month)[1]

    return date(year, month, 1), date(year, month, day_count)


def get_monthly_summary(actor_user_id: int, year: int, month: int) -> dict:

    # The reports of one month, built by the same functions as the single
    # reports, so the numbers always agree. No difference between service
    # value and expenses is given: the value is not invoiced money, VAT is
    # unknown, and re-charged customer expenses are not part of it.

    validate_user_id(actor_user_id)
    start_date, end_date = get_month_limits(year, month)

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        actor = get_active_user(cursor, actor_user_id)
        owner_user_id = get_owner_filter(actor, None)

        visit_rows = select_visit_report_rows(
            cursor,
            start_date,
            end_date,
            owner_user_id
        )
        expense_rows = select_expense_report_rows(
            cursor,
            start_date,
            end_date,
            owner_user_id
        )

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()

    return {
        "year": year,
        "month": month,
        "start_date": start_date,
        "end_date": end_date,
        "work_hours": build_work_hours_report(start_date, end_date, visit_rows),
        "mileage": build_mileage_report(start_date, end_date, visit_rows),
        "expenses": build_expense_report(start_date, end_date, expense_rows),
        "revenue": build_revenue_report(start_date, end_date, visit_rows),
    }
