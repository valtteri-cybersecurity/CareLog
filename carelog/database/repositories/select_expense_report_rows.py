from datetime import date

from psycopg import Cursor


def select_expense_report_rows(
    cursor: Cursor,
    start_date: date,
    end_date: date,
    owner_user_id: int | None = None
) -> list[dict]:

    # One aggregated row for every expense owner and category in the period.
    # Both limit days are included. Visits are not joined, so each expense
    # is counted exactly once. Of users only id and display_name are read.
    sql = """
        SELECT
            e.user_id,
            u.display_name AS worker_name,
            e.category,
            COUNT(*) AS expense_count,
            SUM(e.amount) AS total_amount
        FROM expenses AS e
        JOIN users AS u ON u.id = e.user_id
        WHERE e.expense_date >= %s
          AND e.expense_date <= %s
    """

    values = [start_date, end_date]

    # The owner of the expense, not the worker of the visit
    if owner_user_id is not None:
        sql += " AND e.user_id = %s"
        values.append(owner_user_id)

    sql += """
        GROUP BY e.user_id, u.display_name, e.category
        ORDER BY e.user_id, e.category
    """

    cursor.execute(sql, tuple(values))

    results = cursor.fetchall()
    rows = []

    for result in results:
        row = {}

        for index, column in enumerate(cursor.description):
            column_name = column[0]
            row[column_name] = result[index]

        rows.append(row)

    return rows
