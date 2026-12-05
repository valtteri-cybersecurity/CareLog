from datetime import date
from decimal import Decimal

import pytest

from fastapi import status

from carelog.database.repositories.insert_expense import insert_expense as real_insert_expense
from carelog.database.repositories.update_expense import (
    update_expense_record as real_update_expense_record,
)
from carelog.services.expenses import add_expense
from tests.postgres_helpers import insert_visit


EXPENSES_URL = "/api/v1/expenses"

EXPECTED_EXPENSE_FIELDS = {
    "id",
    "user_id",
    "visit_id",
    "expense_date",
    "amount",
    "category",
    "description",
}

EXPENSE_ROWS_SQL = """
    SELECT
        id,
        user_id,
        visit_id,
        expense_date,
        amount,
        category,
        description,
        created_by_user_id,
        updated_by_user_id,
        updated_at
    FROM expenses
    ORDER BY id
"""


@pytest.fixture
def expenses_api_database(
    migrated_cursor, connect_to_test_postgres, monkeypatch
):
    database = migrated_cursor.connection.info.dbname

    def get_test_connection():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr("carelog.services.expenses.get_postgres_connection", get_test_connection)


def add_expense_row(
    actor_id, expense_date, amount, category, visit_id=None, description=None, user_id=None
):
    return add_expense(
        actor_id,
        expense_date,
        amount,
        category,
        visit_id=visit_id,
        description=description,
        user_id=user_id,
    )


def collect_ids(expenses):
    ids = []

    for expense in expenses:
        ids.append(expense["id"])

    return ids


def pick_ids(ids, indexes):
    picked = []

    for index in indexes:
        picked.append(ids[index])

    return picked


def read_expense_rows(cursor):
    cursor.execute(EXPENSE_ROWS_SQL)
    return cursor.fetchall()


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_list_expenses_success(api_client, as_user, expenses_api_database, user_ids, role):
    # Arrange
    expense_id = add_expense_row(
        user_ids["worker"], date(2026, 11, 18), Decimal("35.80"), "company", description="Parking"
    )

    # Act
    with as_user(user_ids[role]):
        response = api_client.get(EXPENSES_URL)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    assert response.json() == [
        {
            "id": expense_id,
            "user_id": user_ids["worker"],
            "visit_id": None,
            "expense_date": "2026-11-18",
            "amount": "35.80",
            "category": "company",
            "description": "Parking",
        }
    ]


def test_list_expenses_omits_internal_fields(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    visit_id = insert_visit(migrated_cursor, user_ids["worker"])
    add_expense_row(
        user_ids["worker"], date(2026, 11, 18), Decimal("20.00"), "customer", visit_id=visit_id
    )

    with as_user(user_ids["admin"]):
        response = api_client.get(EXPENSES_URL)

    assert response.status_code == status.HTTP_200_OK
    assert set(response.json()[0]) == EXPECTED_EXPENSE_FIELDS
    assert response.json()[0]["visit_id"] == visit_id


def test_list_expenses_orders_by_date_then_id(
    api_client, as_user, expenses_api_database, user_ids
):
    # Arrange: the latest date is added first, two rows share the earliest date
    late_id = add_expense_row(user_ids["worker"], date(2026, 11, 20), Decimal("5.00"), "company")
    first_id = add_expense_row(user_ids["worker"], date(2026, 11, 10), Decimal("6.00"), "company")
    second_id = add_expense_row(user_ids["worker"], date(2026, 11, 10), Decimal("7.00"), "company")

    # Act
    with as_user(user_ids["worker"]):
        response = api_client.get(EXPENSES_URL)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    assert collect_ids(response.json()) == [first_id, second_id, late_id]


def test_list_expenses_empty(api_client, as_user, expenses_api_database, user_ids):
    with as_user(user_ids["admin"]):
        response = api_client.get(EXPENSES_URL)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == []


@pytest.mark.parametrize(
    "query, expected_indexes",
    [
        ({"start_date": "2026-11-01", "end_date": "2026-11-30"}, [1, 2, 3]),
        ({"start_date": "2026-11-01"}, [1, 2, 3, 4]),
        ({"end_date": "2026-11-30"}, [0, 1, 2, 3]),
        ({"start_date": "2026-11-01", "end_date": "2026-11-01"}, [1]),
        ({"start_date": "2026-11-15", "end_date": "2026-11-15"}, [2]),
        ({"start_date": "2026-12-02"}, []),
    ],
)
def test_list_expenses_date_filters_are_inclusive(
    api_client, as_user, expenses_api_database, user_ids, query, expected_indexes
):
    # Arrange: one expense on each day, the limit days are included
    days = [
        date(2026, 10, 31),
        date(2026, 11, 1),
        date(2026, 11, 15),
        date(2026, 11, 30),
        date(2026, 12, 1),
    ]
    ids = []

    for day in days:
        ids.append(add_expense_row(user_ids["worker"], day, Decimal("10.00"), "company"))

    # Act
    with as_user(user_ids["worker"]):
        response = api_client.get(EXPENSES_URL, params=query)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    assert collect_ids(response.json()) == pick_ids(ids, expected_indexes)


def test_list_expenses_filters_by_category(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    # Arrange
    visit_id = insert_visit(migrated_cursor, user_ids["worker"])
    company_id = add_expense_row(user_ids["worker"], date(2026, 11, 18), Decimal("8.00"), "company")
    customer_id = add_expense_row(
        user_ids["worker"], date(2026, 11, 18), Decimal("9.00"), "customer", visit_id=visit_id
    )

    # Act
    with as_user(user_ids["worker"]):
        customer_response = api_client.get(EXPENSES_URL, params={"category": "customer"})
        company_response = api_client.get(EXPENSES_URL, params={"category": "company"})

    # Assert
    assert customer_response.status_code == status.HTTP_200_OK
    assert collect_ids(customer_response.json()) == [customer_id]
    assert company_response.status_code == status.HTTP_200_OK
    assert collect_ids(company_response.json()) == [company_id]


def test_list_expenses_combines_date_and_category_filters(
    api_client, as_user, expenses_api_database, user_ids
):
    # Arrange
    add_expense_row(user_ids["worker"], date(2026, 11, 10), Decimal("1.00"), "company")
    matching_id = add_expense_row(user_ids["worker"], date(2026, 11, 12), Decimal("2.00"), "company")
    add_expense_row(user_ids["worker"], date(2026, 11, 14), Decimal("3.00"), "company")

    # Act
    with as_user(user_ids["worker"]):
        response = api_client.get(
            EXPENSES_URL,
            params={"start_date": "2026-11-11", "end_date": "2026-11-13", "category": "company"},
        )

    # Assert
    assert response.status_code == status.HTTP_200_OK
    assert collect_ids(response.json()) == [matching_id]


@pytest.mark.parametrize(
    "query",
    [
        {"category": "other"},
        {"category": ""},
        {"category": "Customer"},
        {"start_date": "2026-13-01"},
        {"start_date": "2026/11/01"},
        {"start_date": "yesterday"},
        {"end_date": "2026-02-30"},
        {"start_date": "2026-11-30", "end_date": "2026-11-01"},
    ],
)
def test_list_expenses_rejects_invalid_filters(
    api_client, as_user, expenses_api_database, user_ids, query
):
    add_expense_row(user_ids["worker"], date(2026, 11, 18), Decimal("10.00"), "company")

    with as_user(user_ids["worker"]):
        response = api_client.get(EXPENSES_URL, params=query)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


def test_list_expenses_worker_sees_only_own_expenses(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    # Arrange: the worker's visit holds an expense owned by another worker.
    # The worker is the worker of the visit, but not the owner of the expense.
    worker_id = user_ids["worker"]
    other_worker_id = user_ids["other_worker"]
    admin_id = user_ids["admin"]
    day = date(2026, 11, 18)

    visit_id = insert_visit(migrated_cursor, worker_id)
    worker_expense_id = add_expense_row(worker_id, day, Decimal("10.00"), "company")
    other_expense_id = add_expense_row(other_worker_id, day, Decimal("11.00"), "company")
    admin_expense_id = add_expense_row(
        admin_id, day, Decimal("12.00"), "customer", visit_id=visit_id, user_id=other_worker_id
    )

    # Act
    with as_user(worker_id):
        worker_response = api_client.get(EXPENSES_URL)

    with as_user(other_worker_id):
        other_response = api_client.get(EXPENSES_URL)

    with as_user(admin_id):
        admin_response = api_client.get(EXPENSES_URL)

    # Assert
    assert worker_response.status_code == status.HTTP_200_OK
    assert collect_ids(worker_response.json()) == [worker_expense_id]

    assert other_response.status_code == status.HTTP_200_OK
    assert collect_ids(other_response.json()) == [other_expense_id, admin_expense_id]
    assert other_response.json()[1]["user_id"] == other_worker_id

    assert admin_response.status_code == status.HTTP_200_OK
    assert collect_ids(admin_response.json()) == [
        worker_expense_id,
        other_expense_id,
        admin_expense_id,
    ]


def test_list_expenses_ignores_user_and_actor_query_params(
    api_client, as_user, expenses_api_database, user_ids
):
    # Arrange
    worker_id = user_ids["worker"]
    other_worker_id = user_ids["other_worker"]
    admin_id = user_ids["admin"]
    day = date(2026, 11, 18)

    worker_expense_id = add_expense_row(worker_id, day, Decimal("10.00"), "company")
    other_expense_id = add_expense_row(other_worker_id, day, Decimal("11.00"), "company")

    # Act
    with as_user(worker_id):
        worker_response = api_client.get(
            EXPENSES_URL,
            params={"user_id": other_worker_id, "actor_user_id": admin_id},
        )

    with as_user(admin_id):
        admin_response = api_client.get(EXPENSES_URL, params={"user_id": worker_id})

    # Assert: the extra query values do not widen or narrow the access
    assert worker_response.status_code == status.HTTP_200_OK
    assert collect_ids(worker_response.json()) == [worker_expense_id]

    assert admin_response.status_code == status.HTTP_200_OK
    assert collect_ids(admin_response.json()) == [worker_expense_id, other_expense_id]


@pytest.mark.parametrize("amount, expected", [
    (Decimal("0.01"), "0.01"),
    (Decimal("35.80"), "35.80"),
    (Decimal("99999999.99"), "99999999.99"),
])
def test_list_expenses_amount_is_exact_decimal_string(
    api_client, as_user, expenses_api_database, user_ids, amount, expected
):
    add_expense_row(user_ids["worker"], date(2026, 11, 18), amount, "company")

    with as_user(user_ids["worker"]):
        response = api_client.get(EXPENSES_URL)

    assert response.status_code == status.HTTP_200_OK
    assert response.json()[0]["amount"] == expected


def test_list_expenses_unknown_user(api_client, as_user, expenses_api_database, user_ids):
    unknown_user_id = max(user_ids.values()) + 1

    with as_user(unknown_user_id):
        response = api_client.get(EXPENSES_URL)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_list_expenses_inactive_user(api_client, as_user, expenses_api_database, user_ids):
    with as_user(user_ids["inactive"]):
        response = api_client.get(EXPENSES_URL)

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_list_expenses_unauthenticated(api_client, monkeypatch):
    def no_settings(path):
        return {}

    monkeypatch.setattr(
        "carelog.api.dependencies.dotenv_values",
        no_settings,
    )

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr(
        "carelog.api.v1.routers.expenses.get_expenses",
        unexpected_service_call,
    )

    response = api_client.get(EXPENSES_URL)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_list_expenses_reading_changes_nothing(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    # Arrange
    visit_id = insert_visit(migrated_cursor, user_ids["worker"])
    add_expense_row(
        user_ids["worker"], date(2026, 11, 18), Decimal("20.00"), "customer", visit_id=visit_id
    )
    add_expense_row(
        user_ids["worker"], date(2026, 11, 19), Decimal("3.50"), "company", description="Bus"
    )
    rows_before = read_expense_rows(migrated_cursor)

    # Act
    with as_user(user_ids["admin"]):
        response = api_client.get(EXPENSES_URL)

    rows_after = read_expense_rows(migrated_cursor)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    assert len(rows_before) == 2
    assert rows_after == rows_before


def test_list_expenses_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()
    operation = document["paths"][EXPENSES_URL]["get"]

    parameter_names = []

    for parameter in operation["parameters"]:
        parameter_names.append(parameter["name"])

    # The actor comes from the authentication, never from a query parameter
    assert sorted(parameter_names) == ["category", "end_date", "start_date"]

    responses = operation["responses"]

    success_schema = responses["200"]["content"]["application/json"]["schema"]
    assert success_schema["type"] == "array"
    assert success_schema["items"]["$ref"].endswith("/ExpenseResponse")

    schema_401 = responses["401"]["content"]["application/json"]["schema"]
    assert schema_401["$ref"].endswith("/AuthenticationRequiredResponse")

    schema_403 = responses["403"]["content"]["application/json"]["schema"]
    assert schema_403["$ref"].endswith("/ForbiddenResponse")

    schema_422 = responses["422"]["content"]["application/json"]["schema"]
    assert schema_422["$ref"].endswith("/InvalidInputResponse")

    expense_model = document["components"]["schemas"]["ExpenseResponse"]
    assert set(expense_model["properties"]) == EXPECTED_EXPENSE_FIELDS

    authentication = document["components"]["schemas"]["AuthenticationRequiredResponse"]
    assert authentication["properties"]["detail"]["const"] == "Authentication required"

    forbidden = document["components"]["schemas"]["ForbiddenResponse"]
    assert forbidden["properties"]["detail"]["const"] == "Forbidden"

    invalid_input = document["components"]["schemas"]["InvalidInputResponse"]
    assert invalid_input["properties"]["detail"]["const"] == "Invalid input"


# CREATE EXPENSE TESTS

EXPENSE_COUNT_SQL = "SELECT COUNT(*) FROM expenses"

EXPENSE_STORED_SQL = """
    SELECT
        user_id,
        created_by_user_id,
        updated_by_user_id,
        visit_id,
        expense_date,
        amount::text,
        category,
        description
    FROM expenses
    WHERE id = %s
"""

SECRET_DESCRIPTION = "Secret note 4711"


def make_body(**fields):
    body = {"expense_date": "2026-11-18", "amount": "35.80", "category": "company"}

    for key in fields:
        body[key] = fields[key]

    return body


def post_expense(api_client, body):
    return api_client.post(EXPENSES_URL, json=body)


def count_expenses(cursor):
    cursor.execute(EXPENSE_COUNT_SQL)
    return cursor.fetchone()[0]


def read_stored_expense(cursor, expense_id):
    cursor.execute(EXPENSE_STORED_SQL, (expense_id,))
    return cursor.fetchone()


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_create_expense_success(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, role
):
    with as_user(user_ids[role]):
        response = post_expense(api_client, make_body(description="Parking"))

    assert response.status_code == status.HTTP_201_CREATED
    assert set(response.json()) == {"id"}

    expense_id = response.json()["id"]

    assert read_stored_expense(migrated_cursor, expense_id) == (
        user_ids[role],
        user_ids[role],
        None,
        None,
        date(2026, 11, 18),
        "35.80",
        "company",
        "Parking",
    )


def test_create_customer_expense_on_own_visit(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    visit_id = insert_visit(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["worker"]):
        response = post_expense(
            api_client,
            make_body(category="customer", amount="20.00", visit_id=visit_id),
        )

    assert response.status_code == status.HTTP_201_CREATED

    stored = read_stored_expense(migrated_cursor, response.json()["id"])

    assert stored[0] == user_ids["worker"]
    assert stored[1] == user_ids["worker"]
    assert stored[3] == visit_id
    assert stored[5] == "20.00"
    assert stored[6] == "customer"


def test_admin_links_other_workers_visit_and_stays_owner(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    visit_id = insert_visit(migrated_cursor, user_ids["worker"])

    with as_user(user_ids["admin"]):
        response = post_expense(
            api_client,
            make_body(category="customer", visit_id=visit_id),
        )

    assert response.status_code == status.HTTP_201_CREATED

    stored = read_stored_expense(migrated_cursor, response.json()["id"])

    assert stored[0] == user_ids["admin"]
    assert stored[1] == user_ids["admin"]
    assert stored[3] == visit_id


@pytest.mark.parametrize("visit_status", ["planned", "completed", "cancelled"])
def test_create_customer_expense_on_visit_of_any_status(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, visit_status
):
    visit_id = insert_visit(migrated_cursor, user_ids["worker"])
    migrated_cursor.execute(
        "UPDATE visits SET status = %s WHERE id = %s",
        (visit_status, visit_id),
    )

    with as_user(user_ids["worker"]):
        response = post_expense(
            api_client,
            make_body(category="customer", visit_id=visit_id),
        )

    assert response.status_code == status.HTTP_201_CREATED


@pytest.mark.parametrize(
    "field, value",
    [
        ("user_id", 2),
        ("id", 999),
        ("created_by_user_id", 2),
        ("updated_by_user_id", 2),
        ("updated_at", "2026-11-18T10:00:00"),
        ("client_id", 1),
    ],
)
def test_create_expense_rejects_extra_fields(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, field, value
):
    with as_user(user_ids["worker"]):
        response = post_expense(api_client, make_body(**{field: value}))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_expenses(migrated_cursor) == 0


@pytest.mark.parametrize(
    "amount",
    [
        "0",
        "0.00",
        "-1.00",
        "-0.01",
        "1.001",
        "100000000.00",
        "1e400",
        "NaN",
        "Infinity",
        "-Infinity",
        "abc",
        "",
        True,
        None,
    ],
)
def test_create_expense_rejects_invalid_amount(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, amount
):
    with as_user(user_ids["worker"]):
        response = post_expense(api_client, make_body(amount=amount))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_expenses(migrated_cursor) == 0


@pytest.mark.parametrize("raw_amount", ["NaN", "Infinity", "-Infinity"])
def test_create_expense_rejects_raw_json_non_finite_amount(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, raw_amount
):
    raw_body = (
        '{"expense_date": "2026-11-18", "amount": ' + raw_amount + ', "category": "company"}'
    )

    with as_user(user_ids["worker"]):
        response = api_client.post(
            EXPENSES_URL,
            content=raw_body,
            headers={"Content-Type": "application/json"},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_expenses(migrated_cursor) == 0


@pytest.mark.parametrize("field", ["expense_date", "amount", "category"])
def test_create_expense_rejects_missing_field(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, field
):
    body = make_body()
    del body[field]

    with as_user(user_ids["worker"]):
        response = post_expense(api_client, body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_expenses(migrated_cursor) == 0


@pytest.mark.parametrize(
    "expense_date",
    [
        "2026-02-30",
        "2026/11/18",
        "not-a-date",
        None,
        "2026-11-18T10:00:00",
        "2999-01-01",
    ],
)
def test_create_expense_rejects_invalid_date(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, expense_date
):
    with as_user(user_ids["worker"]):
        response = post_expense(api_client, make_body(expense_date=expense_date))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_expenses(migrated_cursor) == 0


@pytest.mark.parametrize("category", ["Customer", "other", "", "   ", None, 123])
def test_create_expense_rejects_invalid_category(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, category
):
    with as_user(user_ids["worker"]):
        response = post_expense(api_client, make_body(category=category))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_expenses(migrated_cursor) == 0


@pytest.mark.parametrize("visit_id", [None, "missing"])
def test_create_customer_expense_requires_visit(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, visit_id
):
    body = make_body(category="customer")

    if visit_id is None:
        body["visit_id"] = None

    with as_user(user_ids["worker"]):
        response = post_expense(api_client, body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_expenses(migrated_cursor) == 0


@pytest.mark.parametrize("visit_id", [0, -1, "1", True, 1.5, 2147483648])
def test_create_expense_rejects_invalid_visit_id(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, visit_id
):
    with as_user(user_ids["worker"]):
        response = post_expense(api_client, make_body(visit_id=visit_id))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_expenses(migrated_cursor) == 0


def test_create_expense_missing_and_other_workers_visit_give_same_404(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    other_visit_id = insert_visit(migrated_cursor, user_ids["other_worker"])

    with as_user(user_ids["worker"]):
        missing_response = post_expense(
            api_client,
            make_body(category="customer", visit_id=999999),
        )
        other_response = post_expense(
            api_client,
            make_body(category="customer", visit_id=other_visit_id),
        )

    assert missing_response.status_code == status.HTTP_404_NOT_FOUND
    assert missing_response.json() == {"detail": "Visit not found"}
    assert other_response.status_code == missing_response.status_code
    assert other_response.json() == missing_response.json()
    assert count_expenses(migrated_cursor) == 0


@pytest.mark.parametrize(
    "description, expected",
    [
        ("  Parking  ", "Parking"),
        ("   ", None),
        (None, None),
    ],
    ids=["trimmed", "blank", "null"],
)
def test_create_expense_description_values(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, description, expected
):
    with as_user(user_ids["worker"]):
        response = post_expense(api_client, make_body(description=description))

    assert response.status_code == status.HTTP_201_CREATED

    stored = read_stored_expense(migrated_cursor, response.json()["id"])

    assert stored[7] == expected


def test_create_expense_description_length_limit(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    with as_user(user_ids["worker"]):
        accepted = post_expense(api_client, make_body(description="a" * 255))
        rejected = post_expense(api_client, make_body(description="a" * 256))

    assert accepted.status_code == status.HTTP_201_CREATED
    assert rejected.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert rejected.json() == {"detail": "Invalid input"}
    assert count_expenses(migrated_cursor) == 1


@pytest.mark.parametrize("escaped_text", ["Par\\u0000king", "Par\\ud800king"])
def test_create_expense_rejects_null_character_and_lone_surrogate(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, escaped_text
):
    raw_body = (
        '{"expense_date": "2026-11-18", "amount": "35.80", "category": "company", '
        '"description": "' + escaped_text + '"}'
    )

    with as_user(user_ids["worker"]):
        response = api_client.post(
            EXPENSES_URL,
            content=raw_body,
            headers={"Content-Type": "application/json"},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert count_expenses(migrated_cursor) == 0


def test_create_expense_unknown_user(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    unknown_user_id = max(user_ids.values()) + 1

    with as_user(unknown_user_id):
        response = post_expense(api_client, make_body())

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}
    assert count_expenses(migrated_cursor) == 0


def test_create_expense_inactive_user(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    with as_user(user_ids["inactive"]):
        response = post_expense(api_client, make_body())

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}
    assert count_expenses(migrated_cursor) == 0


def test_create_expense_unauthenticated(api_client, monkeypatch, migrated_cursor):
    def no_settings(path):
        return {}

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", no_settings)
    monkeypatch.setattr("carelog.api.v1.routers.expenses.add_expense", unexpected_service_call)

    response = post_expense(api_client, make_body())

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_create_expense_rolls_back_when_insert_fails_after_insert(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, monkeypatch
):
    visit_id = insert_visit(migrated_cursor, user_ids["worker"])

    def insert_then_fail(cursor, *args, **kwargs):
        real_insert_expense(cursor, *args, **kwargs)
        raise RuntimeError("Simulated failure after insert")

    monkeypatch.setattr("carelog.services.expenses.insert_expense", insert_then_fail)

    with as_user(user_ids["worker"]):
        with pytest.raises(RuntimeError):
            post_expense(api_client, make_body(category="customer", visit_id=visit_id))

    assert count_expenses(migrated_cursor) == 0


def test_create_expense_errors_never_echo_description(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, caplog
):
    other_visit_id = insert_visit(migrated_cursor, user_ids["other_worker"])

    with as_user(user_ids["worker"]):
        visit_response = post_expense(
            api_client,
            make_body(category="customer", visit_id=other_visit_id, description=SECRET_DESCRIPTION),
        )
        amount_response = post_expense(
            api_client,
            make_body(amount="0.00", description=SECRET_DESCRIPTION),
        )

    assert visit_response.status_code == status.HTTP_404_NOT_FOUND
    assert amount_response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert SECRET_DESCRIPTION not in visit_response.text
    assert SECRET_DESCRIPTION not in amount_response.text
    assert SECRET_DESCRIPTION not in caplog.text


def test_create_expense_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()
    operation = document["paths"][EXPENSES_URL]["post"]

    body_schema = operation["requestBody"]["content"]["application/json"]["schema"]
    assert body_schema["$ref"].endswith("/ExpenseCreate")

    responses = operation["responses"]

    created_schema = responses["201"]["content"]["application/json"]["schema"]
    assert created_schema["$ref"].endswith("/ExpenseCreateResponse")

    schema_401 = responses["401"]["content"]["application/json"]["schema"]
    assert schema_401["$ref"].endswith("/AuthenticationRequiredResponse")

    schema_403 = responses["403"]["content"]["application/json"]["schema"]
    assert schema_403["$ref"].endswith("/ForbiddenResponse")

    schema_404 = responses["404"]["content"]["application/json"]["schema"]
    assert schema_404["$ref"].endswith("/VisitNotFoundResponse")

    schema_422 = responses["422"]["content"]["application/json"]["schema"]
    assert schema_422["$ref"].endswith("/InvalidInputResponse")

    create_model = document["components"]["schemas"]["ExpenseCreate"]
    assert set(create_model["properties"]) == {
        "expense_date",
        "amount",
        "category",
        "visit_id",
        "description",
    }
    assert create_model["additionalProperties"] is False

    response_model = document["components"]["schemas"]["ExpenseCreateResponse"]
    assert set(response_model["properties"]) == {"id"}

    not_found = document["components"]["schemas"]["VisitNotFoundResponse"]
    assert not_found["properties"]["detail"]["const"] == "Visit not found"


# READ EXPENSE TESTS


def expense_url(expense_id):
    return f"{EXPENSES_URL}/{expense_id}"


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_read_expense_success(
    api_client, as_user, expenses_api_database, user_ids, role
):
    expense_id = add_expense_row(
        user_ids["worker"], date(2026, 11, 18), Decimal("35.80"), "company", description="Parking"
    )

    with as_user(user_ids[role]):
        response = api_client.get(expense_url(expense_id))

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {
        "id": expense_id,
        "user_id": user_ids["worker"],
        "visit_id": None,
        "expense_date": "2026-11-18",
        "amount": "35.80",
        "category": "company",
        "description": "Parking",
    }


def test_read_customer_expense_with_visit(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    visit_id = insert_visit(migrated_cursor, user_ids["worker"])
    expense_id = add_expense_row(
        user_ids["worker"], date(2026, 11, 18), Decimal("20.00"), "customer", visit_id=visit_id
    )

    with as_user(user_ids["worker"]):
        response = api_client.get(expense_url(expense_id))

    assert response.status_code == status.HTTP_200_OK
    assert set(response.json()) == EXPECTED_EXPENSE_FIELDS
    assert response.json()["visit_id"] == visit_id
    assert response.json()["category"] == "customer"
    assert response.json()["amount"] == "20.00"


def test_read_expense_admin_reads_any_worker_expense(
    api_client, as_user, expenses_api_database, user_ids
):
    other_expense_id = add_expense_row(
        user_ids["other_worker"], date(2026, 11, 18), Decimal("11.00"), "company"
    )

    with as_user(user_ids["admin"]):
        response = api_client.get(expense_url(other_expense_id))

    assert response.status_code == status.HTTP_200_OK
    assert response.json()["id"] == other_expense_id
    assert response.json()["user_id"] == user_ids["other_worker"]


def test_read_expense_missing_and_other_workers_give_same_404(
    api_client, as_user, expenses_api_database, user_ids
):
    other_expense_id = add_expense_row(
        user_ids["other_worker"], date(2026, 11, 18), Decimal("11.00"), "company"
    )

    with as_user(user_ids["worker"]):
        missing_response = api_client.get(expense_url(999999))
        other_response = api_client.get(expense_url(other_expense_id))

    assert missing_response.status_code == status.HTTP_404_NOT_FOUND
    assert missing_response.json() == {"detail": "Expense not found"}
    assert other_response.status_code == missing_response.status_code
    assert other_response.json() == missing_response.json()


def test_read_expense_visit_worker_who_is_not_owner_gets_404(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    # The worker owns the visit, the other worker owns the expense
    worker_id = user_ids["worker"]
    other_worker_id = user_ids["other_worker"]
    visit_id = insert_visit(migrated_cursor, worker_id)
    expense_id = add_expense_row(
        user_ids["admin"],
        date(2026, 11, 18),
        Decimal("12.00"),
        "customer",
        visit_id=visit_id,
        user_id=other_worker_id,
    )

    with as_user(worker_id):
        visit_worker_response = api_client.get(expense_url(expense_id))

    with as_user(other_worker_id):
        owner_response = api_client.get(expense_url(expense_id))

    assert visit_worker_response.status_code == status.HTTP_404_NOT_FOUND
    assert visit_worker_response.json() == {"detail": "Expense not found"}
    assert owner_response.status_code == status.HTTP_200_OK
    assert owner_response.json()["id"] == expense_id


@pytest.mark.parametrize("expense_id", ["0", "-1", "2147483648", "abc", "1.5"])
def test_read_expense_rejects_invalid_id(
    api_client, as_user, expenses_api_database, user_ids, expense_id
):
    with as_user(user_ids["admin"]):
        response = api_client.get(f"{EXPENSES_URL}/{expense_id}")

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


def test_read_expense_actor_and_user_params_do_not_widen_access(
    api_client, as_user, expenses_api_database, user_ids
):
    worker_id = user_ids["worker"]
    other_worker_id = user_ids["other_worker"]
    admin_id = user_ids["admin"]
    day = date(2026, 11, 18)

    own_expense_id = add_expense_row(worker_id, day, Decimal("10.00"), "company")
    other_expense_id = add_expense_row(other_worker_id, day, Decimal("11.00"), "company")

    with as_user(worker_id):
        own_response = api_client.get(
            expense_url(own_expense_id),
            params={"actor_user_id": admin_id, "user_id": other_worker_id},
        )
        other_response = api_client.get(
            expense_url(other_expense_id),
            params={"user_id": worker_id, "actor_user_id": admin_id},
        )

    with as_user(admin_id):
        admin_response = api_client.get(
            expense_url(other_expense_id),
            params={"user_id": worker_id},
        )

    assert own_response.status_code == status.HTTP_200_OK
    assert own_response.json()["id"] == own_expense_id
    assert other_response.status_code == status.HTTP_404_NOT_FOUND
    assert other_response.json() == {"detail": "Expense not found"}
    assert admin_response.status_code == status.HTTP_200_OK
    assert admin_response.json()["id"] == other_expense_id


def test_read_expense_unknown_user(
    api_client, as_user, expenses_api_database, user_ids
):
    expense_id = add_expense_row(user_ids["worker"], date(2026, 11, 18), Decimal("10.00"), "company")
    unknown_user_id = max(user_ids.values()) + 1

    with as_user(unknown_user_id):
        response = api_client.get(expense_url(expense_id))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_read_expense_inactive_user(
    api_client, as_user, expenses_api_database, user_ids
):
    expense_id = add_expense_row(user_ids["worker"], date(2026, 11, 18), Decimal("10.00"), "company")

    with as_user(user_ids["inactive"]):
        response = api_client.get(expense_url(expense_id))

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_read_expense_unauthenticated(
    api_client, expenses_api_database, user_ids, monkeypatch
):
    expense_id = add_expense_row(user_ids["worker"], date(2026, 11, 18), Decimal("10.00"), "company")

    def no_settings(path):
        return {}

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", no_settings)
    monkeypatch.setattr("carelog.api.v1.routers.expenses.get_expense", unexpected_service_call)

    response = api_client.get(expense_url(expense_id))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


def test_read_expense_changes_nothing(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    visit_id = insert_visit(migrated_cursor, user_ids["worker"])
    customer_id = add_expense_row(
        user_ids["worker"], date(2026, 11, 18), Decimal("20.00"), "customer", visit_id=visit_id
    )
    add_expense_row(user_ids["worker"], date(2026, 11, 19), Decimal("3.50"), "company")
    rows_before = read_expense_rows(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = api_client.get(expense_url(customer_id))

    with as_user(user_ids["admin"]):
        api_client.get(expense_url(customer_id))

    rows_after = read_expense_rows(migrated_cursor)

    assert response.status_code == status.HTTP_200_OK
    assert len(rows_before) == 2
    assert rows_after == rows_before


def test_read_expense_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()
    operation = document["paths"]["/api/v1/expenses/{expense_id}"]["get"]

    parameter_names = []

    for parameter in operation["parameters"]:
        parameter_names.append(parameter["name"])

    # Only the path ID is accepted; the actor comes from authentication
    assert parameter_names == ["expense_id"]

    responses = operation["responses"]

    success_schema = responses["200"]["content"]["application/json"]["schema"]
    assert success_schema["$ref"].endswith("/ExpenseResponse")

    schema_401 = responses["401"]["content"]["application/json"]["schema"]
    assert schema_401["$ref"].endswith("/AuthenticationRequiredResponse")

    schema_403 = responses["403"]["content"]["application/json"]["schema"]
    assert schema_403["$ref"].endswith("/ForbiddenResponse")

    schema_404 = responses["404"]["content"]["application/json"]["schema"]
    assert schema_404["$ref"].endswith("/ExpenseNotFoundResponse")

    schema_422 = responses["422"]["content"]["application/json"]["schema"]
    assert schema_422["$ref"].endswith("/InvalidInputResponse")

    expense_model = document["components"]["schemas"]["ExpenseResponse"]
    assert set(expense_model["properties"]) == EXPECTED_EXPENSE_FIELDS

    not_found = document["components"]["schemas"]["ExpenseNotFoundResponse"]
    assert not_found["properties"]["detail"]["const"] == "Expense not found"


# UPDATE EXPENSE TESTS

UPDATED_AT_BEFORE_SQL = "UPDATE expenses SET updated_at = %s::timestamptz WHERE id = %s"

UPDATED_AFTER_SQL = "SELECT updated_at > %s::timestamptz FROM expenses WHERE id = %s"


def patch_expense(api_client, expense_id, body):
    return api_client.patch(expense_url(expense_id), json=body)


def read_updated_after(cursor, expense_id, moment):
    cursor.execute(UPDATED_AFTER_SQL, (moment, expense_id))
    return cursor.fetchone()[0]


def test_patch_changes_only_sent_fields(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    worker_id = user_ids["worker"]
    expense_id = add_expense_row(
        worker_id, date(2026, 11, 18), Decimal("35.80"), "company", description="Parking"
    )

    with as_user(worker_id):
        response = patch_expense(api_client, expense_id, {"amount": "40.10"})

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert response.content == b""
    assert read_stored_expense(migrated_cursor, expense_id) == (
        worker_id,
        worker_id,
        worker_id,
        None,
        date(2026, 11, 18),
        "40.10",
        "company",
        "Parking",
    )


@pytest.mark.parametrize(
    "body, index, expected",
    [
        ({"expense_date": "2026-11-20"}, 4, date(2026, 11, 20)),
        ({"amount": "99999999.99"}, 5, "99999999.99"),
        ({"amount": "0.01"}, 5, "0.01"),
        ({"description": "  Taxi  "}, 7, "Taxi"),
        ({"description": "   "}, 7, None),
        ({"description": None}, 7, None),
    ],
)
def test_patch_field_values(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, body, index, expected
):
    worker_id = user_ids["worker"]
    expense_id = add_expense_row(
        worker_id, date(2026, 11, 18), Decimal("35.80"), "company", description="Parking"
    )

    with as_user(worker_id):
        response = patch_expense(api_client, expense_id, body)

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert read_stored_expense(migrated_cursor, expense_id)[index] == expected


def test_patch_sets_and_clears_visit_link(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    worker_id = user_ids["worker"]
    visit_id = insert_visit(migrated_cursor, worker_id)
    expense_id = add_expense_row(worker_id, date(2026, 11, 18), Decimal("35.80"), "company")

    with as_user(worker_id):
        set_response = patch_expense(api_client, expense_id, {"visit_id": visit_id})
        clear_response = patch_expense(api_client, expense_id, {"visit_id": None})

    assert set_response.status_code == status.HTTP_204_NO_CONTENT
    assert clear_response.status_code == status.HTTP_204_NO_CONTENT
    assert read_stored_expense(migrated_cursor, expense_id)[3] is None


def test_patch_customer_expense_cannot_lose_its_visit(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    worker_id = user_ids["worker"]
    visit_id = insert_visit(migrated_cursor, worker_id)
    expense_id = add_expense_row(
        worker_id, date(2026, 11, 18), Decimal("20.00"), "customer", visit_id=visit_id
    )
    before = read_stored_expense(migrated_cursor, expense_id)

    with as_user(worker_id):
        response = patch_expense(api_client, expense_id, {"visit_id": None})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_stored_expense(migrated_cursor, expense_id) == before

    with as_user(worker_id):
        category_response = patch_expense(api_client, expense_id, {"category": "company"})

    assert category_response.status_code == status.HTTP_204_NO_CONTENT
    assert read_stored_expense(migrated_cursor, expense_id)[3] == visit_id


def test_patch_rejects_empty_body(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    worker_id = user_ids["worker"]
    expense_id = add_expense_row(worker_id, date(2026, 11, 18), Decimal("35.80"), "company")
    before = read_stored_expense(migrated_cursor, expense_id)

    with as_user(worker_id):
        response = patch_expense(api_client, expense_id, {})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_stored_expense(migrated_cursor, expense_id) == before


@pytest.mark.parametrize("field", ["expense_date", "amount", "category"])
def test_patch_rejects_null_required_field(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, field
):
    worker_id = user_ids["worker"]
    expense_id = add_expense_row(worker_id, date(2026, 11, 18), Decimal("35.80"), "company")
    before = read_stored_expense(migrated_cursor, expense_id)

    with as_user(worker_id):
        response = patch_expense(api_client, expense_id, {field: None})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_stored_expense(migrated_cursor, expense_id) == before


@pytest.mark.parametrize(
    "body",
    [
        {"amount": "0"},
        {"amount": "-1"},
        {"amount": "1.001"},
        {"amount": "100000000.00"},
        {"amount": "NaN"},
        {"amount": "Infinity"},
        {"amount": True},
        {"amount": "abc"},
        {"expense_date": "2999-01-01"},
        {"expense_date": "2026-02-30"},
        {"category": "Customer"},
        {"category": ""},
        {"visit_id": 0},
        {"visit_id": "1"},
        {"visit_id": True},
        {"description": "a" * 256},
    ],
)
def test_patch_rejects_invalid_values(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, body
):
    worker_id = user_ids["worker"]
    expense_id = add_expense_row(worker_id, date(2026, 11, 18), Decimal("35.80"), "company")
    before = read_stored_expense(migrated_cursor, expense_id)

    with as_user(worker_id):
        response = patch_expense(api_client, expense_id, body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_stored_expense(migrated_cursor, expense_id) == before


@pytest.mark.parametrize("raw_amount", ["NaN", "Infinity", "-Infinity"])
def test_patch_rejects_raw_json_non_finite_amount(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, raw_amount
):
    worker_id = user_ids["worker"]
    expense_id = add_expense_row(worker_id, date(2026, 11, 18), Decimal("35.80"), "company")
    before = read_stored_expense(migrated_cursor, expense_id)
    raw_body = '{"amount": ' + raw_amount + '}'

    with as_user(worker_id):
        response = api_client.patch(
            expense_url(expense_id),
            content=raw_body,
            headers={"Content-Type": "application/json"},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert read_stored_expense(migrated_cursor, expense_id) == before


@pytest.mark.parametrize("escaped_text", ["Par\\u0000king", "Par\\ud800king"])
def test_patch_rejects_null_character_and_lone_surrogate(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, escaped_text
):
    worker_id = user_ids["worker"]
    expense_id = add_expense_row(worker_id, date(2026, 11, 18), Decimal("35.80"), "company")
    before = read_stored_expense(migrated_cursor, expense_id)
    raw_body = '{"description": "' + escaped_text + '"}'

    with as_user(worker_id):
        response = api_client.patch(
            expense_url(expense_id),
            content=raw_body,
            headers={"Content-Type": "application/json"},
        )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_stored_expense(migrated_cursor, expense_id) == before


@pytest.mark.parametrize(
    "field, value",
    [
        ("id", 999),
        ("user_id", 2),
        ("created_by_user_id", 2),
        ("updated_by_user_id", 2),
        ("updated_at", "2026-01-01T00:00:00Z"),
        ("created_at", "2026-01-01T00:00:00Z"),
        ("client_id", 1),
    ],
)
def test_patch_rejects_protected_fields(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, field, value
):
    worker_id = user_ids["worker"]
    expense_id = add_expense_row(worker_id, date(2026, 11, 18), Decimal("35.80"), "company")
    before = read_stored_expense(migrated_cursor, expense_id)

    with as_user(worker_id):
        response = patch_expense(api_client, expense_id, {field: value})

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_stored_expense(migrated_cursor, expense_id) == before


def test_patch_missing_and_other_workers_expense_give_same_404(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    other_expense_id = add_expense_row(
        user_ids["other_worker"], date(2026, 11, 18), Decimal("11.00"), "company"
    )
    before = read_stored_expense(migrated_cursor, other_expense_id)

    with as_user(user_ids["worker"]):
        missing_response = patch_expense(api_client, 999999, {"amount": "12.00"})
        other_response = patch_expense(api_client, other_expense_id, {"amount": "12.00"})

    assert missing_response.status_code == status.HTTP_404_NOT_FOUND
    assert missing_response.json() == {"detail": "Expense not found"}
    assert other_response.status_code == missing_response.status_code
    assert other_response.json() == missing_response.json()
    assert read_stored_expense(migrated_cursor, other_expense_id) == before


def test_patch_admin_edits_any_expense_and_keeps_owner(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    other_worker_id = user_ids["other_worker"]
    admin_id = user_ids["admin"]
    expense_id = add_expense_row(other_worker_id, date(2026, 11, 18), Decimal("11.00"), "company")

    with as_user(admin_id):
        response = patch_expense(api_client, expense_id, {"amount": "12.00"})

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert read_stored_expense(migrated_cursor, expense_id) == (
        other_worker_id,
        other_worker_id,
        admin_id,
        None,
        date(2026, 11, 18),
        "12.00",
        "company",
        None,
    )


def test_patch_new_visit_missing_or_other_workers_gives_same_404(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    worker_id = user_ids["worker"]
    other_visit_id = insert_visit(migrated_cursor, user_ids["other_worker"])
    expense_id = add_expense_row(worker_id, date(2026, 11, 18), Decimal("35.80"), "company")
    before = read_stored_expense(migrated_cursor, expense_id)

    with as_user(worker_id):
        missing_response = patch_expense(api_client, expense_id, {"visit_id": 999999})
        other_response = patch_expense(api_client, expense_id, {"visit_id": other_visit_id})

    assert missing_response.status_code == status.HTTP_404_NOT_FOUND
    assert missing_response.json() == {"detail": "Visit not found"}
    assert other_response.status_code == missing_response.status_code
    assert other_response.json() == missing_response.json()
    assert read_stored_expense(migrated_cursor, expense_id) == before


def test_patch_sets_updated_by_and_advances_updated_at(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    worker_id = user_ids["worker"]
    admin_id = user_ids["admin"]
    expense_id = add_expense_row(worker_id, date(2026, 11, 18), Decimal("35.80"), "company")
    migrated_cursor.execute(UPDATED_AT_BEFORE_SQL, ("2026-01-01 00:00:00+00", expense_id))

    with as_user(admin_id):
        response = patch_expense(api_client, expense_id, {"amount": "36.00"})

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert read_updated_after(migrated_cursor, expense_id, "2026-01-01 00:00:00+00") is True

    stored = read_stored_expense(migrated_cursor, expense_id)

    assert stored[0] == worker_id
    assert stored[1] == worker_id
    assert stored[2] == admin_id


def test_patch_rolls_back_when_update_fails_after_change(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, monkeypatch
):
    worker_id = user_ids["worker"]
    expense_id = add_expense_row(worker_id, date(2026, 11, 18), Decimal("35.80"), "company")
    before = read_stored_expense(migrated_cursor, expense_id)

    def update_then_fail(cursor, *args, **kwargs):
        real_update_expense_record(cursor, *args, **kwargs)
        raise RuntimeError("Simulated failure after update")

    monkeypatch.setattr("carelog.services.expenses.update_expense_record", update_then_fail)

    with as_user(worker_id):
        with pytest.raises(RuntimeError):
            patch_expense(api_client, expense_id, {"amount": "99.00"})

    assert read_stored_expense(migrated_cursor, expense_id) == before


def test_patch_errors_never_echo_description(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor, caplog
):
    worker_id = user_ids["worker"]
    expense_id = add_expense_row(worker_id, date(2026, 11, 18), Decimal("35.80"), "company")

    with as_user(worker_id):
        invalid_response = patch_expense(
            api_client, expense_id, {"amount": "0.00", "description": SECRET_DESCRIPTION}
        )
        missing_response = patch_expense(
            api_client, 999999, {"description": SECRET_DESCRIPTION}
        )

    assert invalid_response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert missing_response.status_code == status.HTTP_404_NOT_FOUND
    assert SECRET_DESCRIPTION not in invalid_response.text
    assert SECRET_DESCRIPTION not in missing_response.text
    assert SECRET_DESCRIPTION not in caplog.text


def test_patch_unknown_user(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    expense_id = add_expense_row(user_ids["worker"], date(2026, 11, 18), Decimal("35.80"), "company")
    before = read_stored_expense(migrated_cursor, expense_id)
    unknown_user_id = max(user_ids.values()) + 1

    with as_user(unknown_user_id):
        response = patch_expense(api_client, expense_id, {"amount": "36.00"})

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}
    assert read_stored_expense(migrated_cursor, expense_id) == before


def test_patch_inactive_user(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    expense_id = add_expense_row(user_ids["worker"], date(2026, 11, 18), Decimal("35.80"), "company")
    before = read_stored_expense(migrated_cursor, expense_id)

    with as_user(user_ids["inactive"]):
        response = patch_expense(api_client, expense_id, {"amount": "36.00"})

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}
    assert read_stored_expense(migrated_cursor, expense_id) == before


def test_patch_unauthenticated(
    api_client, expenses_api_database, user_ids, migrated_cursor, monkeypatch
):
    expense_id = add_expense_row(user_ids["worker"], date(2026, 11, 18), Decimal("35.80"), "company")
    before = read_stored_expense(migrated_cursor, expense_id)

    def no_settings(path):
        return {}

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", no_settings)
    monkeypatch.setattr("carelog.api.v1.routers.expenses.update_expense", unexpected_service_call)

    response = patch_expense(api_client, expense_id, {"amount": "36.00"})

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}
    assert read_stored_expense(migrated_cursor, expense_id) == before


def test_delete_expense_is_not_allowed(
    api_client, as_user, expenses_api_database, user_ids, migrated_cursor
):
    expense_id = add_expense_row(user_ids["worker"], date(2026, 11, 18), Decimal("35.80"), "company")
    before = read_stored_expense(migrated_cursor, expense_id)

    with as_user(user_ids["admin"]):
        response = api_client.delete(expense_url(expense_id))

    assert response.status_code == status.HTTP_405_METHOD_NOT_ALLOWED
    assert read_stored_expense(migrated_cursor, expense_id) == before


def test_patch_expense_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()
    path_item = document["paths"]["/api/v1/expenses/{expense_id}"]

    assert "delete" not in path_item

    operation = path_item["patch"]

    body_schema = operation["requestBody"]["content"]["application/json"]["schema"]
    assert body_schema["$ref"].endswith("/ExpenseUpdate")

    responses = operation["responses"]

    assert "204" in responses
    assert "content" not in responses["204"]

    schema_401 = responses["401"]["content"]["application/json"]["schema"]
    assert schema_401["$ref"].endswith("/AuthenticationRequiredResponse")

    schema_403 = responses["403"]["content"]["application/json"]["schema"]
    assert schema_403["$ref"].endswith("/ForbiddenResponse")

    schema_404 = responses["404"]["content"]["application/json"]["schema"]
    refs = []

    for option in schema_404["anyOf"]:
        refs.append(option["$ref"])

    assert len(refs) == 2
    assert refs[0].endswith("/ExpenseNotFoundResponse")
    assert refs[1].endswith("/VisitNotFoundResponse")

    schema_422 = responses["422"]["content"]["application/json"]["schema"]
    assert schema_422["$ref"].endswith("/InvalidInputResponse")

    update_model = document["components"]["schemas"]["ExpenseUpdate"]
    assert set(update_model["properties"]) == {
        "expense_date",
        "amount",
        "category",
        "visit_id",
        "description",
    }
    assert update_model["additionalProperties"] is False
