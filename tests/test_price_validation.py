from datetime import date
from decimal import Decimal

import pytest

from carelog.services.price_validation import validate_price
from carelog.services.services import add_service, update_service
from carelog.services.visits import add_completed_visit, add_planned_visit


@pytest.mark.parametrize(
    ("price", "expected"),
    [
        (None, None),
        (0, Decimal("0")),
        (35.5, Decimal("35.5")),
        (Decimal("1.250"), Decimal("1.250")),
        (Decimal("99999999.99"), Decimal("99999999.99")),
    ],
)
def test_validate_price_preserves_valid_values(price, expected):
    validated = validate_price(price)

    assert type(validated) is type(expected)
    assert validated == expected


@pytest.mark.parametrize(
    ("operation", "args", "fields", "label"),
    [
        (add_service, (1, "Ulkoilu"), {"default_hourly_rate": Decimal("1.001")}, "Hourly rate"),
        (update_service, (1, 1, {"default_hourly_rate": Decimal("1.001")}), {}, "Hourly rate"),
        (add_planned_visit, (1, 1, 1), {"planned_date": date(2020, 1, 1), "price": Decimal("1.001")}, "Price"),
        (add_completed_visit, (1, 1, 1), {"completed_date": date(2020, 1, 1), "price": Decimal("1.001")}, "Price"),
    ],
)
def test_price_validation_preserves_error_messages(operation, args, fields, label):
    with pytest.raises(ValueError) as error:
        operation(*args, **fields)

    assert str(error.value) == f"{label} cannot exceed two decimal places"
