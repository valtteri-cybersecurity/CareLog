from decimal import Decimal

from carelog.services.exceptions import InputValidationError


def validate_price(
    price: Decimal | int | float | None,
    field_name: str = "Price",
) -> Decimal | None:
    if price is None:
        return None

    if isinstance(price, bool) or not isinstance(price, (int, float, Decimal)):
        raise InputValidationError(f"{field_name} must be a number")

    price = Decimal(str(price))

    if not price.is_finite():
        raise InputValidationError(f"{field_name} must be finite")

    if price < 0:
        raise InputValidationError(f"{field_name} cannot be negative")

    if price > Decimal("99999999.99"):
        raise InputValidationError(f"{field_name} exceeds database limit")

    if price != price.quantize(Decimal("0.01")):
        raise InputValidationError(f"{field_name} cannot exceed two decimal places")

    return price
