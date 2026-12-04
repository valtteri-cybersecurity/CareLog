from carelog.services.exceptions import InputValidationError

def reject_null_character(value: str, field_name: str) -> None:

    if "\x00" in value:
        raise InputValidationError(f"{field_name} cannot contain a null character")
