def reject_null_character(value: str, field_name: str) -> None:

    if "\x00" in value:
        raise ValueError(f"{field_name} cannot contain a null character")
