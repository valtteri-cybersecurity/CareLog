from decimal import Decimal

from carelog.database.postgres_connection import get_postgres_connection
from carelog.database.repositories.insert_service import insert_service
from carelog.database.repositories.select_service import select_service
from carelog.database.repositories.select_services import select_services
from carelog.database.repositories.update_service import (
    ALLOWED_FIELDS,
    update_service_record,
)
from carelog.services.price_validation import validate_price
from carelog.services.user_validation import get_active_user, is_admin, validate_user_id
from carelog.services.text_validation import reject_null_character
from carelog.services.exceptions import InputValidationError, AdminRequiredError


def add_service(
    actor_user_id: int,
    name: str,
    description: str | None = None,
    default_hourly_rate: Decimal | int | float | None = None
) -> int:

    # Actor validation. The user is checked in the database below, in the
    # same transaction as the rest of the operation.

    validate_user_id(actor_user_id)

    # Name validation

    if not isinstance(name, str):
        raise InputValidationError("Service name must be a string")

    reject_null_character(name, "Service name")

    name = name.strip()

    if not name:
        raise InputValidationError("Service name cannot be empty")

    if len(name) > 150:
        raise InputValidationError("Service name cannot exceed 150 characters")

    # Description validation

    if description is not None:

        if not isinstance(description, str):
            raise InputValidationError("Description must be a string")

        reject_null_character(description, "Description")

        description = description.strip()

        if not description:
            description = None

        # CareLog's own upper limit, 65535 bytes. A PostgreSQL TEXT
        # column itself has no practical size limit.
        elif len(description.encode("utf-8")) > 65535:
            raise InputValidationError("Description is too long")

    # Hourly rate validation

    default_hourly_rate = validate_price(default_hourly_rate, "Hourly rate")

    # Database operation

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        actor = get_active_user(cursor, actor_user_id)

        if not is_admin(actor):
            raise AdminRequiredError("Only an admin can create services")
        

        service_id = insert_service(
            cursor,
            actor_user_id,
            name,
            description,
            default_hourly_rate
        )

        connection.commit()

        return service_id

    except Exception:
        if connection is not None:
            connection.rollback()
        raise

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


def get_service(actor_user_id: int, service_id: int) -> dict | None:

    # Services and their prices are shared: every active admin and
    # worker may read them. The actor is validated before the database
    # is opened, and checked in the database before any service data is
    # read.

    # Actor validation

    validate_user_id(actor_user_id)

    # Service ID validation

    if type(service_id) is not int:
        raise ValueError("Service ID must be an integer")

    if service_id <= 0:
        raise ValueError("Service ID must be positive")

    # Database operation

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        # Authorization, with the same cursor as the read below

        get_active_user(cursor, actor_user_id)

        service = select_service(cursor, service_id)

        return service

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()



def get_services(actor_user_id: int) -> list[dict]:

    # Services are shared: every active admin and worker may read them.

    # Actor validation

    validate_user_id(actor_user_id)

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        # Authorization, with the same cursor as the read below

        get_active_user(cursor, actor_user_id)

        services = select_services(cursor)

        return services

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()



def update_service(actor_user_id: int, service_id: int, changes: dict) -> bool:

    # Actor validation. The user is checked in the database below, in the
    # same transaction as the rest of the operation.

    validate_user_id(actor_user_id)

    # Service ID validation

    if type(service_id) is not int:
        raise ValueError("Service ID must be an integer")

    if service_id <= 0:
        raise ValueError("Service ID must be positive")

    # Changes validation

    if not isinstance(changes, dict):
        raise InputValidationError("Changes must be a dictionary")

    if not changes:
        raise InputValidationError("No fields to update")

    validated_changes = {}

    for field, value in changes.items():

        if field not in ALLOWED_FIELDS:
            raise InputValidationError("Invalid service field")

        # Name validation

        if field == "name":

            if not isinstance(value, str):
                raise InputValidationError("Service name must be a string")

            reject_null_character(value, "Service name")

            value = value.strip()

            if not value:
                raise InputValidationError("Service name cannot be empty")

            if len(value) > 150:
                raise InputValidationError("Service name cannot exceed 150 characters")

            validated_changes[field] = value
            continue

        # Description validation

        if field == "description":

            if value is not None:

                if not isinstance(value, str):
                    raise InputValidationError("Description must be a string")

                reject_null_character(value, "Description")

                value = value.strip()

                if not value:
                    value = None

                # CareLog's own upper limit, as in add_service()
                elif len(value.encode("utf-8")) > 65535:
                    raise InputValidationError("Description is too long")

            validated_changes[field] = value
            continue

        # Hourly rate validation

        if field == "default_hourly_rate":
            validated_changes[field] = validate_price(value, "Hourly rate")
            continue

    # Database operation

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        actor = get_active_user(cursor, actor_user_id)

        if "default_hourly_rate" in validated_changes and not is_admin(actor):
            raise AdminRequiredError("Only an admin can change the hourly rate")

        updated = update_service_record(
            cursor,
            actor_user_id,
            service_id,
            validated_changes
        )

        connection.commit()

        return updated

    except Exception:
        if connection is not None:
            connection.rollback()
        raise

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()
