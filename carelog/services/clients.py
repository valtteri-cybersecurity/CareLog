from decimal import Decimal

from carelog.database.repositories.update_client import (
    ALLOWED_FIELDS,
    update_client_record,
)
from carelog.database.postgres_connection import get_postgres_connection
from carelog.database.repositories.insert_client import insert_client
from carelog.database.repositories.select_client import select_client
from carelog.database.repositories.select_clients import select_clients
from carelog.database.repositories.archive_client import archive_client_record
from carelog.services.trips import validate_distance_km
from carelog.services.user_validation import get_active_user, is_admin, validate_user_id
from carelog.services.text_validation import reject_null_character
from carelog.services.exceptions import AdminRequiredError, InputValidationError


def validate_postal_code(postal_code: str | None) -> str | None:
    if not isinstance(postal_code, str) and postal_code is not None:
        raise InputValidationError("Postal code must be a string")

    if not postal_code:
        return None

    postal_code = postal_code.strip()

    if not postal_code:
        raise InputValidationError("Postal code cannot be spaces")

    if len(postal_code) > 20:
        raise InputValidationError("Postal code cannot exceed 20 characters")

    if not postal_code.isascii() or not postal_code.isdigit():
        raise InputValidationError("Postal code must contain only digits")

    return postal_code


def add_client(
        actor_user_id: int,
        first_name: str,
        last_name: str,
        phone: str | None = None,
        email: str | None = None,
        street_address: str | None = None,
        postal_code: str | None = None,
        city: str | None = None,
        distance_from_home_km: Decimal | float | int | None = None
    ) -> int:

    # Actor validation. The user is checked in the database below, in the
    # same transaction as the rest of the operation.

    validate_user_id(actor_user_id)

    # Name validation

    if not isinstance(first_name, str) or not isinstance(last_name, str):
        raise InputValidationError("Names must be strings")

    reject_null_character(first_name, "First name")
    reject_null_character(last_name, "Last name")

    first_name = first_name.strip()
    last_name = last_name.strip()

    if not first_name or not last_name:
        raise InputValidationError("Names cannot be empty")

    if len(first_name) > 100 or len(last_name) > 100:
        raise InputValidationError("Names cannot exceed 100 characters")


    # Phone number validation

    if not isinstance(phone, str) and phone is not None:
        raise InputValidationError("Phone number must be strings")
    
    if not phone:
        phone = None
    
    else:
        reject_null_character(phone, "Phone number")
        phone = phone.strip()
        if phone == "":
            raise InputValidationError("Phone number cannot be spaces")
        if len(phone) > 50:
            raise InputValidationError("Phone number cannot exceed 50 characters")


    # Email validation

    if not isinstance(email, str) and email is not None:
        raise InputValidationError("Email must be strings")

    if not email:
        email = None

    else:
        reject_null_character(email, "Email")
        email = email.strip()

        if email == "":
            raise InputValidationError("Email cannot be spaces")

        if len(email) > 255:
            raise InputValidationError("Email cannot exceed 255 characters")

        if email.count("@") != 1:
            raise InputValidationError("Email must contain exactly one '@'")

        local, domain = email.split("@")

        if not local or not domain:
            raise InputValidationError("Email must contain a local part and domain")

        for character in email:
            if character.isspace():
                raise InputValidationError("Email cannot contain whitespace")


    # Street address validation:

    if not isinstance(street_address, str) and street_address is not None:
        raise InputValidationError("Street address must be strings")

    if not street_address:
        street_address = None

    else:
        reject_null_character(street_address, "Street address")
        street_address = street_address.strip()

        if street_address == "":
            raise InputValidationError("Street address cannot be spaces")

        if len(street_address) > 255:
            raise InputValidationError("Street address cannot exceed 255 characters")

    
    # Postal code validation

    postal_code = validate_postal_code(postal_code)


    # City validation

    if not isinstance(city, str) and city is not None:
        raise InputValidationError("City must be a string")

    if not city:
        city = None

    else:
        reject_null_character(city, "City")
        city = city.strip()

        if not city:
            raise InputValidationError("City cannot be spaces")

        if len(city) > 100:
            raise InputValidationError("City cannot exceed 100 characters")


    # Distance from home validation
    # The same rules as for trips: 0 or more, at most two decimals, so
    # the DECIMAL(10,2) column never rounds the value.

    distance_from_home_km = validate_distance_km(distance_from_home_km)


    connection = None
    cursor = None
    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        # Only an admin may add clients (API contract v1.1). The role is
        # read from the database, never taken from the caller. The
        # database itself cannot check the role, because the application
        # uses one shared database account.
        actor = get_active_user(cursor, actor_user_id)

        if not is_admin(actor):
            raise AdminRequiredError("Only an admin can add clients")

        client_id = insert_client(cursor, actor["id"], first_name, last_name, phone, email, street_address, postal_code, city, distance_from_home_km)
        connection.commit()
        return client_id

    except Exception:
        if connection is not None:
            connection.rollback()
        raise

    finally:
        if cursor is not None:
            cursor.close()
        if connection is not None:
            connection.close()



def get_client(actor_user_id: int, client_id: int) -> dict | None:

    # Clients are shared: every active admin and worker may read them.
    # The actor is validated before the database is opened, and checked
    # in the database before any client data is read.

    # Actor validation

    validate_user_id(actor_user_id)

    # Client ID validation

    if type(client_id) is not int:
        raise ValueError("Client ID must be an integer")

    if client_id <= 0:
        raise ValueError("Client ID must be positive")

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        # Authorization, with the same cursor as the read below

        get_active_user(cursor, actor_user_id)

        # Database operation

        client = select_client(cursor, client_id)

        return client

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


def get_clients(actor_user_id: int) -> list[dict]:

    # Clients are shared: every active admin and worker may read them.

    # Actor validation

    validate_user_id(actor_user_id)

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        # Authorization, with the same cursor as the read below

        get_active_user(cursor, actor_user_id)

        # Database operation

        clients = select_clients(cursor)

        return clients

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()



def update_client(actor_user_id: int, client_id: int, changes: dict) -> bool:

    # Actor validation. The user is checked in the database below, in the
    # same transaction as the rest of the operation.

    validate_user_id(actor_user_id)

    # Client ID validation

    if type(client_id) is not int:
        raise ValueError("Client ID must be an integer")

    if client_id <= 0:
        raise ValueError("Client ID must be positive")

    # Changes validation

    if not isinstance(changes, dict):
        raise InputValidationError("Changes must be a dictionary")

    if not changes:
        raise InputValidationError("No fields to update")

    validated_changes = {}

    for field, value in changes.items():

        if field not in ALLOWED_FIELDS:
            raise InputValidationError("Invalid client field")

        # Distance validation

        if field == "distance_from_home_km":
            validated_changes[field] = validate_distance_km(value)
            continue

        # Postal code validation

        if field == "postal_code":
            validated_changes[field] = validate_postal_code(value)
            continue

        # Required fields

        if field == "first_name" or field == "last_name":

            if not isinstance(value, str):
                raise InputValidationError("Name must be a string")

            reject_null_character(value, "Name")

            value = value.strip()

            if not value:
                raise InputValidationError("Name cannot be empty")

        # Optional fields

        else:
            if value is None or value == "":
                validated_changes[field] = None
                continue

            if not isinstance(value, str):
                raise InputValidationError("Field must be a string")

            reject_null_character(value, "Field")

            value = value.strip()

            if not value:
                raise InputValidationError("Field cannot be spaces")

        # Length validation

        if len(value) > ALLOWED_FIELDS[field]:
            raise InputValidationError("Field exceeds maximum length")

        # Email validation

        if field == "email":

            if value.count("@") != 1:
                raise InputValidationError("Invalid email address")

            local, domain = value.split("@")

            if not local or not domain:
                raise InputValidationError("Invalid email address")

            for character in value:
                if character.isspace():
                    raise InputValidationError("Email cannot contain whitespace")

        validated_changes[field] = value

    # Database operation

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        actor = get_active_user(cursor, actor_user_id)

        if not is_admin(actor):
            raise AdminRequiredError("Only an admin can update clients")

        updated = update_client_record(
            cursor,
            actor_user_id,
            client_id,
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



def archive_client(actor_user_id: int, client_id: int) -> bool:

    # Actor validation. The user is checked in the database below, in the
    # same transaction as the rest of the operation.

    validate_user_id(actor_user_id)

    # Client ID validation

    if type(client_id) is not int:
        raise ValueError("Client ID must be an integer")

    if client_id <= 0:
        raise ValueError("Client ID must be positive")

    # Database operation

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        actor = get_active_user(cursor, actor_user_id)

        if not is_admin(actor):
            raise AdminRequiredError("Only an admin can archive clients")

        archived = archive_client_record(
            cursor,
            actor_user_id,
            client_id
        )

        connection.commit()

        return archived

    except Exception:
        if connection is not None:
            connection.rollback()
        raise

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()
