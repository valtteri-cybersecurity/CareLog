from decimal import Decimal

from psycopg.errors import ForeignKeyViolation

from carelog.database.postgres_connection import get_postgres_connection
from carelog.database.repositories.delete_trip import delete_trip_record
from carelog.database.repositories.insert_trip import insert_trip
from carelog.database.repositories.select_trip import select_trip
from carelog.database.repositories.select_trips import select_trips
from carelog.database.repositories.update_trip import (
    ALLOWED_FIELDS,
    update_trip_record,
)
from carelog.services.user_validation import get_active_user, get_owner_filter, validate_user_id
from carelog.services.text_validation import reject_null_character
from carelog.services.exceptions import ClientNotFoundError, InputValidationError

# The foreign key from trips.client_id to clients.id
TRIP_CLIENT_CONSTRAINT = "trips_client_id_fkey"

def validate_distance_km(
    distance_km: Decimal | int | float | None
) -> Decimal | None:

    if distance_km is None:
        return None

    if isinstance(distance_km, bool):
        raise InputValidationError("Distance must be a number")

    if not isinstance(distance_km, (int, float, Decimal)):
        raise InputValidationError("Distance must be a number")

    distance_km = Decimal(str(distance_km))

    if not distance_km.is_finite():
        raise InputValidationError("Distance must be finite")

    if distance_km < 0:
        raise InputValidationError("Distance cannot be negative")

    if distance_km > Decimal("99999999.99"):
        raise InputValidationError("Distance exceeds database limit")

    if distance_km != distance_km.quantize(Decimal("0.01")):
        raise InputValidationError("Distance cannot exceed two decimal places")

    return distance_km


# The fields of one leg of a trip
TRIP_LEG_FIELDS = ("start_location", "destination", "distance_km")


def validate_trip_leg(leg: dict) -> dict:

    # Validates one leg of a trip and returns it as a new dictionary.
    # The original dictionary is not changed. The order of the legs and
    # the visit are added later, when the legs are saved.

    if not isinstance(leg, dict):
        raise InputValidationError("Trip leg must be a dictionary")

    for field in TRIP_LEG_FIELDS:
        if field not in leg:
            raise InputValidationError("Trip leg is missing a field")

    for field in leg:
        if field not in TRIP_LEG_FIELDS:
            raise InputValidationError("Invalid trip leg field")

    validated_leg = {}

    # Start location and destination follow the same rules

    for field in ("start_location", "destination"):
        location = leg[field]

        if not isinstance(location, str):
            raise InputValidationError("Location must be a string")

        reject_null_character(location, "Location")

        location = location.strip()

        # Text such as a lone surrogate cannot be saved to the database.
        try:
            location.encode("utf-8")
        except UnicodeEncodeError as error:
            raise InputValidationError("Location is not valid text") from error

        if not location:
            raise InputValidationError("Location cannot be empty")

        if len(location) > 255:
            raise InputValidationError("Location cannot exceed 255 characters")

        validated_leg[field] = location

    # Distance: the same rules as for a saved trip. None means unknown.

    validated_leg["distance_km"] = validate_distance_km(leg["distance_km"])

    return validated_leg


def leg_from_trip(trip: dict) -> dict:

    # A saved trip is only a suggestion. Its route is copied into a new,
    # independent leg without id or client_id, so changing or deleting
    # the saved trip later never changes legs saved for visits.

    if not isinstance(trip, dict):
        raise InputValidationError("Trip must be a dictionary")

    for field in TRIP_LEG_FIELDS:
        if field not in trip:
            raise InputValidationError("Trip is missing a field")

    leg = {
        "start_location": trip["start_location"],
        "destination": trip["destination"],
        "distance_km": trip["distance_km"],
    }

    return validate_trip_leg(leg)


def validate_and_measure_trip(legs: list[dict]) -> tuple[list[dict], Decimal | None]:

    # Returns cleaned copies of the legs and their total distance.
    # If the distance of even one leg is unknown (None), the total is
    # unknown too and None is returned. 0 is a known distance.

    if type(legs) is not list:
        raise InputValidationError("Trip legs must be a list")

    if not legs:
        raise InputValidationError("A trip needs at least one leg")

    validated_legs = []
    total_km = Decimal("0.00")
    distance_unknown = False

    # Every leg is validated, also after an unknown distance, so an
    # invalid leg later in the list is never hidden by a None.
    for leg in legs:
        validated_leg = validate_trip_leg(leg)
        validated_legs.append(validated_leg)

        if validated_leg["distance_km"] is None:
            distance_unknown = True
        else:
            total_km += validated_leg["distance_km"]

    # The total must also fit in a DECIMAL(10,2) column
    if total_km > Decimal("99999999.99"):
        raise InputValidationError("Total distance exceeds database limit")

    if distance_unknown:
        return validated_legs, None

    return validated_legs, total_km


def calculate_trip_distance(legs: list[dict]) -> Decimal | None:
    _, total_km = validate_and_measure_trip(legs)
    return total_km


def add_trip(
    actor_user_id: int,
    client_id: int,
    start_location: str,
    destination: str,
    distance_km: Decimal | int | float | None = None
) -> int:

    # Actor validation. The user is checked in the database below, in the
    # same transaction as the rest of the operation.

    validate_user_id(actor_user_id)

    # Client ID validation
    # The foreign key in the database checks that the client exists.

    if type(client_id) is not int:
        raise ValueError("Client ID must be an integer")

    if client_id <= 0:
        raise ValueError("Client ID must be positive")

    # Start location validation

    if not isinstance(start_location, str):
        raise InputValidationError("Start location must be a string")

    reject_null_character(start_location, "Start location")

    start_location = start_location.strip()

    if not start_location:
        raise InputValidationError("Start location cannot be empty")

    if len(start_location) > 255:
        raise InputValidationError("Start location cannot exceed 255 characters")

    # Destination validation

    if not isinstance(destination, str):
        raise InputValidationError("Destination must be a string")

    reject_null_character(destination, "Destination")

    destination = destination.strip()

    if not destination:
        raise InputValidationError("Destination cannot be empty")

    if len(destination) > 255:
        raise InputValidationError("Destination cannot exceed 255 characters")

    # Distance validation

    distance_km = validate_distance_km(distance_km)

    # Database operation

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        get_active_user(cursor, actor_user_id)

        try:
            trip_id = insert_trip(
                cursor,
                actor_user_id,
                client_id,
                start_location,
                destination,
                distance_km
            )
        except ForeignKeyViolation as error:
            # Only a missing client is translated. Every other database
            # error is passed on unchanged.
            if error.diag.constraint_name != TRIP_CLIENT_CONSTRAINT:
                raise

            raise ClientNotFoundError("Client not found") from error

        connection.commit()

        return trip_id

    except Exception:
        if connection is not None:
            connection.rollback()
        raise

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


def get_trip(actor_user_id: int, trip_id: int) -> dict | None:

    # Saved trips are shared route suggestions of a client, without an
    # owner: every active admin and worker may read them. The actual
    # mileage of a visit is in visit_trip_legs and belongs to the
    # worker of the visit (see visit_trips.py).

    # Actor validation

    validate_user_id(actor_user_id)

    # Trip ID validation

    if type(trip_id) is not int:
        raise ValueError("Trip ID must be an integer")

    if trip_id <= 0:
        raise ValueError("Trip ID must be positive")

    # Database operation

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        # Authorization, with the same cursor as the read below

        get_active_user(cursor, actor_user_id)

        trip = select_trip(cursor, trip_id)

        return trip

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


def get_trips(actor_user_id: int, client_id: int) -> list[dict]:

    # Saved trips are shared, as in get_trip().

    # Actor validation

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

        # Authorization, with the same cursor as the read below

        get_active_user(cursor, actor_user_id)

        trips = select_trips(cursor, client_id)

        return trips

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


def update_trip(actor_user_id: int, trip_id: int, changes: dict) -> bool:

    # Actor validation. The user is checked in the database below, in the
    # same transaction as the rest of the operation.

    validate_user_id(actor_user_id)

    # Trip ID validation

    if type(trip_id) is not int:
        raise ValueError("Trip ID must be an integer")

    if trip_id <= 0:
        raise ValueError("Trip ID must be positive")

    # Changes validation

    if not isinstance(changes, dict):
        raise ValueError("Changes must be a dictionary")

    if not changes:
        raise InputValidationError("No fields to update")

    validated_changes = {}

    for field, value in changes.items():

        if field not in ALLOWED_FIELDS:
            raise InputValidationError("Invalid trip field")

        # Start location and destination validation

        if field == "start_location" or field == "destination":

            if not isinstance(value, str):
                raise InputValidationError("Location must be a string")

            reject_null_character(value, "Location")

            value = value.strip()

            if not value:
                raise InputValidationError("Location cannot be empty")

            if len(value) > 255:
                raise InputValidationError("Location cannot exceed 255 characters")

            validated_changes[field] = value
            continue

        # Distance validation

        if field == "distance_km":
            validated_changes[field] = validate_distance_km(value)
            continue

    # Database operation

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        get_active_user(cursor, actor_user_id)

        updated = update_trip_record(
            cursor,
            actor_user_id,
            trip_id,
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


def delete_trip(actor_user_id: int, trip_id: int) -> bool:

    # Actor validation. The user is checked in the database below, in the
    # same transaction as the rest of the operation.

    validate_user_id(actor_user_id)

    # Trip ID validation

    if type(trip_id) is not int:
        raise ValueError("Trip ID must be an integer")

    if trip_id <= 0:
        raise ValueError("Trip ID must be positive")

    # Database operation

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        actor = get_active_user(cursor, actor_user_id)
        creator_user_id = get_owner_filter(actor, None)

        deleted = delete_trip_record(
            cursor,
            trip_id,
            creator_user_id
        )

        connection.commit()

        return deleted

    except Exception:
        if connection is not None:
            connection.rollback()
        raise

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()
