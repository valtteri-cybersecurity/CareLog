from carelog.database.postgres_connection import get_postgres_connection
from carelog.database.repositories.delete_visit_trip_legs import delete_visit_trip_legs
from carelog.database.repositories.insert_visit_trip_leg import insert_visit_trip_leg
from carelog.database.repositories.select_visit import select_visit
from carelog.database.repositories.select_visit_status_for_update import (
    select_visit_status_for_update,
)
from carelog.database.repositories.select_visit_trip_legs import select_visit_trip_legs
from carelog.database.repositories.update_visit_distance import update_visit_distance
from carelog.services.exceptions import InputValidationError
from carelog.services.trips import validate_and_measure_trip
from carelog.services.user_validation import (
    get_active_user,
    get_owner_filter,
    validate_user_id,
)


def save_visit_trip(actor_user_id: int, visit_id: int, legs: list[dict]) -> bool:

    # Saves the legs of the trip driven for a visit and the total distance
    # of the visit in one transaction. A new list replaces the old legs.
    # visits.distance_km stays the only source of kilometres for reports,
    # and the kilometres belong to the worker of the visit (visits.user_id).
    # A worker may save legs only for their own visits; another worker's
    # visit gives False, as a missing visit does.

    # Actor validation. The user is checked in the database below, in the
    # same transaction as the rest of the operation.

    validate_user_id(actor_user_id)

    # Visit ID validation

    if type(visit_id) is not int:
        raise InputValidationError("Visit ID must be an integer")

    if visit_id <= 0:
        raise InputValidationError("Visit ID must be positive")

    # Calculate the total from the same cleaned legs that will be saved.
    validated_legs, total_km = validate_and_measure_trip(legs)

    # Database operation

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        actor = get_active_user(cursor, actor_user_id)
        owner_user_id = get_owner_filter(actor, None)

        # The visit is locked, so two saves for the same visit cannot mix
        # and the worker of the visit cannot change meanwhile.
        status = select_visit_status_for_update(cursor, visit_id, owner_user_id)

        if status is None:
            return False

        if status != "planned" and status != "completed":
            raise InputValidationError("Trip legs cannot be saved for a cancelled visit")

        delete_visit_trip_legs(cursor, visit_id)

        # Positions start from 1 in the order the user gave
        position = 1

        for leg in validated_legs:
            insert_visit_trip_leg(
                cursor,
                actor["id"],
                visit_id,
                position,
                leg["start_location"],
                leg["destination"],
                leg["distance_km"]
            )

            position += 1

        update_visit_distance(cursor, actor["id"], visit_id, total_km)

        connection.commit()

        return True

    except Exception:
        if connection is not None:
            connection.rollback()
        raise

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


def get_visit_trip(actor_user_id: int, visit_id: int) -> list[dict]:

    # A worker gets the legs of their own visits only.

    # Actor validation. The user is checked in the database below, in the
    # same transaction as the rest of the operation.

    validate_user_id(actor_user_id)

    # Visit ID validation
    # A visit without legs, a visit that does not exist, or another
    # worker's visit gives [].

    if type(visit_id) is not int:
        raise InputValidationError("Visit ID must be an integer")

    if visit_id <= 0:
        raise InputValidationError("Visit ID must be positive")

    # Database operation

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        actor = get_active_user(cursor, actor_user_id)
        owner_user_id = get_owner_filter(actor, None)

        legs = select_visit_trip_legs(cursor, visit_id, owner_user_id)

        return legs

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


def get_visit_trip_details(actor_user_id: int, visit_id: int) -> dict | None:

    # Returns the total distance of a visit and the legs of its trip as
    # {"visit_id", "distance_km", "legs"}. Unlike get_visit_trip(), a visit
    # without legs is told apart from a missing one: None means that the
    # visit does not exist or belongs to another worker.

    validate_user_id(actor_user_id)

    if type(visit_id) is not int:
        raise InputValidationError("Visit ID must be an integer")

    if visit_id <= 0:
        raise InputValidationError("Visit ID must be positive")

    # Database operation

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        actor = get_active_user(cursor, actor_user_id)
        owner_user_id = get_owner_filter(actor, None)

        # The visit row is locked while the legs are read, so a save at the
        # same time cannot give a total that does not match the legs.
        visit = select_visit(
            cursor,
            visit_id,
            for_update=True,
            owner_user_id=owner_user_id
        )

        if visit is None:
            return None

        legs = select_visit_trip_legs(cursor, visit_id, owner_user_id)

        return {
            "visit_id": visit["id"],
            "distance_km": visit["distance_km"],
            "legs": legs,
        }

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()
