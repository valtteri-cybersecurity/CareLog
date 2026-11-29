import pytest

from carelog.services.clients import add_client, update_client
from carelog.services.expenses import validate_expense_description
from carelog.services.services import add_service, update_service
from carelog.services.trips import add_trip, update_trip, validate_trip_leg
from carelog.services.visit_notes import validate_note_content
from carelog.services.visits import validate_description, validate_optional_note


def test_note_content_rejects_null_character():
    with pytest.raises(ValueError, match="null character"):
        validate_note_content("Sensitive\x00note")


def test_visit_text_fields_reject_null_character():
    with pytest.raises(ValueError, match="null character"):
        validate_description("Visit\x00description")

    with pytest.raises(ValueError, match="null character"):
        validate_optional_note("Visit\x00note")


def test_expense_description_rejects_null_character():
    with pytest.raises(ValueError, match="null character"):
        validate_expense_description("Receipt\x00description")


def test_client_writes_reject_null_character_before_database():
    with pytest.raises(ValueError, match="null character"):
        add_client(1, "First\x00name", "Last name")

    with pytest.raises(ValueError, match="null character"):
        update_client(1, 1, {"city": "Hel\x00sinki"})


def test_service_writes_reject_null_character_before_database():
    with pytest.raises(ValueError, match="null character"):
        add_service(1, "Service\x00name")

    with pytest.raises(ValueError, match="null character"):
        update_service(1, 1, {"description": "Description\x00text"})


def test_trip_writes_reject_null_character_before_database():
    with pytest.raises(ValueError, match="null character"):
        add_trip(1, 1, "Home\x00address", "Destination")

    with pytest.raises(ValueError, match="null character"):
        update_trip(1, 1, {"destination": "Shop\x00address"})

    with pytest.raises(ValueError, match="null character"):
        validate_trip_leg(
            {
                "start_location": "Home",
                "destination": "Shop\x00address",
                "distance_km": 1,
            }
        )
