import json
import logging
from datetime import date, datetime, timedelta, timezone

import pytest

from fastapi import status

from carelog.database.repositories.insert_visit_note import (
    insert_visit_note as real_insert_visit_note,
)
from carelog.database.repositories.select_client_notes import (
    select_client_notes as real_select_client_notes,
)
from carelog.database.repositories.update_visit_note import (
    update_visit_note_record as real_update_visit_note_record,
)
from tests.postgres_helpers import insert_client, insert_service, insert_user


EXPECTED_NOTE_FIELDS = {"id", "visit_id", "content", "created_at", "updated_at"}

VISIT_NOT_FOUND_BODY = {"detail": "Visit not found"}

MISSING_VISIT_ID = 2147483647

NOTE_CREATED_AT = datetime(2026, 12, 1, 9, 0)


def notes_url(visit_id):
    return f"/api/v1/visits/{visit_id}/notes"


@pytest.fixture
def notes_api_database(migrated_cursor, connect_to_test_postgres, monkeypatch):
    database = migrated_cursor.connection.info.dbname

    def get_test_connection():
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr("carelog.services.visit_notes.get_postgres_connection", get_test_connection)
    monkeypatch.setattr("carelog.services.visits.get_postgres_connection", get_test_connection)


def block_service_call(monkeypatch):
    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr(
        "carelog.api.v1.routers.notes.find_visit_notes",
        unexpected_service_call,
    )


def insert_visit_row(cursor, owner_id, status_value="planned", archived=False, client_id=None):
    # Writes a visit row directly, so that any status and an archived client
    # can be set. Without client_id a new client is added. Returns the visit ID.
    if client_id is None:
        client_id = insert_client(cursor, owner_id)

    service_id = insert_service(cursor, owner_id)
    planned_week = None
    completed_date = None

    if status_value == "completed":
        completed_date = date(2026, 12, 1)

    if status_value != "completed":
        planned_week = date(2026, 12, 7)

    if archived:
        cursor.execute("UPDATE clients SET archived_at = NOW() WHERE id = %s", (client_id,))

    cursor.execute(
        """
        INSERT INTO visits (
            client_id, service_id, status, planned_week, completed_date,
            user_id, created_by_user_id
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            client_id,
            service_id,
            status_value,
            planned_week,
            completed_date,
            owner_id,
            owner_id,
        ),
    )

    return cursor.fetchone()[0]


def insert_note_row(cursor, visit_id, content, created_at, creator_id):
    # Writes a note directly, so that created_at can be set. The creator may
    # differ from the visit's worker. Returns the note ID.
    cursor.execute(
        """
        INSERT INTO visit_notes (
            visit_id, content, created_at, updated_at, created_by_user_id
        )
        VALUES (%s, %s, %s, %s, %s)
        RETURNING id
        """,
        (visit_id, content, created_at, created_at, creator_id),
    )

    return cursor.fetchone()[0]


def read_notes(api_client, as_user, user_id, visit_id):
    with as_user(user_id):
        return api_client.get(notes_url(visit_id))


def read_table_rows(cursor):
    # Full rows of the tables that the endpoint could change.
    cursor.execute("SELECT * FROM visits ORDER BY id")
    visits = cursor.fetchall()
    cursor.execute("SELECT * FROM visit_notes ORDER BY id")
    notes = cursor.fetchall()
    return visits, notes


def note_contents(response):
    contents = []

    for note in response.json():
        contents.append(note["content"])

    return contents


def note_ids(response):
    ids = []

    for note in response.json():
        ids.append(note["id"])

    return ids


def test_get_visit_notes_success_for_worker(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    first_id = insert_note_row(
        migrated_cursor, visit_id, "Client ate lunch", NOTE_CREATED_AT, user_ids["worker"]
    )
    second_id = insert_note_row(
        migrated_cursor, visit_id, "Medication given", datetime(2026, 12, 1, 10, 0), user_ids["worker"]
    )

    response = read_notes(api_client, as_user, user_ids["worker"], visit_id)

    assert response.status_code == status.HTTP_200_OK
    assert note_ids(response) == [first_id, second_id]
    assert response.json()[0]["visit_id"] == visit_id
    assert response.json()[1]["visit_id"] == visit_id
    assert note_contents(response) == ["Client ate lunch", "Medication given"]


def test_get_visit_notes_returns_only_approved_fields_and_utc_timestamps(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    insert_note_row(migrated_cursor, visit_id, "Fresh note", NOTE_CREATED_AT, user_ids["admin"])

    response = read_notes(api_client, as_user, user_ids["worker"], visit_id)

    assert response.status_code == status.HTTP_200_OK
    assert len(response.json()) == 1

    note = response.json()[0]

    assert set(note) == EXPECTED_NOTE_FIELDS

    created_at = datetime.fromisoformat(note["created_at"])
    updated_at = datetime.fromisoformat(note["updated_at"])

    assert created_at.utcoffset() == timedelta(0)
    assert updated_at.utcoffset() == timedelta(0)
    assert created_at == datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
    assert updated_at == datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)


def test_get_visit_notes_ordered_by_created_at_then_id(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    # Inserted out of order on purpose. Expected order: the earliest created_at
    # first, and notes with the same created_at ordered by id.
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    insert_note_row(migrated_cursor, visit_id, "Latest", datetime(2026, 12, 3, 9, 0), user_ids["worker"])
    insert_note_row(migrated_cursor, visit_id, "Same time first", datetime(2026, 12, 1, 9, 0), user_ids["worker"])
    insert_note_row(migrated_cursor, visit_id, "Same time second", datetime(2026, 12, 1, 9, 0), user_ids["worker"])
    insert_note_row(migrated_cursor, visit_id, "Earliest", datetime(2026, 11, 30, 8, 0), user_ids["worker"])

    response = read_notes(api_client, as_user, user_ids["worker"], visit_id)

    assert response.status_code == status.HTTP_200_OK
    assert note_contents(response) == [
        "Earliest",
        "Same time first",
        "Same time second",
        "Latest",
    ]


def test_get_visit_notes_visit_without_notes_gives_empty_list(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])

    response = read_notes(api_client, as_user, user_ids["worker"], visit_id)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == []


@pytest.mark.parametrize("status_value", ["planned", "completed", "cancelled"])
def test_get_visit_notes_readable_for_every_status(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, status_value
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"], status_value=status_value)
    insert_note_row(migrated_cursor, visit_id, "Status note", NOTE_CREATED_AT, user_ids["worker"])

    response = read_notes(api_client, as_user, user_ids["worker"], visit_id)

    assert response.status_code == status.HTTP_200_OK
    assert note_contents(response) == ["Status note"]


def test_get_visit_notes_readable_for_archived_client(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"], archived=True)
    insert_note_row(migrated_cursor, visit_id, "Archived client note", NOTE_CREATED_AT, user_ids["worker"])

    response = read_notes(api_client, as_user, user_ids["worker"], visit_id)

    assert response.status_code == status.HTTP_200_OK
    assert note_contents(response) == ["Archived client note"]


def test_get_visit_notes_admin_reads_any_worker_visit(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    insert_note_row(migrated_cursor, visit_id, "Worker note", NOTE_CREATED_AT, user_ids["worker"])

    response = read_notes(api_client, as_user, user_ids["admin"], visit_id)

    assert response.status_code == status.HTTP_200_OK
    assert note_contents(response) == ["Worker note"]


def test_get_visit_notes_follows_visit_worker_not_note_creator(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    # The note was written by another worker on this worker's visit.
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    insert_note_row(migrated_cursor, visit_id, "Written by colleague", NOTE_CREATED_AT, user_ids["other_worker"])

    visit_worker_response = read_notes(api_client, as_user, user_ids["worker"], visit_id)
    creator_response = read_notes(api_client, as_user, user_ids["other_worker"], visit_id)

    assert visit_worker_response.status_code == status.HTTP_200_OK
    assert note_contents(visit_worker_response) == ["Written by colleague"]
    assert creator_response.status_code == status.HTTP_404_NOT_FOUND
    assert creator_response.json() == VISIT_NOT_FOUND_BODY


def test_get_visit_notes_follows_current_worker_after_reassignment(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    insert_note_row(migrated_cursor, visit_id, "Handover note", NOTE_CREATED_AT, user_ids["worker"])

    with as_user(user_ids["admin"]):
        change_response = api_client.patch(
            f"/api/v1/visits/{visit_id}/worker",
            json={"user_id": user_ids["other_worker"]},
        )

    assert change_response.status_code == status.HTTP_204_NO_CONTENT

    old_worker_response = read_notes(api_client, as_user, user_ids["worker"], visit_id)
    new_worker_response = read_notes(api_client, as_user, user_ids["other_worker"], visit_id)

    assert old_worker_response.status_code == status.HTTP_404_NOT_FOUND
    assert old_worker_response.json() == VISIT_NOT_FOUND_BODY
    assert new_worker_response.status_code == status.HTTP_200_OK
    assert note_contents(new_worker_response) == ["Handover note"]


def test_get_visit_notes_excludes_notes_of_other_visits(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    first_visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    second_visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    insert_note_row(migrated_cursor, first_visit_id, "First visit note", NOTE_CREATED_AT, user_ids["worker"])
    insert_note_row(migrated_cursor, second_visit_id, "Second visit note", NOTE_CREATED_AT, user_ids["worker"])

    response = read_notes(api_client, as_user, user_ids["worker"], first_visit_id)

    assert response.status_code == status.HTTP_200_OK
    assert note_contents(response) == ["First visit note"]
    assert response.json()[0]["visit_id"] == first_visit_id
    assert len(response.json()) == 1


def test_get_visit_notes_other_worker_visit_and_missing_give_same_404(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    other_visit_id = insert_visit_row(migrated_cursor, user_ids["other_worker"])
    insert_note_row(migrated_cursor, other_visit_id, "Private note", NOTE_CREATED_AT, user_ids["other_worker"])

    other_response = read_notes(api_client, as_user, user_ids["worker"], other_visit_id)
    missing_response = read_notes(api_client, as_user, user_ids["worker"], MISSING_VISIT_ID)

    assert other_response.status_code == status.HTTP_404_NOT_FOUND
    assert other_response.json() == VISIT_NOT_FOUND_BODY
    assert missing_response.status_code == status.HTTP_404_NOT_FOUND
    assert missing_response.json() == VISIT_NOT_FOUND_BODY
    assert other_response.text == missing_response.text


@pytest.mark.parametrize("visit_id", ["0", "-1", "2147483648", "abc", "1.5"])
def test_get_visit_notes_invalid_id_gives_422(
    api_client, as_user, notes_api_database, user_ids, visit_id
):
    with as_user(user_ids["worker"]):
        response = api_client.get(f"/api/v1/visits/{visit_id}/notes")

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


def test_get_visit_notes_unknown_user(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    unknown_user_id = max(user_ids.values()) + 1000

    with as_user(unknown_user_id):
        response = api_client.get(notes_url(visit_id))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize(
    "settings",
    [{}, {"CARELOG_ENV": "production"}],
    ids=["no_settings", "not_development"],
)
def test_get_visit_notes_unauthenticated(api_client, monkeypatch, settings):
    def fixed_settings(path):
        return settings

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", fixed_settings)
    block_service_call(monkeypatch)

    response = api_client.get(notes_url(1))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_get_visit_notes_inactive_user(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, role
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    insert_note_row(migrated_cursor, visit_id, "Inactive check", NOTE_CREATED_AT, user_ids["worker"])
    inactive_id = insert_user(migrated_cursor, f"inactive.notes.{role}@example.com", role, False)

    with as_user(inactive_id):
        response = api_client.get(notes_url(visit_id))

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_get_visit_notes_actor_id_cannot_be_overridden(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    admin_id = user_ids["admin"]

    with as_user(user_ids["inactive"]):
        response = api_client.get(
            notes_url(visit_id),
            params={"actor_user_id": admin_id, "role": "admin", "user_id": admin_id},
            headers={"X-User-Id": str(admin_id)},
        )

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_get_visit_notes_query_parameters_do_not_widen_worker_access(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    other_visit_id = insert_visit_row(migrated_cursor, user_ids["other_worker"])
    insert_note_row(migrated_cursor, other_visit_id, "Other note", NOTE_CREATED_AT, user_ids["other_worker"])

    with as_user(user_ids["worker"]):
        response = api_client.get(
            notes_url(other_visit_id),
            params={"user_id": user_ids["other_worker"], "actor_user_id": user_ids["admin"]},
        )

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert response.json() == VISIT_NOT_FOUND_BODY


def test_get_visit_notes_changes_no_rows(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    insert_note_row(migrated_cursor, visit_id, "Unchanged note", NOTE_CREATED_AT, user_ids["worker"])
    rows_before = read_table_rows(migrated_cursor)

    read_notes(api_client, as_user, user_ids["worker"], visit_id)
    read_notes(api_client, as_user, user_ids["admin"], visit_id)
    read_notes(api_client, as_user, user_ids["other_worker"], visit_id)
    read_notes(api_client, as_user, user_ids["worker"], MISSING_VISIT_ID)

    rows_after = read_table_rows(migrated_cursor)

    assert rows_after == rows_before


def test_get_visit_notes_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    operation = document["paths"]["/api/v1/visits/{visit_id}/notes"]["get"]
    responses = operation["responses"]

    success_schema = responses["200"]["content"]["application/json"]["schema"]

    assert success_schema["type"] == "array"
    assert success_schema["items"] == {"$ref": "#/components/schemas/NoteResponse"}
    assert responses["401"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/AuthenticationRequiredResponse"
    }
    assert responses["403"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/ForbiddenResponse"
    }
    assert responses["404"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/VisitNotFoundResponse"
    }
    assert responses["422"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/InvalidInputResponse"
    }


# GET /notes/{note_id}


MISSING_NOTE_ID = 2147483647

NOTE_NOT_FOUND_BODY = {"detail": "Note not found"}


def note_url(note_id):
    return f"/api/v1/notes/{note_id}"


def read_note_by_id(api_client, as_user, user_id, note_id):
    with as_user(user_id):
        return api_client.get(note_url(note_id))


def test_get_note_success_for_worker(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(migrated_cursor, visit_id, "Single note", NOTE_CREATED_AT, user_ids["worker"])

    response = read_note_by_id(api_client, as_user, user_ids["worker"], note_id)

    assert response.status_code == status.HTTP_200_OK
    assert set(response.json()) == EXPECTED_NOTE_FIELDS
    assert response.json()["id"] == note_id
    assert response.json()["visit_id"] == visit_id
    assert response.json()["content"] == "Single note"


def test_get_note_utc_timestamps_and_same_shape_as_list(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(migrated_cursor, visit_id, "Shape check", NOTE_CREATED_AT, user_ids["worker"])

    single = read_note_by_id(api_client, as_user, user_ids["worker"], note_id)
    listed = read_notes(api_client, as_user, user_ids["worker"], visit_id)

    assert single.status_code == status.HTTP_200_OK
    assert single.json() == listed.json()[0]

    created_at = datetime.fromisoformat(single.json()["created_at"])
    updated_at = datetime.fromisoformat(single.json()["updated_at"])

    assert created_at.utcoffset() == timedelta(0)
    assert updated_at.utcoffset() == timedelta(0)
    assert created_at == datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)


@pytest.mark.parametrize("note_id", ["0", "-1", "2147483648", "abc", "1.5"])
def test_get_note_invalid_id_gives_422(
    api_client, as_user, notes_api_database, user_ids, note_id
):
    with as_user(user_ids["worker"]):
        response = api_client.get(f"/api/v1/notes/{note_id}")

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


def test_get_note_missing_and_other_worker_note_give_same_404(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    other_visit_id = insert_visit_row(migrated_cursor, user_ids["other_worker"])
    other_note_id = insert_note_row(
        migrated_cursor, other_visit_id, "Private note", NOTE_CREATED_AT, user_ids["other_worker"]
    )

    other_response = read_note_by_id(api_client, as_user, user_ids["worker"], other_note_id)
    missing_response = read_note_by_id(api_client, as_user, user_ids["worker"], MISSING_NOTE_ID)

    assert other_response.status_code == status.HTTP_404_NOT_FOUND
    assert other_response.json() == NOTE_NOT_FOUND_BODY
    assert missing_response.status_code == status.HTTP_404_NOT_FOUND
    assert missing_response.json() == NOTE_NOT_FOUND_BODY
    assert other_response.text == missing_response.text


def test_get_note_admin_reads_any_note(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(migrated_cursor, visit_id, "Admin view", NOTE_CREATED_AT, user_ids["worker"])

    response = read_note_by_id(api_client, as_user, user_ids["admin"], note_id)

    assert response.status_code == status.HTTP_200_OK
    assert response.json()["content"] == "Admin view"


def test_get_note_follows_visit_worker_not_note_creator(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(
        migrated_cursor, visit_id, "Written by colleague", NOTE_CREATED_AT, user_ids["other_worker"]
    )

    visit_worker_response = read_note_by_id(api_client, as_user, user_ids["worker"], note_id)
    creator_response = read_note_by_id(api_client, as_user, user_ids["other_worker"], note_id)

    assert visit_worker_response.status_code == status.HTTP_200_OK
    assert creator_response.status_code == status.HTTP_404_NOT_FOUND
    assert creator_response.json() == NOTE_NOT_FOUND_BODY


def test_get_note_follows_current_worker_after_reassignment(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(migrated_cursor, visit_id, "Handover", NOTE_CREATED_AT, user_ids["worker"])

    with as_user(user_ids["admin"]):
        change_response = api_client.patch(
            f"/api/v1/visits/{visit_id}/worker",
            json={"user_id": user_ids["other_worker"]},
        )

    assert change_response.status_code == status.HTTP_204_NO_CONTENT

    old_worker_response = read_note_by_id(api_client, as_user, user_ids["worker"], note_id)
    new_worker_response = read_note_by_id(api_client, as_user, user_ids["other_worker"], note_id)

    assert old_worker_response.status_code == status.HTTP_404_NOT_FOUND
    assert old_worker_response.json() == NOTE_NOT_FOUND_BODY
    assert new_worker_response.status_code == status.HTTP_200_OK
    assert new_worker_response.json()["content"] == "Handover"


@pytest.mark.parametrize("status_value", ["planned", "completed", "cancelled"])
def test_get_note_readable_for_every_status(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, status_value
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"], status_value=status_value)
    note_id = insert_note_row(migrated_cursor, visit_id, "Status note", NOTE_CREATED_AT, user_ids["worker"])

    response = read_note_by_id(api_client, as_user, user_ids["worker"], note_id)

    assert response.status_code == status.HTTP_200_OK
    assert response.json()["content"] == "Status note"


def test_get_note_readable_for_archived_client(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"], archived=True)
    note_id = insert_note_row(migrated_cursor, visit_id, "Archived note", NOTE_CREATED_AT, user_ids["worker"])

    response = read_note_by_id(api_client, as_user, user_ids["worker"], note_id)

    assert response.status_code == status.HTTP_200_OK
    assert response.json()["content"] == "Archived note"


def test_get_note_unknown_user(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(migrated_cursor, visit_id, "Unknown user", NOTE_CREATED_AT, user_ids["worker"])
    unknown_user_id = max(user_ids.values()) + 1000

    response = read_note_by_id(api_client, as_user, unknown_user_id, note_id)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize(
    "settings",
    [{}, {"CARELOG_ENV": "production"}],
    ids=["no_settings", "not_development"],
)
def test_get_note_unauthenticated(api_client, monkeypatch, settings):
    def fixed_settings(path):
        return settings

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", fixed_settings)
    monkeypatch.setattr("carelog.api.v1.routers.notes.find_visit_note", unexpected_service_call)

    response = api_client.get(note_url(1))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_get_note_inactive_user(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, role
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(migrated_cursor, visit_id, "Inactive check", NOTE_CREATED_AT, user_ids["worker"])
    inactive_id = insert_user(migrated_cursor, f"inactive.get.note.{role}@example.com", role, False)

    response = read_note_by_id(api_client, as_user, inactive_id, note_id)

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_get_note_actor_id_cannot_be_overridden(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(migrated_cursor, visit_id, "Override check", NOTE_CREATED_AT, user_ids["worker"])
    admin_id = user_ids["admin"]

    with as_user(user_ids["inactive"]):
        response = api_client.get(
            note_url(note_id),
            params={"actor_user_id": admin_id, "role": "admin", "user_id": admin_id},
            headers={"X-User-Id": str(admin_id)},
        )

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_get_note_changes_no_rows(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(migrated_cursor, visit_id, "Unchanged", NOTE_CREATED_AT, user_ids["worker"])
    rows_before = read_note_tables(migrated_cursor)

    read_note_by_id(api_client, as_user, user_ids["worker"], note_id)
    read_note_by_id(api_client, as_user, user_ids["admin"], note_id)
    read_note_by_id(api_client, as_user, user_ids["other_worker"], note_id)
    read_note_by_id(api_client, as_user, user_ids["worker"], MISSING_NOTE_ID)

    assert read_note_tables(migrated_cursor) == rows_before


def test_get_note_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    operation = document["paths"]["/api/v1/notes/{note_id}"]["get"]
    responses = operation["responses"]

    assert responses["200"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/NoteResponse"
    }
    assert responses["401"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/AuthenticationRequiredResponse"
    }
    assert responses["403"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/ForbiddenResponse"
    }
    assert responses["404"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/NoteNotFoundResponse"
    }
    assert responses["422"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/InvalidInputResponse"
    }


# GET /clients/{client_id}/notes


MISSING_CLIENT_ID = 2147483647

# Winter (UTC+2) and summer (UTC+3) local midnight in Europe/Helsinki.
# Each row is (label, UTC created_at). The labels are checked in the tests.
HELSINKI_BOUNDARY_NOTES = [
    ("winter_before", datetime(2026, 11, 30, 21, 59)),
    ("winter_start", datetime(2026, 11, 30, 22, 0)),
    ("winter_end", datetime(2026, 12, 1, 21, 59)),
    ("winter_after", datetime(2026, 12, 1, 22, 0)),
    ("summer_before", datetime(2026, 6, 30, 20, 59)),
    ("summer_start", datetime(2026, 6, 30, 21, 0)),
    ("summer_end", datetime(2026, 7, 1, 20, 59)),
    ("summer_after", datetime(2026, 7, 1, 21, 0)),
]


def client_notes_url(client_id):
    return f"/api/v1/clients/{client_id}/notes"


def read_client_notes(api_client, as_user, user_id, client_id, params=None):
    with as_user(user_id):
        return api_client.get(client_notes_url(client_id), params=params)


def insert_helsinki_notes(cursor, visit_id, creator_id):
    for label, created_at in HELSINKI_BOUNDARY_NOTES:
        insert_note_row(cursor, visit_id, label, created_at, creator_id)


def test_get_client_notes_returns_all_visits_oldest_first(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    first_visit = insert_visit_row(migrated_cursor, user_ids["worker"], client_id=client_id)
    second_visit = insert_visit_row(migrated_cursor, user_ids["worker"], client_id=client_id)
    insert_note_row(migrated_cursor, second_visit, "Second late", datetime(2026, 12, 3, 9, 0), user_ids["worker"])
    insert_note_row(migrated_cursor, first_visit, "First early", datetime(2026, 12, 1, 9, 0), user_ids["worker"])
    insert_note_row(migrated_cursor, first_visit, "First same time", datetime(2026, 12, 1, 9, 0), user_ids["worker"])

    response = read_client_notes(api_client, as_user, user_ids["worker"], client_id)

    assert response.status_code == status.HTTP_200_OK
    assert set(response.json()[0]) == EXPECTED_NOTE_FIELDS
    assert note_contents(response) == ["First early", "First same time", "Second late"]


def test_get_client_notes_worker_sees_only_own_visits_admin_sees_all(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    own_visit = insert_visit_row(migrated_cursor, user_ids["worker"], client_id=client_id)
    other_visit = insert_visit_row(migrated_cursor, user_ids["other_worker"], client_id=client_id)
    insert_note_row(migrated_cursor, own_visit, "Own visit", NOTE_CREATED_AT, user_ids["worker"])
    insert_note_row(migrated_cursor, other_visit, "Other visit", NOTE_CREATED_AT, user_ids["other_worker"])

    worker_response = read_client_notes(api_client, as_user, user_ids["worker"], client_id)
    admin_response = read_client_notes(api_client, as_user, user_ids["admin"], client_id)

    assert note_contents(worker_response) == ["Own visit"]
    assert note_contents(admin_response) == ["Own visit", "Other visit"]


def test_get_client_notes_follows_current_worker_after_reassignment(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"], client_id=client_id)
    insert_note_row(migrated_cursor, visit_id, "Handover", NOTE_CREATED_AT, user_ids["worker"])

    with as_user(user_ids["admin"]):
        change_response = api_client.patch(
            f"/api/v1/visits/{visit_id}/worker",
            json={"user_id": user_ids["other_worker"]},
        )

    assert change_response.status_code == status.HTTP_204_NO_CONTENT

    old_worker_response = read_client_notes(api_client, as_user, user_ids["worker"], client_id)
    new_worker_response = read_client_notes(api_client, as_user, user_ids["other_worker"], client_id)

    assert old_worker_response.status_code == status.HTTP_200_OK
    assert old_worker_response.json() == []
    assert note_contents(new_worker_response) == ["Handover"]


def test_get_client_notes_excludes_other_clients(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    first_client = insert_client(migrated_cursor, user_ids["worker"])
    second_client = insert_client(migrated_cursor, user_ids["worker"])
    first_visit = insert_visit_row(migrated_cursor, user_ids["worker"], client_id=first_client)
    second_visit = insert_visit_row(migrated_cursor, user_ids["worker"], client_id=second_client)
    insert_note_row(migrated_cursor, first_visit, "First client", NOTE_CREATED_AT, user_ids["worker"])
    insert_note_row(migrated_cursor, second_visit, "Second client", NOTE_CREATED_AT, user_ids["worker"])

    response = read_client_notes(api_client, as_user, user_ids["worker"], first_client)

    assert note_contents(response) == ["First client"]


@pytest.mark.parametrize(
    "start_date, end_date, expected_labels",
    [
        (None, None, [
            "summer_before", "summer_start", "summer_end", "summer_after",
            "winter_before", "winter_start", "winter_end", "winter_after",
        ]),
        ("2026-12-01", None, ["winter_start", "winter_end", "winter_after"]),
        (None, "2026-12-01", [
            "summer_before", "summer_start", "summer_end", "summer_after",
            "winter_before", "winter_start", "winter_end",
        ]),
        ("2026-12-01", "2026-12-01", ["winter_start", "winter_end"]),
        ("2026-06-30", "2026-06-30", ["summer_before"]),
        ("2026-07-01", "2026-07-01", ["summer_start", "summer_end"]),
        ("2026-06-30", "2026-07-01", ["summer_before", "summer_start", "summer_end"]),
    ],
    ids=[
        "no_filter", "only_start", "only_end", "winter_same_day",
        "summer_day_30", "summer_day_1", "summer_both_days",
    ],
)
def test_get_client_notes_date_filters_use_helsinki_day(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids,
    start_date, end_date, expected_labels
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"], client_id=client_id)
    insert_helsinki_notes(migrated_cursor, visit_id, user_ids["worker"])

    params = {}

    if start_date is not None:
        params["start_date"] = start_date

    if end_date is not None:
        params["end_date"] = end_date

    response = read_client_notes(api_client, as_user, user_ids["worker"], client_id, params=params)

    assert response.status_code == status.HTTP_200_OK
    assert note_contents(response) == expected_labels


def test_get_client_notes_date_filters_at_extreme_dates(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"], client_id=client_id)
    insert_note_row(migrated_cursor, visit_id, "Year one", datetime(1, 1, 1, 12, 0), user_ids["worker"])
    insert_note_row(migrated_cursor, visit_id, "Year nine999", datetime(9999, 12, 31, 12, 0), user_ids["worker"])

    all_response = read_client_notes(api_client, as_user, user_ids["worker"], client_id)
    first_day = read_client_notes(
        api_client, as_user, user_ids["worker"], client_id,
        params={"start_date": "0001-01-01", "end_date": "0001-01-01"},
    )
    last_day = read_client_notes(
        api_client, as_user, user_ids["worker"], client_id,
        params={"start_date": "9999-12-31"},
    )

    assert note_contents(all_response) == ["Year one", "Year nine999"]
    assert note_contents(first_day) == ["Year one"]
    assert note_contents(last_day) == ["Year nine999"]


def test_get_client_notes_start_after_end_gives_422(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])

    response = read_client_notes(
        api_client, as_user, user_ids["worker"], client_id,
        params={"start_date": "2026-12-02", "end_date": "2026-12-01"},
    )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize(
    "params",
    [
        {"start_date": "2026-02-30"},
        {"end_date": "2026-13-01"},
        {"start_date": "abc"},
        {"end_date": "2026-12-01T10:00:00"},
    ],
    ids=["impossible_day", "impossible_month", "text", "datetime_value"],
)
def test_get_client_notes_invalid_date_gives_422(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, params
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])

    response = read_client_notes(api_client, as_user, user_ids["worker"], client_id, params=params)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


@pytest.mark.parametrize("client_id", ["0", "-1", "2147483648", "abc", "1.5"])
def test_get_client_notes_invalid_client_id_gives_422(
    api_client, as_user, notes_api_database, user_ids, client_id
):
    with as_user(user_ids["worker"]):
        response = api_client.get(f"/api/v1/clients/{client_id}/notes")

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}


def test_get_client_notes_empty_and_unknown_client_give_empty_list(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])

    empty_response = read_client_notes(api_client, as_user, user_ids["worker"], client_id)
    unknown_response = read_client_notes(api_client, as_user, user_ids["worker"], MISSING_CLIENT_ID)

    assert empty_response.status_code == status.HTTP_200_OK
    assert empty_response.json() == []
    assert unknown_response.status_code == status.HTTP_200_OK
    assert unknown_response.json() == []


def test_get_client_notes_other_worker_without_visits_gets_empty_list(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"], client_id=client_id)
    insert_note_row(migrated_cursor, visit_id, "Not yours", NOTE_CREATED_AT, user_ids["worker"])

    response = read_client_notes(api_client, as_user, user_ids["other_worker"], client_id)

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == []


@pytest.mark.parametrize("status_value", ["planned", "completed", "cancelled"])
def test_get_client_notes_includes_visits_of_every_status(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, status_value
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    visit_id = insert_visit_row(
        migrated_cursor, user_ids["worker"], status_value=status_value, client_id=client_id
    )
    insert_note_row(migrated_cursor, visit_id, "Status note", NOTE_CREATED_AT, user_ids["worker"])

    response = read_client_notes(api_client, as_user, user_ids["worker"], client_id)

    assert response.status_code == status.HTTP_200_OK
    assert note_contents(response) == ["Status note"]


def test_get_client_notes_readable_for_archived_client(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"], client_id=client_id, archived=True)
    insert_note_row(migrated_cursor, visit_id, "Archived history", NOTE_CREATED_AT, user_ids["worker"])

    response = read_client_notes(api_client, as_user, user_ids["worker"], client_id)

    assert response.status_code == status.HTTP_200_OK
    assert note_contents(response) == ["Archived history"]


def test_get_client_notes_unknown_user(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    unknown_user_id = max(user_ids.values()) + 1000

    response = read_client_notes(api_client, as_user, unknown_user_id, client_id)

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize(
    "settings",
    [{}, {"CARELOG_ENV": "production"}],
    ids=["no_settings", "not_development"],
)
def test_get_client_notes_unauthenticated(api_client, monkeypatch, settings):
    def fixed_settings(path):
        return settings

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", fixed_settings)
    monkeypatch.setattr("carelog.api.v1.routers.notes.get_client_notes", unexpected_service_call)

    response = api_client.get(client_notes_url(1))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_get_client_notes_inactive_user(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, role
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    inactive_id = insert_user(migrated_cursor, f"inactive.client.notes.{role}@example.com", role, False)

    response = read_client_notes(api_client, as_user, inactive_id, client_id)

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}


def test_get_client_notes_query_parameters_cannot_widen_worker_access(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    own_visit = insert_visit_row(migrated_cursor, user_ids["worker"], client_id=client_id)
    other_visit = insert_visit_row(migrated_cursor, user_ids["other_worker"], client_id=client_id)
    insert_note_row(migrated_cursor, own_visit, "Own", NOTE_CREATED_AT, user_ids["worker"])
    insert_note_row(migrated_cursor, other_visit, "Hidden", NOTE_CREATED_AT, user_ids["other_worker"])

    response = read_client_notes(
        api_client, as_user, user_ids["worker"], client_id,
        params={"actor_user_id": user_ids["admin"], "user_id": user_ids["admin"], "role": "admin"},
    )

    assert response.status_code == status.HTTP_200_OK
    assert note_contents(response) == ["Own"]


def test_get_client_notes_runs_one_query_for_all_visits(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, monkeypatch
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])

    for number in range(3):
        visit_id = insert_visit_row(migrated_cursor, user_ids["worker"], client_id=client_id)
        insert_note_row(migrated_cursor, visit_id, f"Note {number}", NOTE_CREATED_AT, user_ids["worker"])

    calls = []

    def counting_select_client_notes(*args, **kwargs):
        calls.append(1)
        return real_select_client_notes(*args, **kwargs)

    monkeypatch.setattr("carelog.services.visit_notes.select_client_notes", counting_select_client_notes)

    response = read_client_notes(api_client, as_user, user_ids["worker"], client_id)

    assert response.status_code == status.HTTP_200_OK
    assert len(response.json()) == 3
    assert len(calls) == 1


def test_get_client_notes_changes_no_rows(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    client_id = insert_client(migrated_cursor, user_ids["worker"])
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"], client_id=client_id)
    insert_note_row(migrated_cursor, visit_id, "Unchanged", NOTE_CREATED_AT, user_ids["worker"])
    rows_before = read_note_tables(migrated_cursor)

    read_client_notes(api_client, as_user, user_ids["worker"], client_id)
    read_client_notes(api_client, as_user, user_ids["admin"], client_id, params={"start_date": "2026-12-01"})
    read_client_notes(api_client, as_user, user_ids["worker"], MISSING_CLIENT_ID)

    assert read_note_tables(migrated_cursor) == rows_before


def test_get_client_notes_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    operation = document["paths"]["/api/v1/clients/{client_id}/notes"]["get"]
    responses = operation["responses"]
    parameter_names = []

    for parameter in operation["parameters"]:
        parameter_names.append(parameter["name"])

    success_schema = responses["200"]["content"]["application/json"]["schema"]

    assert success_schema["type"] == "array"
    assert success_schema["items"] == {"$ref": "#/components/schemas/NoteResponse"}
    assert "start_date" in parameter_names
    assert "end_date" in parameter_names
    assert responses["401"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/AuthenticationRequiredResponse"
    }
    assert responses["403"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/ForbiddenResponse"
    }
    assert responses["422"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/InvalidInputResponse"
    }


# PATCH /notes/{note_id}


PAST_NOTE_CREATED_AT = datetime(2020, 1, 1, 9, 0)


def patch_note(api_client, as_user, user_id, note_id, body):
    with as_user(user_id):
        return api_client.patch(note_url(note_id), json=body)


def patch_raw_note(api_client, as_user, user_id, note_id, content):
    with as_user(user_id):
        return api_client.patch(
            note_url(note_id),
            content=content,
            headers={"Content-Type": "application/json"},
        )


def read_note_row(cursor, note_id):
    # The note as saved: its visit, creator, editor and timestamps.
    cursor.execute(
        """
        SELECT id, visit_id, content, created_at, created_by_user_id,
               updated_at, updated_by_user_id
        FROM visit_notes
        WHERE id = %s
        """,
        (note_id,),
    )
    return cursor.fetchone()


def read_note_history(cursor, note_id):
    cursor.execute(
        """
        SELECT note_id, old_content, new_content, edited_at, edited_by_user_id
        FROM visit_note_history
        WHERE note_id = %s
        ORDER BY id
        """,
        (note_id,),
    )
    return cursor.fetchall()


def test_patch_note_updates_only_content_for_worker(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(
        migrated_cursor, visit_id, "Old text", PAST_NOTE_CREATED_AT, user_ids["worker"]
    )
    visit_before = read_note_tables(migrated_cursor)[0]
    row_before = read_note_row(migrated_cursor, note_id)

    response = patch_note(api_client, as_user, user_ids["worker"], note_id, {"content": "New text"})

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert response.content == b""

    row_after = read_note_row(migrated_cursor, note_id)

    assert row_after[2] == "New text"
    assert row_after[1] == row_before[1]
    assert row_after[3] == row_before[3]
    assert row_after[4] == row_before[4]
    assert row_after[5] > row_before[5]
    assert row_after[6] == user_ids["worker"]
    assert read_note_tables(migrated_cursor)[0] == visit_before


def test_patch_note_saves_one_history_row_with_editor(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(
        migrated_cursor, visit_id, "Original", PAST_NOTE_CREATED_AT, user_ids["worker"]
    )

    response = patch_note(api_client, as_user, user_ids["worker"], note_id, {"content": "Corrected"})

    assert response.status_code == status.HTTP_204_NO_CONTENT

    row = read_note_row(migrated_cursor, note_id)
    history = read_note_history(migrated_cursor, note_id)

    assert len(history) == 1
    assert history[0][1] == "Original"
    assert history[0][2] == "Corrected"
    assert history[0][3] == row[5]
    assert history[0][4] == user_ids["worker"]


def test_patch_note_trims_content(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(
        migrated_cursor, visit_id, "Old text", PAST_NOTE_CREATED_AT, user_ids["worker"]
    )

    response = patch_note(
        api_client, as_user, user_ids["worker"], note_id, {"content": "  \tFirst\nSecond  \n"}
    )

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert read_note_row(migrated_cursor, note_id)[2] == "First\nSecond"


def test_patch_note_identical_content_changes_nothing(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(
        migrated_cursor, visit_id, "Same text", PAST_NOTE_CREATED_AT, user_ids["worker"]
    )
    before = read_note_tables(migrated_cursor)

    response = patch_note(api_client, as_user, user_ids["admin"], note_id, {"content": "  Same text  "})

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert read_note_tables(migrated_cursor) == before
    assert read_note_row(migrated_cursor, note_id)[6] is None
    assert read_note_history(migrated_cursor, note_id) == []


def test_patch_note_two_edits_give_two_history_rows(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(
        migrated_cursor, visit_id, "Draft", PAST_NOTE_CREATED_AT, user_ids["worker"]
    )

    first = patch_note(api_client, as_user, user_ids["worker"], note_id, {"content": "One"})
    second = patch_note(api_client, as_user, user_ids["admin"], note_id, {"content": "Two"})

    assert first.status_code == status.HTTP_204_NO_CONTENT
    assert second.status_code == status.HTTP_204_NO_CONTENT

    history = read_note_history(migrated_cursor, note_id)

    assert len(history) == 2
    assert history[0][1:3] == ("Draft", "One")
    assert history[0][4] == user_ids["worker"]
    assert history[1][1:3] == ("One", "Two")
    assert history[1][4] == user_ids["admin"]
    assert read_note_row(migrated_cursor, note_id)[6] == user_ids["admin"]


@pytest.mark.parametrize(
    "body_text",
    [
        '{"content": ""}',
        '{"content": "   \\n\\t  "}',
        '{"content": null}',
        '{}',
        '{"content": 123}',
        '{"content": ["a"]}',
        '{"content": "A\\u0000B"}',
        '{"content": "\\ud800"}',
        json.dumps({"content": "a" * 65536}),
        json.dumps({"content": "ä" * 32768}),
    ],
    ids=[
        "empty", "whitespace_only", "null", "empty_object", "number", "list",
        "null_character", "lone_surrogate", "ascii_over_limit", "multibyte_over_limit",
    ],
)
def test_patch_note_invalid_content_rejected_and_unchanged(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, body_text
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(
        migrated_cursor, visit_id, "Stable text", PAST_NOTE_CREATED_AT, user_ids["worker"]
    )
    before = read_note_tables(migrated_cursor)

    response = patch_raw_note(api_client, as_user, user_ids["worker"], note_id, body_text)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_note_tables(migrated_cursor) == before


def test_patch_note_missing_body_rejected_and_unchanged(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(
        migrated_cursor, visit_id, "Stable text", PAST_NOTE_CREATED_AT, user_ids["worker"]
    )
    before = read_note_tables(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = api_client.patch(note_url(note_id))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_note_tables(migrated_cursor) == before


@pytest.mark.parametrize(
    "extra_field",
    [
        {"id": 1},
        {"visit_id": 1},
        {"client_id": 1},
        {"user_id": 1},
        {"created_by_user_id": 1},
        {"updated_by_user_id": 1},
        {"created_at": "2020-01-01T09:00:00Z"},
        {"updated_at": "2020-01-01T09:00:00Z"},
    ],
    ids=[
        "id", "visit_id", "client_id", "user_id", "created_by_user_id",
        "updated_by_user_id", "created_at", "updated_at",
    ],
)
def test_patch_note_extra_fields_rejected_and_unchanged(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, extra_field
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(
        migrated_cursor, visit_id, "Stable text", PAST_NOTE_CREATED_AT, user_ids["worker"]
    )
    before = read_note_tables(migrated_cursor)
    body = dict(valid_note_body("Attempted text"), **extra_field)

    response = patch_note(api_client, as_user, user_ids["worker"], note_id, body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_note_tables(migrated_cursor) == before


@pytest.mark.parametrize("note_id", ["0", "-1", "2147483648", "abc", "1.5"])
def test_patch_note_invalid_id_gives_422(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, note_id
):
    before = read_note_tables(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = api_client.patch(f"/api/v1/notes/{note_id}", json=valid_note_body("Changed"))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_note_tables(migrated_cursor) == before


def test_patch_note_missing_and_other_worker_note_give_same_404_and_change_nothing(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    other_visit_id = insert_visit_row(migrated_cursor, user_ids["other_worker"])
    other_note_id = insert_note_row(
        migrated_cursor, other_visit_id, "Private note", PAST_NOTE_CREATED_AT, user_ids["other_worker"]
    )
    before = read_note_tables(migrated_cursor)

    other_response = patch_note(api_client, as_user, user_ids["worker"], other_note_id, valid_note_body("Changed"))
    missing_response = patch_note(api_client, as_user, user_ids["worker"], MISSING_NOTE_ID, valid_note_body("Changed"))

    assert other_response.status_code == status.HTTP_404_NOT_FOUND
    assert other_response.json() == NOTE_NOT_FOUND_BODY
    assert missing_response.status_code == status.HTTP_404_NOT_FOUND
    assert missing_response.json() == NOTE_NOT_FOUND_BODY
    assert other_response.text == missing_response.text
    assert read_note_tables(migrated_cursor) == before


def test_patch_note_admin_edits_any_note(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(
        migrated_cursor, visit_id, "Worker text", PAST_NOTE_CREATED_AT, user_ids["worker"]
    )

    response = patch_note(api_client, as_user, user_ids["admin"], note_id, valid_note_body("Admin text"))

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert read_note_row(migrated_cursor, note_id)[2] == "Admin text"
    assert read_note_row(migrated_cursor, note_id)[6] == user_ids["admin"]


def test_patch_note_follows_visit_worker_not_note_creator(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(
        migrated_cursor, visit_id, "Colleague text", PAST_NOTE_CREATED_AT, user_ids["other_worker"]
    )
    before = read_note_tables(migrated_cursor)

    creator_response = patch_note(api_client, as_user, user_ids["other_worker"], note_id, valid_note_body("Changed"))

    assert creator_response.status_code == status.HTTP_404_NOT_FOUND
    assert creator_response.json() == NOTE_NOT_FOUND_BODY
    assert read_note_tables(migrated_cursor) == before

    visit_worker_response = patch_note(api_client, as_user, user_ids["worker"], note_id, valid_note_body("Changed"))

    assert visit_worker_response.status_code == status.HTTP_204_NO_CONTENT
    assert read_note_row(migrated_cursor, note_id)[2] == "Changed"


def test_patch_note_follows_current_worker_after_reassignment(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(
        migrated_cursor, visit_id, "Handover", PAST_NOTE_CREATED_AT, user_ids["worker"]
    )

    with as_user(user_ids["admin"]):
        change_response = api_client.patch(
            f"/api/v1/visits/{visit_id}/worker",
            json={"user_id": user_ids["other_worker"]},
        )

    assert change_response.status_code == status.HTTP_204_NO_CONTENT

    old_worker_response = patch_note(api_client, as_user, user_ids["worker"], note_id, valid_note_body("Old"))
    new_worker_response = patch_note(api_client, as_user, user_ids["other_worker"], note_id, valid_note_body("New"))

    assert old_worker_response.status_code == status.HTTP_404_NOT_FOUND
    assert old_worker_response.json() == NOTE_NOT_FOUND_BODY
    assert new_worker_response.status_code == status.HTTP_204_NO_CONTENT
    assert read_note_row(migrated_cursor, note_id)[2] == "New"


@pytest.mark.parametrize("status_value", ["planned", "completed", "cancelled"])
def test_patch_note_editable_for_every_status(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, status_value
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"], status_value=status_value)
    note_id = insert_note_row(
        migrated_cursor, visit_id, "Status text", PAST_NOTE_CREATED_AT, user_ids["worker"]
    )

    response = patch_note(api_client, as_user, user_ids["worker"], note_id, valid_note_body("Edited"))

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert read_note_row(migrated_cursor, note_id)[2] == "Edited"


def test_patch_note_editable_for_archived_client(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"], archived=True)
    note_id = insert_note_row(
        migrated_cursor, visit_id, "Archived text", PAST_NOTE_CREATED_AT, user_ids["worker"]
    )

    response = patch_note(api_client, as_user, user_ids["worker"], note_id, valid_note_body("Edited"))

    assert response.status_code == status.HTTP_204_NO_CONTENT
    assert read_note_row(migrated_cursor, note_id)[2] == "Edited"


def test_patch_note_unknown_user(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(
        migrated_cursor, visit_id, "Stable text", PAST_NOTE_CREATED_AT, user_ids["worker"]
    )
    before = read_note_tables(migrated_cursor)
    unknown_user_id = max(user_ids.values()) + 1000

    response = patch_note(api_client, as_user, unknown_user_id, note_id, valid_note_body("Changed"))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}
    assert read_note_tables(migrated_cursor) == before


@pytest.mark.parametrize(
    "settings",
    [{}, {"CARELOG_ENV": "production"}],
    ids=["no_settings", "not_development"],
)
def test_patch_note_unauthenticated(api_client, monkeypatch, settings):
    def fixed_settings(path):
        return settings

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", fixed_settings)
    monkeypatch.setattr("carelog.api.v1.routers.notes.update_visit_note", unexpected_service_call)

    response = api_client.patch(note_url(1), json=valid_note_body("Changed"))

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_patch_note_inactive_user(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, role
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(
        migrated_cursor, visit_id, "Stable text", PAST_NOTE_CREATED_AT, user_ids["worker"]
    )
    before = read_note_tables(migrated_cursor)
    inactive_id = insert_user(migrated_cursor, f"inactive.patch.note.{role}@example.com", role, False)

    response = patch_note(api_client, as_user, inactive_id, note_id, valid_note_body("Changed"))

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}
    assert read_note_tables(migrated_cursor) == before


def test_patch_note_actor_id_cannot_be_overridden(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(
        migrated_cursor, visit_id, "Stable text", PAST_NOTE_CREATED_AT, user_ids["worker"]
    )
    before = read_note_tables(migrated_cursor)
    admin_id = user_ids["admin"]

    with as_user(user_ids["inactive"]):
        response = api_client.patch(
            note_url(note_id),
            json=valid_note_body("Changed"),
            params={"actor_user_id": admin_id, "role": "admin", "user_id": admin_id},
            headers={"X-User-Id": str(admin_id)},
        )

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}
    assert read_note_tables(migrated_cursor) == before


def test_patch_note_rollback_when_update_fails_after_change(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, monkeypatch
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(
        migrated_cursor, visit_id, "Stable text", PAST_NOTE_CREATED_AT, user_ids["worker"]
    )
    before = read_note_tables(migrated_cursor)

    def update_then_fail(cursor, updated_by_user_id, target_note_id, content, owner_user_id=None):
        real_update_visit_note_record(
            cursor, updated_by_user_id, target_note_id, content, owner_user_id
        )
        raise RuntimeError("Simulated failure after update")

    monkeypatch.setattr("carelog.services.visit_notes.update_visit_note_record", update_then_fail)

    with as_user(user_ids["worker"]):
        with pytest.raises(RuntimeError):
            api_client.patch(note_url(note_id), json=valid_note_body("Changed"))

    assert read_note_tables(migrated_cursor) == before


def test_patch_note_error_responses_and_logs_do_not_contain_note_text(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, caplog
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(
        migrated_cursor, visit_id, "Stable text", PAST_NOTE_CREATED_AT, user_ids["worker"]
    )
    secret_text = "Confidential client remark"
    body_text = json.dumps({"content": secret_text + "\u0000"})

    with caplog.at_level(logging.DEBUG):
        invalid_response = patch_raw_note(api_client, as_user, user_ids["worker"], note_id, body_text)
        missing_response = patch_note(
            api_client, as_user, user_ids["worker"], MISSING_NOTE_ID, valid_note_body(secret_text)
        )

    assert invalid_response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert missing_response.status_code == status.HTTP_404_NOT_FOUND
    assert secret_text not in invalid_response.text
    assert secret_text not in missing_response.text
    assert secret_text not in caplog.text


def test_patch_note_has_no_delete_route(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    note_id = insert_note_row(
        migrated_cursor, visit_id, "Stable text", PAST_NOTE_CREATED_AT, user_ids["worker"]
    )
    before = read_note_tables(migrated_cursor)

    with as_user(user_ids["admin"]):
        response = api_client.delete(note_url(note_id))

    assert response.status_code == status.HTTP_405_METHOD_NOT_ALLOWED
    assert read_note_tables(migrated_cursor) == before


def test_patch_note_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    path_item = document["paths"]["/api/v1/notes/{note_id}"]
    operation = path_item["patch"]
    responses = operation["responses"]

    assert "delete" not in path_item
    assert operation["requestBody"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/NoteUpdate"
    }
    assert "204" in responses
    assert responses["401"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/AuthenticationRequiredResponse"
    }
    assert responses["403"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/ForbiddenResponse"
    }
    assert responses["404"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/NoteNotFoundResponse"
    }
    assert responses["422"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/InvalidInputResponse"
    }


# POST /visits/{visit_id}/notes


def post_note(api_client, as_user, user_id, visit_id, body):
    with as_user(user_id):
        return api_client.post(notes_url(visit_id), json=body)


def post_raw_note(api_client, as_user, user_id, visit_id, content):
    with as_user(user_id):
        return api_client.post(
            notes_url(visit_id),
            content=content,
            headers={"Content-Type": "application/json"},
        )


def read_note_rows(cursor, visit_id):
    # The columns that a create must set, and the note text as saved.
    cursor.execute(
        """
        SELECT id, visit_id, content, created_by_user_id, updated_by_user_id, created_at
        FROM visit_notes
        WHERE visit_id = %s
        ORDER BY id
        """,
        (visit_id,),
    )
    return cursor.fetchall()


def read_note_tables(cursor):
    # Full rows of the tables that a note write could change.
    cursor.execute("SELECT * FROM visits ORDER BY id")
    visits = cursor.fetchall()
    cursor.execute("SELECT * FROM visit_notes ORDER BY id")
    notes = cursor.fetchall()
    cursor.execute("SELECT * FROM visit_note_history ORDER BY id")
    history = cursor.fetchall()
    return visits, notes, history


def valid_note_body(content="Client ate lunch"):
    return {"content": content}


def test_post_note_creates_note_for_worker(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])

    response = post_note(api_client, as_user, user_ids["worker"], visit_id, valid_note_body())

    assert response.status_code == status.HTTP_201_CREATED
    assert set(response.json()) == {"id"}

    rows = read_note_rows(migrated_cursor, visit_id)

    assert len(rows) == 1
    assert rows[0][0] == response.json()["id"]
    assert rows[0][1] == visit_id
    assert rows[0][2] == "Client ate lunch"
    assert rows[0][3] == user_ids["worker"]
    assert rows[0][4] is None
    assert rows[0][5] is not None


def test_post_note_created_note_is_listed_by_get(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])

    post_response = post_note(api_client, as_user, user_ids["worker"], visit_id, valid_note_body("Listed"))
    get_response = read_notes(api_client, as_user, user_ids["worker"], visit_id)

    assert post_response.status_code == status.HTTP_201_CREATED
    assert get_response.status_code == status.HTTP_200_OK
    assert note_ids(get_response) == [post_response.json()["id"]]
    assert note_contents(get_response) == ["Listed"]


def test_post_note_trims_edges_and_keeps_inner_line_breaks(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])

    response = post_note(
        api_client, as_user, user_ids["worker"], visit_id,
        valid_note_body("  \tFirst line\nSecond line  \n"),
    )

    assert response.status_code == status.HTTP_201_CREATED
    assert read_note_rows(migrated_cursor, visit_id)[0][2] == "First line\nSecond line"


@pytest.mark.parametrize(
    "content, expected_status",
    [
        ("a" * 65535, status.HTTP_201_CREATED),
        ("ä" * 32767 + "a", status.HTTP_201_CREATED),
        ("  " + "a" * 65535 + "  ", status.HTTP_201_CREATED),
        ("a" * 65536, status.HTTP_422_UNPROCESSABLE_CONTENT),
        ("ä" * 32768, status.HTTP_422_UNPROCESSABLE_CONTENT),
    ],
    ids=[
        "ascii_exact_limit", "multibyte_exact_limit", "padding_not_counted",
        "ascii_over_limit", "multibyte_over_limit",
    ],
)
def test_post_note_utf8_byte_limit(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, content, expected_status
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    before = read_note_tables(migrated_cursor)

    response = post_note(api_client, as_user, user_ids["worker"], visit_id, valid_note_body(content))

    assert response.status_code == expected_status

    if expected_status == status.HTTP_201_CREATED:
        assert len(read_note_rows(migrated_cursor, visit_id)) == 1
    else:
        assert response.json() == {"detail": "Invalid input"}
        assert read_note_tables(migrated_cursor) == before


@pytest.mark.parametrize(
    "body_text",
    [
        '{"content": ""}',
        '{"content": "   \\n\\t  "}',
        '{"content": null}',
        '{}',
        '{"content": 123}',
        '{"content": true}',
        '{"content": ["a"]}',
        '{"content": {"text": "a"}}',
        '{"content": "A\\u0000B"}',
        '{"content": "\\ud800"}',
    ],
    ids=[
        "empty", "whitespace_only", "null", "missing", "number", "bool",
        "list", "object", "null_character", "lone_surrogate",
    ],
)
def test_post_note_invalid_content_rejected_and_nothing_saved(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, body_text
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    before = read_note_tables(migrated_cursor)

    response = post_raw_note(api_client, as_user, user_ids["worker"], visit_id, body_text)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_note_tables(migrated_cursor) == before


def test_post_note_missing_body_rejected_and_nothing_saved(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    before = read_note_tables(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = api_client.post(notes_url(visit_id))

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_note_tables(migrated_cursor) == before


@pytest.mark.parametrize(
    "extra_field",
    [
        {"visit_id": 1},
        {"client_id": 1},
        {"user_id": 1},
        {"created_by_user_id": 1},
        {"updated_by_user_id": 1},
        {"created_at": "2026-12-01T09:00:00Z"},
        {"updated_at": "2026-12-01T09:00:00Z"},
        {"id": 1},
    ],
    ids=[
        "visit_id", "client_id", "user_id", "created_by_user_id",
        "updated_by_user_id", "created_at", "updated_at", "id",
    ],
)
def test_post_note_extra_fields_rejected_and_nothing_saved(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, extra_field
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    before = read_note_tables(migrated_cursor)
    body = dict(valid_note_body(), **extra_field)

    response = post_note(api_client, as_user, user_ids["worker"], visit_id, body)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_note_tables(migrated_cursor) == before


@pytest.mark.parametrize("visit_id", ["0", "-1", "2147483648", "abc", "1.5"])
def test_post_note_invalid_path_id_gives_422(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, visit_id
):
    before = read_note_tables(migrated_cursor)

    with as_user(user_ids["worker"]):
        response = api_client.post(f"/api/v1/visits/{visit_id}/notes", json=valid_note_body())

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert response.json() == {"detail": "Invalid input"}
    assert read_note_tables(migrated_cursor) == before


@pytest.mark.parametrize("status_value", ["planned", "completed", "cancelled"])
def test_post_note_allowed_for_every_status(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, status_value
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"], status_value=status_value)

    response = post_note(api_client, as_user, user_ids["worker"], visit_id, valid_note_body())

    assert response.status_code == status.HTTP_201_CREATED
    assert len(read_note_rows(migrated_cursor, visit_id)) == 1


def test_post_note_allowed_for_archived_client(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"], archived=True)

    response = post_note(api_client, as_user, user_ids["worker"], visit_id, valid_note_body())

    assert response.status_code == status.HTTP_201_CREATED
    assert len(read_note_rows(migrated_cursor, visit_id)) == 1


def test_post_note_admin_adds_to_any_worker_visit(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    visit_before = read_note_tables(migrated_cursor)[0]

    response = post_note(api_client, as_user, user_ids["admin"], visit_id, valid_note_body())

    assert response.status_code == status.HTTP_201_CREATED
    assert read_note_rows(migrated_cursor, visit_id)[0][3] == user_ids["admin"]
    assert read_note_tables(migrated_cursor)[0] == visit_before


def test_post_note_other_worker_visit_and_missing_give_same_404_and_save_nothing(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    other_visit_id = insert_visit_row(migrated_cursor, user_ids["other_worker"])
    before = read_note_tables(migrated_cursor)

    other_response = post_note(api_client, as_user, user_ids["worker"], other_visit_id, valid_note_body())
    missing_response = post_note(api_client, as_user, user_ids["worker"], MISSING_VISIT_ID, valid_note_body())

    assert other_response.status_code == status.HTTP_404_NOT_FOUND
    assert other_response.json() == VISIT_NOT_FOUND_BODY
    assert missing_response.status_code == status.HTTP_404_NOT_FOUND
    assert missing_response.json() == VISIT_NOT_FOUND_BODY
    assert other_response.text == missing_response.text
    assert read_note_tables(migrated_cursor) == before


def test_post_note_unknown_user(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    before = read_note_tables(migrated_cursor)
    unknown_user_id = max(user_ids.values()) + 1000

    response = post_note(api_client, as_user, unknown_user_id, visit_id, valid_note_body())

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}
    assert read_note_tables(migrated_cursor) == before


@pytest.mark.parametrize(
    "settings",
    [{}, {"CARELOG_ENV": "production"}],
    ids=["no_settings", "not_development"],
)
def test_post_note_unauthenticated(api_client, monkeypatch, settings):
    def fixed_settings(path):
        return settings

    monkeypatch.setattr("carelog.api.dependencies.dotenv_values", fixed_settings)

    def unexpected_service_call(*args, **kwargs):
        pytest.fail("Service must not be called")

    monkeypatch.setattr("carelog.api.v1.routers.notes.add_visit_note", unexpected_service_call)

    response = api_client.post(notes_url(1), json=valid_note_body())

    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert response.json() == {"detail": "Authentication required"}


@pytest.mark.parametrize("role", ["admin", "worker"])
def test_post_note_inactive_user(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, role
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    before = read_note_tables(migrated_cursor)
    inactive_id = insert_user(migrated_cursor, f"inactive.post.notes.{role}@example.com", role, False)

    response = post_note(api_client, as_user, inactive_id, visit_id, valid_note_body())

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}
    assert read_note_tables(migrated_cursor) == before


def test_post_note_actor_id_cannot_be_overridden(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    before = read_note_tables(migrated_cursor)
    admin_id = user_ids["admin"]

    with as_user(user_ids["inactive"]):
        response = api_client.post(
            notes_url(visit_id),
            json=valid_note_body(),
            params={"actor_user_id": admin_id, "role": "admin", "user_id": admin_id},
            headers={"X-User-Id": str(admin_id)},
        )

    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json() == {"detail": "Forbidden"}
    assert read_note_tables(migrated_cursor) == before


def test_post_note_rollback_when_insert_fails(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, monkeypatch
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    before = read_note_tables(migrated_cursor)

    def insert_then_fail(cursor, created_by_user_id, note_visit_id, content):
        real_insert_visit_note(cursor, created_by_user_id, note_visit_id, content)
        raise RuntimeError("Simulated insert failure")

    monkeypatch.setattr("carelog.services.visit_notes.insert_visit_note", insert_then_fail)

    with as_user(user_ids["worker"]):
        with pytest.raises(RuntimeError):
            api_client.post(notes_url(visit_id), json=valid_note_body())

    assert read_note_tables(migrated_cursor) == before


def test_post_note_writes_no_history_row(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    history_before = read_note_tables(migrated_cursor)[2]

    response = post_note(api_client, as_user, user_ids["worker"], visit_id, valid_note_body())

    assert response.status_code == status.HTTP_201_CREATED
    assert read_note_tables(migrated_cursor)[2] == history_before


def test_post_note_error_responses_and_logs_do_not_contain_note_text(
    api_client, as_user, notes_api_database, migrated_cursor, user_ids, caplog
):
    visit_id = insert_visit_row(migrated_cursor, user_ids["worker"])
    secret_text = "Confidential client remark"
    body_text = json.dumps({"content": secret_text + "\u0000"})

    with caplog.at_level(logging.DEBUG):
        response = post_raw_note(api_client, as_user, user_ids["worker"], visit_id, body_text)

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    assert secret_text not in response.text
    assert secret_text not in caplog.text


def test_post_note_openapi_contract(api_client):
    document = api_client.get("/openapi.json").json()

    operation = document["paths"]["/api/v1/visits/{visit_id}/notes"]["post"]
    responses = operation["responses"]

    assert operation["requestBody"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/NoteCreate"
    }
    assert responses["201"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/NoteCreateResponse"
    }
    assert responses["401"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/AuthenticationRequiredResponse"
    }
    assert responses["403"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/ForbiddenResponse"
    }
    assert responses["404"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/VisitNotFoundResponse"
    }
    assert responses["422"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/InvalidInputResponse"
    }
