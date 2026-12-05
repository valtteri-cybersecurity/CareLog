"""Additional authenticated data (AAD) for encrypted fields.

AES-GCM can authenticate extra data without encrypting it. CareLog uses this
to tie every ciphertext to its context. Decryption succeeds only if exactly
the same bytes are built again, so a ciphertext that is moved to another
record or field is rejected.

AAD version 1 is always 61 bytes. The parts are in this order and all numbers
are unsigned big-endian integers:

    magic "CLAD"       4 bytes
    AAD version        1 byte
    payload format     1 byte
    algorithm suite    1 byte
    scope id           16 bytes
    purpose id         2 bytes
    resource id        2 bytes
    field id           2 bytes
    record id          8 bytes
    revision           8 bytes
    DEK id             16 bytes

The scope id identifies one deployment. The DEK id identifies the data
encryption key of one stored value.

The AAD is not stored in the encrypted payload. The caller must build it again
from trusted values: its own deployment scope, the field and record that the
user is authorized to access, the expected revision and the DEK id of the
protected database row. None of these may be chosen by the request body.

The AAD contains only identifiers and codes. Never add names, contact details
or other personal data to it.
"""

import struct

AAD_MAGIC = b"CLAD"
AAD_VERSION = 1

# The payload format and algorithm suite that AAD version 1 binds. They are
# fixed here and not taken from aead.py, so that a later change of the writer
# cannot silently change the AAD of data that is already encrypted.
AAD_V1_PAYLOAD_FORMAT = 1
AAD_V1_ALGORITHM_SUITE = 1

# ">" means big-endian without padding. Every part has a fixed width, so two
# different contexts can never produce the same bytes. The total size must
# equal AAD_BYTE_LENGTH in aead.py.
AAD_LAYOUT = ">4sBBB16sHHHQQ16s"

SCOPE_ID_BYTE_LENGTH = 16
DEK_ID_BYTE_LENGTH = 16

# Record ids and revisions start at 1. The upper limit is the largest value of
# a PostgreSQL bigint column.
MIN_NUMBER = 1
MAX_NUMBER = 2**63 - 1

# The numbers below become part of encrypted data. Never change an assigned
# number or reuse it for something else, or old data can no longer be read.
PURPOSE_BUSINESS_FIELD = 1
PURPOSE_AUTHENTICATOR_SEED = 2

RESOURCE_VISIT_NOTE_REVISION = 1
RESOURCE_CLIENT = 2
RESOURCE_VISIT = 3
RESOURCE_EXPENSE = 4
RESOURCE_SAVED_TRIP = 5
RESOURCE_VISIT_TRIP_LEG = 6
RESOURCE_USER_PROFILE = 7
RESOURCE_AUTHENTICATOR_REGISTRATION = 8

# Each approved field is a (purpose id, resource id, field id) tuple.
VISIT_NOTE_CONTENT = (PURPOSE_BUSINESS_FIELD, RESOURCE_VISIT_NOTE_REVISION, 1)

CLIENT_STREET_ADDRESS = (PURPOSE_BUSINESS_FIELD, RESOURCE_CLIENT, 1)
CLIENT_POSTAL_CODE = (PURPOSE_BUSINESS_FIELD, RESOURCE_CLIENT, 2)
CLIENT_CITY = (PURPOSE_BUSINESS_FIELD, RESOURCE_CLIENT, 3)
CLIENT_PHONE = (PURPOSE_BUSINESS_FIELD, RESOURCE_CLIENT, 4)
CLIENT_EMAIL = (PURPOSE_BUSINESS_FIELD, RESOURCE_CLIENT, 5)
CLIENT_FIRST_NAME = (PURPOSE_BUSINESS_FIELD, RESOURCE_CLIENT, 6)
CLIENT_LAST_NAME = (PURPOSE_BUSINESS_FIELD, RESOURCE_CLIENT, 7)

VISIT_DESCRIPTION = (PURPOSE_BUSINESS_FIELD, RESOURCE_VISIT, 1)

EXPENSE_DESCRIPTION = (PURPOSE_BUSINESS_FIELD, RESOURCE_EXPENSE, 1)

SAVED_TRIP_START_LOCATION = (PURPOSE_BUSINESS_FIELD, RESOURCE_SAVED_TRIP, 1)
SAVED_TRIP_DESTINATION = (PURPOSE_BUSINESS_FIELD, RESOURCE_SAVED_TRIP, 2)

TRIP_LEG_START_LOCATION = (PURPOSE_BUSINESS_FIELD, RESOURCE_VISIT_TRIP_LEG, 1)
TRIP_LEG_DESTINATION = (PURPOSE_BUSINESS_FIELD, RESOURCE_VISIT_TRIP_LEG, 2)

USER_PROFILE_EMAIL = (PURPOSE_BUSINESS_FIELD, RESOURCE_USER_PROFILE, 1)
USER_PROFILE_DISPLAY_NAME = (PURPOSE_BUSINESS_FIELD, RESOURCE_USER_PROFILE, 2)

AUTHENTICATOR_TOTP_SEED = (
    PURPOSE_AUTHENTICATOR_SEED,
    RESOURCE_AUTHENTICATOR_REGISTRATION,
    1,
)

# Only these exact combinations are accepted. A frozenset cannot be changed
# while the program is running.
APPROVED_FIELDS = frozenset(
    {
        VISIT_NOTE_CONTENT,
        CLIENT_STREET_ADDRESS,
        CLIENT_POSTAL_CODE,
        CLIENT_CITY,
        CLIENT_PHONE,
        CLIENT_EMAIL,
        CLIENT_FIRST_NAME,
        CLIENT_LAST_NAME,
        VISIT_DESCRIPTION,
        EXPENSE_DESCRIPTION,
        SAVED_TRIP_START_LOCATION,
        SAVED_TRIP_DESTINATION,
        TRIP_LEG_START_LOCATION,
        TRIP_LEG_DESTINATION,
        USER_PROFILE_EMAIL,
        USER_PROFILE_DISPLAY_NAME,
        AUTHENTICATOR_TOTP_SEED,
    }
)

# Error messages are fixed so that input values can never appear in them.
SCOPE_ID_TYPE_ERROR = "scope_id must be bytes"
DEK_ID_TYPE_ERROR = "dek_id must be bytes"
PURPOSE_ID_TYPE_ERROR = "purpose_id must be int"
RESOURCE_ID_TYPE_ERROR = "resource_id must be int"
FIELD_ID_TYPE_ERROR = "field_id must be int"
RECORD_ID_TYPE_ERROR = "record_id must be int"
REVISION_TYPE_ERROR = "revision must be int"
SCOPE_ID_VALUE_ERROR = "invalid scope_id"
DEK_ID_VALUE_ERROR = "invalid dek_id"
FIELD_VALUE_ERROR = "unsupported field context"
RECORD_ID_VALUE_ERROR = "invalid record_id"
REVISION_VALUE_ERROR = "invalid revision"


def build_field_aad(
    *,
    scope_id: bytes,
    purpose_id: int,
    resource_id: int,
    field_id: int,
    record_id: int,
    revision: int,
    dek_id: bytes,
) -> bytes:
    """Return the 61-byte AAD of one encrypted field value.

    All arguments are required and must be given by name, so that two values of
    the same type cannot be swapped by their position. A wrong type raises
    TypeError and an unacceptable value raises ValueError.
    """
    _check_binary_id(
        scope_id,
        SCOPE_ID_BYTE_LENGTH,
        SCOPE_ID_TYPE_ERROR,
        SCOPE_ID_VALUE_ERROR,
    )
    _check_field(purpose_id, resource_id, field_id)
    _check_number(record_id, RECORD_ID_TYPE_ERROR, RECORD_ID_VALUE_ERROR)
    _check_number(revision, REVISION_TYPE_ERROR, REVISION_VALUE_ERROR)
    _check_binary_id(
        dek_id,
        DEK_ID_BYTE_LENGTH,
        DEK_ID_TYPE_ERROR,
        DEK_ID_VALUE_ERROR,
    )

    # Binding the payload format and algorithm suite means that data cannot be
    # reinterpreted as another format or algorithm.
    return struct.pack(
        AAD_LAYOUT,
        AAD_MAGIC,
        AAD_VERSION,
        AAD_V1_PAYLOAD_FORMAT,
        AAD_V1_ALGORITHM_SUITE,
        scope_id,
        purpose_id,
        resource_id,
        field_id,
        record_id,
        revision,
        dek_id,
    )


def _check_binary_id(
    value: bytes,
    byte_length: int,
    type_error: str,
    value_error: str,
) -> None:
    """Raise an error unless the value is a usable binary identifier."""
    if type(value) is not bytes:
        raise TypeError(type_error)
    # struct.pack would silently cut or pad a value of the wrong length, which
    # could make two different identifiers look the same.
    if len(value) != byte_length:
        raise ValueError(value_error)
    # An identifier of only zero bytes usually means that it was never set.
    if value == bytes(byte_length):
        raise ValueError(value_error)


def _check_integer_type(value: int, type_error: str) -> None:
    """Raise TypeError unless the value is exactly of type int."""
    # Compare the exact type. Python treats True as equal to 1, so a boolean
    # would otherwise be accepted as a number.
    if type(value) is not int:
        raise TypeError(type_error)


def _check_field(purpose_id: int, resource_id: int, field_id: int) -> None:
    """Raise an error unless the three codes form an approved field."""
    # Check the types first, because True or 1.0 would match 1 in the lookup.
    _check_integer_type(purpose_id, PURPOSE_ID_TYPE_ERROR)
    _check_integer_type(resource_id, RESOURCE_ID_TYPE_ERROR)
    _check_integer_type(field_id, FIELD_ID_TYPE_ERROR)

    if (purpose_id, resource_id, field_id) not in APPROVED_FIELDS:
        raise ValueError(FIELD_VALUE_ERROR)


def _check_number(value: int, type_error: str, value_error: str) -> None:
    """Raise an error unless the value is a positive bigint number."""
    _check_integer_type(value, type_error)
    if value < MIN_NUMBER:
        raise ValueError(value_error)
    if value > MAX_NUMBER:
        raise ValueError(value_error)
