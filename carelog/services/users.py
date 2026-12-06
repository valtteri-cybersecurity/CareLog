from psycopg import errors

from carelog.database.postgres_connection import get_postgres_connection
from carelog.database.repositories.bump_auth_generation import bump_auth_generation
from carelog.database.repositories.count_other_active_admins import (
    count_other_active_admins,
)
from carelog.database.repositories.deactivate_user import deactivate_user_record
from carelog.database.repositories.insert_user import insert_user
from carelog.database.repositories.lock_user_administration import (
    lock_user_administration,
)
from carelog.database.repositories.select_user_account import select_user_account
from carelog.database.repositories.select_users import select_users
from carelog.database.repositories.update_user import (
    ALLOWED_FIELDS,
    update_user_record,
)
from carelog.services.exceptions import (
    AdminRequiredError,
    DuplicateEmailError,
    InputValidationError,
    LastActiveAdminError,
    SelfDeactivationError,
)
from carelog.services.text_validation import reject_null_character
from carelog.services.user_validation import (
    ALLOWED_ROLES,
    get_active_user,
    is_admin,
    validate_user_id,
)

# User account administration. This module does not authenticate anyone:
# passwords, external sign-in, MFA and sessions belong to a later security
# layer, which uses users.id as the permanent account identifier.
#
# Sessions: the role and is_active are read from the database on every
# operation. A role change or a deactivation also appends a new generation
# to the authorization ledger in the same transaction, so the sessions of
# the account that were created with an older generation stop validating.


def validate_role(role: str) -> str:

    if not isinstance(role, str):
        raise InputValidationError("Role must be a string")

    if role not in ALLOWED_ROLES:
        raise InputValidationError("Role is not allowed")

    return role


def validate_text(value: str, field_name: str, max_length: int) -> str:

    # Error messages name only the field, never the given value, because
    # names and email addresses are personal data.

    if not isinstance(value, str):
        raise InputValidationError(f"{field_name} must be a string")

    reject_null_character(value, field_name)

    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise InputValidationError(f"{field_name} is not valid text") from None

    value = value.strip()

    if not value:
        raise InputValidationError(f"{field_name} cannot be empty")

    if len(value) > max_length:
        raise InputValidationError(f"{field_name} is too long")

    return value


def validate_email(email: str) -> str:

    # The same shape rules as for the email of a client. The letter case is
    # kept; the database compares addresses without it.

    email = validate_text(email, "Email", 254)

    if email.count("@") != 1:
        raise InputValidationError("Email must contain exactly one '@'")

    local, domain = email.split("@")

    if not local or not domain:
        raise InputValidationError("Email must contain a local part and domain")

    for character in email:
        if character.isspace():
            raise InputValidationError("Email cannot contain whitespace")

    return email


def validate_display_name(display_name: str) -> str:

    return validate_text(display_name, "Display name", 150)


def validate_target_user_id(user_id: int) -> None:

    if type(user_id) is not int:
        raise InputValidationError("User ID must be an integer")

    if user_id <= 0:
        raise InputValidationError("User ID must be positive")


def require_user_administrator(cursor, actor_user_id: int) -> dict:

    # Locks user administration first and reads the actor after that, so an
    # admin who was just demoted or deactivated cannot finish a change.

    lock_user_administration(cursor)

    actor = get_active_user(cursor, actor_user_id)

    if not is_admin(actor):
        raise AdminRequiredError("Only an admin can manage users")

    return actor


def check_another_active_admin(cursor, user: dict) -> None:

    # Called before user stops being an active admin. The caller holds the
    # user administration lock.

    if user["role"] != "admin" or not user["is_active"]:
        return

    if count_other_active_admins(cursor, user["id"]) == 0:
        raise LastActiveAdminError("The last active admin cannot be removed")


def validate_user_changes(changes: dict) -> dict:

    if not isinstance(changes, dict):
        raise InputValidationError("Changes must be a dictionary")

    if not changes:
        raise InputValidationError("No fields to update")

    validated = {}

    for field, value in changes.items():

        if field not in ALLOWED_FIELDS:
            raise InputValidationError("Field cannot be updated")

        # None is rejected by each validator: these fields are required.

        if field == "email":
            validated[field] = validate_email(value)

        elif field == "display_name":
            validated[field] = validate_display_name(value)

        else:
            validated[field] = validate_role(value)

    return validated


def add_user(
    actor_user_id: int,
    email: str,
    display_name: str,
    role: str = "worker"
) -> int:

    # Only an admin may create an account. The account gets no password or
    # other way to sign in; that belongs to the security layer.

    validate_user_id(actor_user_id)

    email = validate_email(email)
    display_name = validate_display_name(display_name)
    role = validate_role(role)

    # Database operation

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        require_user_administrator(cursor, actor_user_id)

        # The unique index decides, so two simultaneous requests cannot
        # both create the same address. The database error is not chained,
        # because its text contains the address.
        try:
            user_id = insert_user(cursor, email, display_name, role)
        except errors.UniqueViolation as error:
            if error.diag.constraint_name != "uq_users_email":
                raise

            raise DuplicateEmailError("Email is already in use") from None

        connection.commit()

        return user_id

    except Exception:
        if connection is not None:
            connection.rollback()
        raise

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


def get_users(
    actor_user_id: int,
    role: str | None = None,
    is_active: bool | None = None
) -> list[dict]:

    # Only an admin may list the user accounts.

    validate_user_id(actor_user_id)

    if role is not None:
        role = validate_role(role)

    if is_active is not None and type(is_active) is not bool:
        raise InputValidationError("Active filter must be true or false")

    # Database operation

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        actor = get_active_user(cursor, actor_user_id)

        if not is_admin(actor):
            raise AdminRequiredError("Only an admin can list users")

        return select_users(cursor, role, is_active)

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


def get_user(actor_user_id: int, user_id: int) -> dict | None:

    # An admin may read every account, a worker only their own. None means
    # that the account does not exist or may not be read, so a worker cannot
    # find out which ids are in use.

    validate_user_id(actor_user_id)
    validate_target_user_id(user_id)

    # Database operation

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        actor = get_active_user(cursor, actor_user_id)

        if not is_admin(actor) and actor["id"] != user_id:
            return None

        return select_user_account(cursor, user_id)

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


def update_user(actor_user_id: int, user_id: int, changes: dict) -> bool:

    # Only an admin may change accounts, also their own. Returns False if
    # the account does not exist. is_active cannot be changed here.

    validate_user_id(actor_user_id)
    validate_target_user_id(user_id)
    changes = validate_user_changes(changes)

    # Database operation

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        require_user_administrator(cursor, actor_user_id)

        user = select_user_account(cursor, user_id, for_update=True)

        if user is None:
            connection.rollback()
            return False

        if "role" in changes and changes["role"] != "admin":
            check_another_active_admin(cursor, user)

        try:
            updated = update_user_record(cursor, user_id, changes)
        except errors.UniqueViolation as error:
            if error.diag.constraint_name != "uq_users_email":
                raise

            raise DuplicateEmailError("Email is already in use") from None

        # A role change signs the account out everywhere: the new
        # generation is appended in the same transaction as the change.
        # Changes of the email or the name, or a role given again, do not
        # need it.
        if updated and "role" in changes and changes["role"] != user["role"]:
            bump_auth_generation(cursor, user_id)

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


def deactivate_user(actor_user_id: int, user_id: int) -> bool:

    # Only an admin may deactivate accounts, never their own. Returns False
    # if the account does not exist. Deactivating an inactive account
    # succeeds without changing anything, so a request can be repeated.
    #
    # The account and its visits, trips, expenses, notes and audit columns
    # are kept. get_active_user() rejects the user from the next operation
    # on. The sessions of the account stop validating through the
    # generation bump below, which is made in the same transaction.

    validate_user_id(actor_user_id)
    validate_target_user_id(user_id)

    # Database operation

    connection = None
    cursor = None

    try:
        connection = get_postgres_connection()
        cursor = connection.cursor()

        actor = require_user_administrator(cursor, actor_user_id)

        if actor["id"] == user_id:
            raise SelfDeactivationError("You cannot deactivate your own account")

        user = select_user_account(cursor, user_id, for_update=True)

        if user is None:
            connection.rollback()
            return False

        # The actor is another active admin, so this cannot fail now. It
        # keeps the rule if the check above is ever changed.
        check_another_active_admin(cursor, user)

        deactivate_user_record(cursor, user_id)

        # Only an account that was active gets a new generation, so
        # repeating the request changes nothing.
        if user["is_active"]:
            bump_auth_generation(cursor, user_id)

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
