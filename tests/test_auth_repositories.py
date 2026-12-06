from datetime import datetime
from secrets import token_bytes

import psycopg
import pytest

from carelog.database.repositories.advance_admin_guard import advance_admin_guard
from carelog.database.repositories.advance_auth_generation import advance_auth_generation
from carelog.database.repositories.auth_statement import AuthStatementError
from carelog.database.repositories.consume_one_time_token import consume_one_time_token
from carelog.database.repositories.delete_expired_auth_records import (
    delete_expired_auth_records,
)
from carelog.database.repositories.delete_password_credential import (
    delete_password_credential,
)
from carelog.database.repositories.insert_account_auth_state import (
    insert_account_auth_state,
)
from carelog.database.repositories.insert_external_identity import (
    insert_external_identity,
)
from carelog.database.repositories.insert_one_time_token import insert_one_time_token
from carelog.database.repositories.insert_password_credential import (
    insert_password_credential,
)
from carelog.database.repositories.insert_session import insert_session
from carelog.database.repositories.revoke_session import revoke_session
from carelog.database.repositories.select_account_auth_state import (
    select_account_auth_state,
)
from carelog.database.repositories.select_external_identity import (
    select_external_identity,
)
from carelog.database.repositories.select_password_credential import (
    select_password_credential,
)
from carelog.database.repositories.select_session import select_session
from carelog.database.repositories.update_password_credential import (
    update_password_credential,
)
from tests.postgres_helpers import insert_user


# Success and rejection paths of the authentication repositories (SEC-13).
# Each repository runs on the owner connection of the test database, which
# is autocommit, so every statement is saved at once.

FUTURE = datetime(2099, 1, 1)
PAST = datetime(2000, 1, 1)
EARLIER = datetime(1999, 1, 1)

SAFE_MESSAGE = "Authentication record operation failed"


def count_rows(cursor, table, user_id=None):
    if user_id is None:
        cursor.execute("SELECT COUNT(*) FROM " + table)
    else:
        cursor.execute("SELECT COUNT(*) FROM " + table + " WHERE user_id = %s", (user_id,))

    return cursor.fetchone()[0]


def insert_user_with_state(cursor):
    # v018: insert_user() no longer creates the ledger row, so a session
    # test needs the generation 1 row first, as the application creates it.
    user_id = insert_user(cursor)
    insert_account_auth_state(cursor, user_id)
    return user_id


def assert_safe_error(error, secret_values):
    # The error carries a fixed message and the SQLSTATE only. Neither the
    # message, the representation, nor the chained errors may show a value.
    text = str(error) + repr(error)

    assert str(error) == SAFE_MESSAGE
    assert error.sqlstate is not None

    for secret in secret_values:
        assert secret not in text

        if error.__cause__ is not None:
            assert secret not in str(error.__cause__)

        if error.__context__ is not None:
            assert secret not in str(error.__context__)


# ACCOUNT AUTHORIZATION STATE


def test_insert_account_auth_state_returns_id_with_generation_one(migrated_cursor):
    user_id = insert_user(migrated_cursor)

    state_id = insert_account_auth_state(migrated_cursor, user_id)

    assert select_account_auth_state(migrated_cursor, user_id) == {
        "user_id": user_id,
        "auth_generation": 1,
    }
    assert state_id > 0


def test_insert_account_auth_state_rejects_second_state(migrated_cursor):
    user_id = insert_user(migrated_cursor)
    insert_account_auth_state(migrated_cursor, user_id)

    with pytest.raises(AuthStatementError) as error:
        insert_account_auth_state(migrated_cursor, user_id)

    assert error.value.sqlstate == psycopg.errors.UniqueViolation.sqlstate
    assert count_rows(migrated_cursor, "account_auth_state", user_id) == 1


def test_select_account_auth_state_returns_none_without_state(migrated_cursor):
    user_id = insert_user(migrated_cursor)

    assert select_account_auth_state(migrated_cursor, user_id) is None


def test_advance_auth_generation_increments_on_match(migrated_cursor):
    user_id = insert_user(migrated_cursor)
    insert_account_auth_state(migrated_cursor, user_id)

    assert advance_auth_generation(migrated_cursor, user_id, 1) == 2
    assert advance_auth_generation(migrated_cursor, user_id, 2) == 3
    assert select_account_auth_state(migrated_cursor, user_id)["auth_generation"] == 3


def test_advance_auth_generation_returns_none_on_stale_value(migrated_cursor):
    user_id = insert_user(migrated_cursor)
    insert_account_auth_state(migrated_cursor, user_id)
    advance_auth_generation(migrated_cursor, user_id, 1)

    # The caller still holds generation 1, so the change is refused
    assert advance_auth_generation(migrated_cursor, user_id, 1) is None
    assert select_account_auth_state(migrated_cursor, user_id)["auth_generation"] == 2


def test_advance_auth_generation_returns_none_without_state(migrated_cursor):
    user_id = insert_user(migrated_cursor)

    assert advance_auth_generation(migrated_cursor, user_id, 1) is None


def test_advance_admin_guard_counts_up(migrated_cursor):
    assert advance_admin_guard(migrated_cursor) == 2
    assert advance_admin_guard(migrated_cursor) == 3

    migrated_cursor.execute("SELECT COUNT(*) FROM admin_guard")
    assert migrated_cursor.fetchone()[0] == 1


# PASSWORD CREDENTIALS


def test_insert_password_credential_stores_legacy_verifier(migrated_cursor):
    user_id = insert_user(migrated_cursor)

    credential_id = insert_password_credential(
        migrated_cursor, user_id, "test-only-hash-1", "legacy"
    )

    assert credential_id > 0
    assert select_password_credential(migrated_cursor, user_id)["verifier_format"] == "legacy"


def test_insert_password_credential_rejects_unknown_format(migrated_cursor):
    user_id = insert_user(migrated_cursor)
    secret = "test-only-hash-2"

    with pytest.raises(AuthStatementError) as error:
        insert_password_credential(migrated_cursor, user_id, secret, "md5")

    assert error.value.sqlstate == psycopg.errors.CheckViolation.sqlstate
    assert_safe_error(error.value, [secret])
    assert select_password_credential(migrated_cursor, user_id) is None


def test_insert_password_credential_rejects_second_credential(migrated_cursor):
    user_id = insert_user(migrated_cursor)
    # An argon2id verifier must start with the Argon2id prefix (v018 CHECK)
    insert_password_credential(
        migrated_cursor, user_id, "$argon2id$test-only-hash-3", "argon2id"
    )
    secret = "$argon2id$test-only-hash-4"

    with pytest.raises(AuthStatementError) as error:
        insert_password_credential(migrated_cursor, user_id, secret, "argon2id")

    assert error.value.sqlstate == psycopg.errors.UniqueViolation.sqlstate
    assert_safe_error(error.value, [secret])
    assert count_rows(migrated_cursor, "password_credentials", user_id) == 1


def test_select_password_credential_returns_only_credential_columns(migrated_cursor):
    user_id = insert_user(migrated_cursor)
    insert_password_credential(migrated_cursor, user_id, "test-only-hash-5", "legacy")

    result = select_password_credential(migrated_cursor, user_id)

    assert set(result) == {
        "id", "user_id", "verifier", "verifier_format", "version", "changed_at"
    }
    assert result["verifier"] == "test-only-hash-5"
    assert result["version"] == 1


def test_select_password_credential_returns_none_without_credential(migrated_cursor):
    user_id = insert_user(migrated_cursor)

    assert select_password_credential(migrated_cursor, user_id) is None


def test_update_password_credential_changes_matching_version(migrated_cursor):
    user_id = insert_user(migrated_cursor)
    insert_password_credential(migrated_cursor, user_id, "test-only-hash-6", "legacy")

    assert update_password_credential(
        migrated_cursor, user_id, 1, "$argon2id$test-only-hash-7", "argon2id"
    ) is True

    result = select_password_credential(migrated_cursor, user_id)
    assert result["verifier"] == "$argon2id$test-only-hash-7"
    assert result["verifier_format"] == "argon2id"
    assert result["version"] == 2


def test_update_password_credential_refuses_stale_version(migrated_cursor):
    user_id = insert_user(migrated_cursor)
    insert_password_credential(migrated_cursor, user_id, "test-only-hash-8", "legacy")
    update_password_credential(
        migrated_cursor, user_id, 1, "$argon2id$test-only-hash-9", "argon2id"
    )

    # Another change happened after the caller read version 1
    assert update_password_credential(
        migrated_cursor, user_id, 1, "$argon2id$test-only-hash-10", "argon2id"
    ) is False

    result = select_password_credential(migrated_cursor, user_id)
    assert result["verifier"] == "$argon2id$test-only-hash-9"
    assert result["version"] == 2


def test_update_password_credential_refuses_unknown_account(migrated_cursor):
    user_id = insert_user(migrated_cursor)

    assert update_password_credential(
        migrated_cursor, user_id, 1, "$argon2id$test-only-hash-11", "argon2id"
    ) is False


def test_delete_password_credential_removes_once(migrated_cursor):
    user_id = insert_user(migrated_cursor)
    insert_password_credential(migrated_cursor, user_id, "test-only-hash-12", "legacy")

    assert delete_password_credential(migrated_cursor, user_id) is True
    assert delete_password_credential(migrated_cursor, user_id) is False
    assert select_password_credential(migrated_cursor, user_id) is None


# EXTERNAL IDENTITIES


def test_insert_external_identity_defaults_to_linked(migrated_cursor):
    user_id = insert_user(migrated_cursor)

    identity_id = insert_external_identity(
        migrated_cursor, user_id, "https://issuer.test.example", "subject-1", PAST
    )

    result = select_external_identity(migrated_cursor, "https://issuer.test.example", "subject-1")
    assert identity_id > 0
    assert result["user_id"] == user_id
    assert result["state"] == "linked"
    assert result["version"] == 1


def test_insert_external_identity_rejects_duplicate_subject(migrated_cursor):
    first_user = insert_user(migrated_cursor, "first.oidc.test@example.com")
    second_user = insert_user(migrated_cursor, "second.oidc.test@example.com")
    insert_external_identity(
        migrated_cursor, first_user, "https://issuer.test.example", "subject-2", PAST
    )

    with pytest.raises(AuthStatementError) as error:
        insert_external_identity(
            migrated_cursor, second_user, "https://issuer.test.example", "subject-2", PAST
        )

    assert error.value.sqlstate == psycopg.errors.UniqueViolation.sqlstate
    assert count_rows(migrated_cursor, "external_identities") == 1


def test_insert_external_identity_rejects_http_issuer(migrated_cursor):
    user_id = insert_user(migrated_cursor)

    with pytest.raises(AuthStatementError) as error:
        insert_external_identity(
            migrated_cursor, user_id, "http://issuer.test.example", "subject-3", PAST
        )

    assert error.value.sqlstate == psycopg.errors.CheckViolation.sqlstate
    assert count_rows(migrated_cursor, "external_identities") == 0


def test_select_external_identity_returns_none_when_unlinked(migrated_cursor):
    assert select_external_identity(
        migrated_cursor, "https://issuer.test.example", "no-such-subject"
    ) is None


def test_select_external_identity_returns_only_approved_columns(migrated_cursor):
    user_id = insert_user(migrated_cursor)
    insert_external_identity(
        migrated_cursor, user_id, "https://issuer.test.example", "subject-4", PAST
    )

    result = select_external_identity(migrated_cursor, "https://issuer.test.example", "subject-4")

    # No email, name or subject is returned: the caller already has the subject
    assert set(result) == {"id", "user_id", "state", "version", "verified_at"}


# SESSIONS


def test_insert_session_stores_session_and_returns_id(migrated_cursor):
    user_id = insert_user_with_state(migrated_cursor)
    digest = token_bytes(32)

    session_id = insert_session(migrated_cursor, user_id, digest, 1, "aal2", FUTURE)

    result = select_session(migrated_cursor, digest)
    assert result["id"] == session_id
    assert result["assurance_level"] == "aal2"
    assert result["revoked_at"] is None


def test_insert_session_rejects_wrong_digest_length_without_leaking_it(migrated_cursor):
    user_id = insert_user_with_state(migrated_cursor)
    digest = token_bytes(31)

    with pytest.raises(AuthStatementError) as error:
        insert_session(migrated_cursor, user_id, digest, 1, "aal1", FUTURE)

    assert error.value.sqlstate == psycopg.errors.CheckViolation.sqlstate
    assert_safe_error(error.value, [digest.hex(), repr(digest)])
    assert count_rows(migrated_cursor, "sessions") == 0


def test_insert_session_rejects_duplicate_digest_without_leaking_it(migrated_cursor):
    user_id = insert_user_with_state(migrated_cursor)
    digest = token_bytes(32)
    insert_session(migrated_cursor, user_id, digest, 1, "aal1", FUTURE)

    with pytest.raises(AuthStatementError) as error:
        insert_session(migrated_cursor, user_id, digest, 1, "aal1", FUTURE)

    assert error.value.sqlstate == psycopg.errors.UniqueViolation.sqlstate
    assert_safe_error(error.value, [digest.hex(), repr(digest)])
    assert count_rows(migrated_cursor, "sessions") == 1


def test_insert_session_rejects_bad_assurance_without_leaking_digest(migrated_cursor):
    user_id = insert_user_with_state(migrated_cursor)
    digest = token_bytes(32)

    with pytest.raises(AuthStatementError) as error:
        insert_session(migrated_cursor, user_id, digest, 1, "aal9", FUTURE)

    assert error.value.sqlstate == psycopg.errors.CheckViolation.sqlstate
    assert_safe_error(error.value, [digest.hex(), repr(digest)])


def test_select_session_returns_no_digest(migrated_cursor):
    user_id = insert_user_with_state(migrated_cursor)
    digest = token_bytes(32)
    insert_session(migrated_cursor, user_id, digest, 1, "aal1", FUTURE)

    result = select_session(migrated_cursor, digest)

    assert set(result) == {
        "id",
        "user_id",
        "auth_generation",
        "assurance_level",
        "created_at",
        "expires_at",
        "revoked_at",
    }
    assert digest not in result.values()


def test_select_session_returns_none_for_unknown_digest(migrated_cursor):
    assert select_session(migrated_cursor, token_bytes(32)) is None


def test_revoke_session_keeps_first_revocation_time(migrated_cursor):
    user_id = insert_user_with_state(migrated_cursor)
    digest = token_bytes(32)
    session_id = insert_session(migrated_cursor, user_id, digest, 1, "aal1", FUTURE)

    assert revoke_session(migrated_cursor, session_id) is True
    first_revocation = select_session(migrated_cursor, digest)["revoked_at"]

    assert first_revocation is not None
    assert revoke_session(migrated_cursor, session_id) is False
    assert select_session(migrated_cursor, digest)["revoked_at"] == first_revocation


def test_revoke_session_rejects_unknown_session(migrated_cursor):
    # v018: a revocation marker references its session, so an unknown
    # session raises a foreign key violation instead of returning False.
    with pytest.raises(AuthStatementError) as error:
        revoke_session(migrated_cursor, 999999)

    assert error.value.sqlstate == psycopg.errors.ForeignKeyViolation.sqlstate
    migrated_cursor.execute("SELECT COUNT(*) FROM session_revocations")
    assert migrated_cursor.fetchone()[0] == 0


# ONE-TIME TOKENS


def test_consume_one_time_token_succeeds_once(migrated_cursor):
    user_id = insert_user(migrated_cursor)
    digest = token_bytes(32)
    insert_one_time_token(migrated_cursor, user_id, "activation", digest, FUTURE)

    assert consume_one_time_token(migrated_cursor, "activation", digest) == user_id

    # A second use of the same token is refused
    assert consume_one_time_token(migrated_cursor, "activation", digest) is None


def test_consume_one_time_token_refuses_expired_token(migrated_cursor):
    user_id = insert_user(migrated_cursor)
    digest = token_bytes(32)
    migrated_cursor.execute(
        "INSERT INTO one_time_tokens (user_id, purpose, token_digest, issued_at, expires_at) "
        "VALUES (%s, 'password-reset', %s, %s, %s)",
        (user_id, digest, EARLIER, PAST),
    )

    assert consume_one_time_token(migrated_cursor, "password-reset", digest) is None

    # No consumption marker was added for the expired token
    migrated_cursor.execute(
        "SELECT COUNT(*) FROM one_time_token_consumptions AS c "
        "JOIN one_time_tokens AS t ON t.id = c.token_id "
        "WHERE t.token_digest = %s",
        (digest,),
    )
    assert migrated_cursor.fetchone() == (0,)


def test_consume_one_time_token_refuses_wrong_purpose(migrated_cursor):
    user_id = insert_user(migrated_cursor)
    digest = token_bytes(32)
    insert_one_time_token(migrated_cursor, user_id, "activation", digest, FUTURE)

    assert consume_one_time_token(migrated_cursor, "password-reset", digest) is None

    # The token is still usable for its own purpose
    assert consume_one_time_token(migrated_cursor, "activation", digest) == user_id


def test_consume_one_time_token_refuses_unknown_digest(migrated_cursor):
    assert consume_one_time_token(migrated_cursor, "activation", token_bytes(32)) is None


def test_insert_one_time_token_rejects_unknown_purpose_without_leaking_digest(migrated_cursor):
    user_id = insert_user(migrated_cursor)
    digest = token_bytes(32)

    with pytest.raises(AuthStatementError) as error:
        insert_one_time_token(migrated_cursor, user_id, "login", digest, FUTURE)

    assert error.value.sqlstate == psycopg.errors.CheckViolation.sqlstate
    assert_safe_error(error.value, [digest.hex(), repr(digest)])
    assert count_rows(migrated_cursor, "one_time_tokens") == 0


# EXPIRED RECORD CLEANUP


def test_delete_expired_auth_records_removes_only_expired_rows(migrated_cursor):
    user_id = insert_user_with_state(migrated_cursor)
    expired_digest = token_bytes(32)
    live_digest = token_bytes(32)

    migrated_cursor.execute(
        "INSERT INTO sessions (user_id, token_digest, auth_generation, assurance_level, "
        "created_at, expires_at) VALUES (%s, %s, 1, 'aal1', %s, %s)",
        (user_id, expired_digest, EARLIER, PAST),
    )
    insert_session(migrated_cursor, user_id, live_digest, 1, "aal1", FUTURE)

    migrated_cursor.execute(
        "INSERT INTO one_time_tokens (user_id, purpose, token_digest, issued_at, expires_at) "
        "VALUES (%s, 'activation', %s, %s, %s)",
        (user_id, expired_digest, EARLIER, PAST),
    )
    insert_one_time_token(migrated_cursor, user_id, "activation", live_digest, FUTURE)

    deleted = delete_expired_auth_records(migrated_cursor)

    assert deleted == {"sessions": 1, "one_time_tokens": 1}
    assert select_session(migrated_cursor, expired_digest) is None
    assert select_session(migrated_cursor, live_digest) is not None
    assert count_rows(migrated_cursor, "one_time_tokens") == 1


def test_delete_expired_auth_records_with_nothing_to_remove(migrated_cursor):
    assert delete_expired_auth_records(migrated_cursor) == {
        "sessions": 0,
        "one_time_tokens": 0,
    }
