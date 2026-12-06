from datetime import datetime
from secrets import token_bytes

import psycopg
import pytest

from tests.postgres_helpers import assert_postgres_error, insert_user


# Constraint tests of the authentication tables (SEC-13, migration v017).
# Times in the past and the future are fixed, so the tests do not depend
# on the day they run. Every digest is random and every verifier synthetic.

PAST = datetime(2000, 1, 1)
EARLIER = datetime(1999, 1, 1)
FUTURE = datetime(2099, 1, 1)


def insert_auth_state(cursor, user_id):
    cursor.execute(
        "INSERT INTO account_auth_state (user_id) VALUES (%s) RETURNING id",
        (user_id,),
    )
    return cursor.fetchone()[0]


def insert_credential(cursor, user_id):
    cursor.execute(
        "INSERT INTO password_credentials (user_id, verifier, verifier_format) "
        "VALUES (%s, 'test-only-hash-1', 'legacy') RETURNING id",
        (user_id,),
    )
    return cursor.fetchone()[0]


def insert_identity(cursor, user_id):
    cursor.execute(
        "INSERT INTO external_identities (user_id, issuer, subject, verified_at) "
        "VALUES (%s, 'https://issuer.test.example', 'subject-1', %s) RETURNING id",
        (user_id, FUTURE),
    )
    return cursor.fetchone()[0]


def insert_session_row(cursor, user_id, digest=None):
    if digest is None:
        digest = token_bytes(32)

    cursor.execute(
        "INSERT INTO sessions (user_id, token_digest, auth_generation, "
        "assurance_level, expires_at) VALUES (%s, %s, 1, 'aal1', %s) RETURNING id",
        (user_id, digest, FUTURE),
    )
    return cursor.fetchone()[0]


def insert_token_row(cursor, user_id, digest=None):
    if digest is None:
        digest = token_bytes(32)

    cursor.execute(
        "INSERT INTO one_time_tokens (user_id, purpose, token_digest, expires_at) "
        "VALUES (%s, 'activation', %s, %s) RETURNING id",
        (user_id, digest, FUTURE),
    )
    return cursor.fetchone()[0]


def count_rows(cursor, table):
    # The table name comes from the fixed AUTH table names of these tests
    cursor.execute("SELECT COUNT(*) FROM " + table)
    return cursor.fetchone()[0]


# ACCOUNT_AUTH_STATE


def test_account_auth_state_accepts_valid_row(migrated_cursor):
    user_id = insert_user(migrated_cursor)

    insert_auth_state(migrated_cursor, user_id)

    migrated_cursor.execute(
        "SELECT auth_generation FROM account_auth_state WHERE user_id = %s", (user_id,)
    )
    assert migrated_cursor.fetchone() == (1,)


def test_account_auth_state_rejects_second_row_with_same_generation(migrated_cursor):
    # v018: the ledger has one row per generation, not one row per user
    user_id = insert_user(migrated_cursor)
    insert_auth_state(migrated_cursor, user_id)

    assert_postgres_error(
        migrated_cursor,
        psycopg.errors.UniqueViolation,
        "INSERT INTO account_auth_state (user_id) VALUES (%s)",
        (user_id,),
    )
    assert count_rows(migrated_cursor, "account_auth_state") == 1


def test_account_auth_state_accepts_next_generation_for_same_user(migrated_cursor):
    user_id = insert_user(migrated_cursor)
    insert_auth_state(migrated_cursor, user_id)

    migrated_cursor.execute(
        "INSERT INTO account_auth_state (user_id, auth_generation) VALUES (%s, 2)",
        (user_id,),
    )

    migrated_cursor.execute(
        "SELECT MAX(auth_generation) FROM account_auth_state WHERE user_id = %s",
        (user_id,),
    )
    assert migrated_cursor.fetchone() == (2,)
    assert count_rows(migrated_cursor, "account_auth_state") == 2


def test_account_auth_state_rejects_zero_generation(migrated_cursor):
    user_id = insert_user(migrated_cursor)

    assert_postgres_error(
        migrated_cursor,
        psycopg.errors.CheckViolation,
        "INSERT INTO account_auth_state (user_id, auth_generation) VALUES (%s, 0)",
        (user_id,),
    )
    assert count_rows(migrated_cursor, "account_auth_state") == 0


def test_account_auth_state_rejects_unknown_user(migrated_cursor):
    assert_postgres_error(
        migrated_cursor,
        psycopg.errors.ForeignKeyViolation,
        "INSERT INTO account_auth_state (user_id) VALUES (999999)",
    )


# PASSWORD_CREDENTIALS


def test_password_credentials_rejects_second_row_per_user(migrated_cursor):
    user_id = insert_user(migrated_cursor)
    insert_credential(migrated_cursor, user_id)

    assert_postgres_error(
        migrated_cursor,
        psycopg.errors.UniqueViolation,
        "INSERT INTO password_credentials (user_id, verifier, verifier_format) "
        "VALUES (%s, 'test-only-hash-2', 'legacy')",
        (user_id,),
    )
    assert count_rows(migrated_cursor, "password_credentials") == 1


@pytest.mark.parametrize(
    "insert_sql",
    [
        "INSERT INTO password_credentials (user_id, verifier, verifier_format) "
        "VALUES (%s, '', 'legacy')",
        "INSERT INTO password_credentials (user_id, verifier, verifier_format) "
        "VALUES (%s, 'test-only-hash-3', 'bcrypt')",
        "INSERT INTO password_credentials (user_id, verifier, verifier_format, version) "
        "VALUES (%s, 'test-only-hash-3', 'argon2id', 0)",
    ],
)
def test_password_credentials_rejects_bad_values(migrated_cursor, insert_sql):
    user_id = insert_user(migrated_cursor)

    assert_postgres_error(
        migrated_cursor, psycopg.errors.CheckViolation, insert_sql, (user_id,)
    )
    assert count_rows(migrated_cursor, "password_credentials") == 0


def test_password_credentials_rejects_unknown_user(migrated_cursor):
    assert_postgres_error(
        migrated_cursor,
        psycopg.errors.ForeignKeyViolation,
        "INSERT INTO password_credentials (user_id, verifier, verifier_format) "
        "VALUES (999999, 'test-only-hash-4', 'legacy')",
    )


# EXTERNAL_IDENTITIES


@pytest.mark.parametrize(
    "issuer, subject, state, version",
    [
        ("http://issuer.test.example", "s-1", "linked", 1),
        ("https://issuer.test.example", "", "linked", 1),
        ("https://issuer.test.example", "s-2", "pending", 1),
        ("https://issuer.test.example", "s-3", "linked", 0),
    ],
)
def test_external_identities_rejects_bad_values(migrated_cursor, issuer, subject, state, version):
    user_id = insert_user(migrated_cursor)

    with pytest.raises(psycopg.errors.CheckViolation):
        migrated_cursor.execute(
            "INSERT INTO external_identities "
            "(user_id, issuer, subject, state, version, verified_at) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (user_id, issuer, subject, state, version, FUTURE),
        )

    assert count_rows(migrated_cursor, "external_identities") == 0


def test_external_identities_rejects_duplicate_issuer_and_subject(migrated_cursor):
    first_user = insert_user(migrated_cursor, "first.identity.test@example.com")
    second_user = insert_user(migrated_cursor, "second.identity.test@example.com")
    insert_identity(migrated_cursor, first_user)

    with pytest.raises(psycopg.errors.UniqueViolation):
        migrated_cursor.execute(
            "INSERT INTO external_identities (user_id, issuer, subject, verified_at) "
            "VALUES (%s, 'https://issuer.test.example', 'subject-1', %s)",
            (second_user, FUTURE),
        )

    assert count_rows(migrated_cursor, "external_identities") == 1


def test_external_identities_rejects_unknown_user(migrated_cursor):
    with pytest.raises(psycopg.errors.ForeignKeyViolation):
        migrated_cursor.execute(
            "INSERT INTO external_identities (user_id, issuer, subject, verified_at) "
            "VALUES (999999, 'https://issuer.test.example', 's-4', %s)",
            (FUTURE,),
        )


# SESSIONS


def test_sessions_accepts_valid_row(migrated_cursor):
    user_id = insert_user(migrated_cursor)

    session_id = insert_session_row(migrated_cursor, user_id)

    assert session_id > 0


def test_sessions_rejects_digest_of_wrong_length(migrated_cursor):
    user_id = insert_user(migrated_cursor)

    for length in (0, 31, 33):
        with pytest.raises(psycopg.errors.CheckViolation):
            migrated_cursor.execute(
                "INSERT INTO sessions (user_id, token_digest, auth_generation, "
                "assurance_level, expires_at) VALUES (%s, %s, 1, 'aal1', %s)",
                (user_id, token_bytes(length), FUTURE),
            )

    assert count_rows(migrated_cursor, "sessions") == 0


def test_sessions_rejects_duplicate_digest(migrated_cursor):
    user_id = insert_user(migrated_cursor)
    digest = token_bytes(32)
    insert_session_row(migrated_cursor, user_id, digest)

    with pytest.raises(psycopg.errors.UniqueViolation):
        insert_session_row(migrated_cursor, user_id, digest)

    assert count_rows(migrated_cursor, "sessions") == 1


@pytest.mark.parametrize(
    "auth_generation, assurance_level, expires_at",
    [
        (0, "aal1", FUTURE),
        (1, "aal4", FUTURE),
        (1, "aal1", EARLIER),
    ],
)
def test_sessions_rejects_bad_generation_assurance_or_expiry(
    migrated_cursor, auth_generation, assurance_level, expires_at
):
    user_id = insert_user(migrated_cursor)

    with pytest.raises(psycopg.errors.CheckViolation):
        migrated_cursor.execute(
            "INSERT INTO sessions (user_id, token_digest, auth_generation, "
            "assurance_level, expires_at) VALUES (%s, %s, %s, %s, %s)",
            (user_id, token_bytes(32), auth_generation, assurance_level, expires_at),
        )

    assert count_rows(migrated_cursor, "sessions") == 0


def test_sessions_has_no_revoked_at_column(migrated_cursor):
    # v018 replaced the flag column by a revocation marker row. A session
    # cannot carry a revocation time, so none can be written into it.
    user_id = insert_user(migrated_cursor)

    with pytest.raises(psycopg.errors.UndefinedColumn):
        migrated_cursor.execute(
            "INSERT INTO sessions (user_id, token_digest, auth_generation, "
            "assurance_level, created_at, expires_at, revoked_at) "
            "VALUES (%s, %s, 1, 'aal1', %s, %s, %s)",
            (user_id, token_bytes(32), PAST, FUTURE, EARLIER),
        )

    assert count_rows(migrated_cursor, "sessions") == 0


def test_sessions_rejects_unknown_user(migrated_cursor):
    with pytest.raises(psycopg.errors.ForeignKeyViolation):
        insert_session_row(migrated_cursor, 999999)


# ONE_TIME_TOKENS


def test_one_time_tokens_accepts_valid_row(migrated_cursor):
    user_id = insert_user(migrated_cursor)

    token_id = insert_token_row(migrated_cursor, user_id)

    assert token_id > 0


@pytest.mark.parametrize("purpose", ["login", "", "Activation"])
def test_one_time_tokens_rejects_bad_purpose(migrated_cursor, purpose):
    user_id = insert_user(migrated_cursor)

    with pytest.raises(psycopg.errors.CheckViolation):
        migrated_cursor.execute(
            "INSERT INTO one_time_tokens (user_id, purpose, token_digest, expires_at) "
            "VALUES (%s, %s, %s, %s)",
            (user_id, purpose, token_bytes(32), FUTURE),
        )

    assert count_rows(migrated_cursor, "one_time_tokens") == 0


def test_one_time_tokens_rejects_wrong_digest_length(migrated_cursor):
    user_id = insert_user(migrated_cursor)

    with pytest.raises(psycopg.errors.CheckViolation):
        migrated_cursor.execute(
            "INSERT INTO one_time_tokens (user_id, purpose, token_digest, expires_at) "
            "VALUES (%s, 'activation', %s, %s)",
            (user_id, token_bytes(31), FUTURE),
        )

    assert count_rows(migrated_cursor, "one_time_tokens") == 0


def test_one_time_tokens_rejects_duplicate_digest(migrated_cursor):
    user_id = insert_user(migrated_cursor)
    digest = token_bytes(32)
    insert_token_row(migrated_cursor, user_id, digest)

    with pytest.raises(psycopg.errors.UniqueViolation):
        insert_token_row(migrated_cursor, user_id, digest)

    assert count_rows(migrated_cursor, "one_time_tokens") == 1


def test_one_time_tokens_rejects_expiry_not_after_issue(migrated_cursor):
    user_id = insert_user(migrated_cursor)

    with pytest.raises(psycopg.errors.CheckViolation):
        migrated_cursor.execute(
            "INSERT INTO one_time_tokens (user_id, purpose, token_digest, "
            "issued_at, expires_at) VALUES (%s, 'password-reset', %s, %s, %s)",
            (user_id, token_bytes(32), PAST, EARLIER),
        )

    assert count_rows(migrated_cursor, "one_time_tokens") == 0


def test_one_time_tokens_has_no_consumed_at_column(migrated_cursor):
    # v018 replaced the flag column by a consumption marker row.
    user_id = insert_user(migrated_cursor)

    with pytest.raises(psycopg.errors.UndefinedColumn):
        migrated_cursor.execute(
            "INSERT INTO one_time_tokens (user_id, purpose, token_digest, "
            "issued_at, expires_at, consumed_at) "
            "VALUES (%s, 'activation', %s, %s, %s, %s)",
            (user_id, token_bytes(32), PAST, FUTURE, EARLIER),
        )

    assert count_rows(migrated_cursor, "one_time_tokens") == 0


def test_one_time_tokens_rejects_unknown_user(migrated_cursor):
    with pytest.raises(psycopg.errors.ForeignKeyViolation):
        insert_token_row(migrated_cursor, 999999)


# ADMIN_GUARD


def test_admin_guard_has_exactly_one_row(migrated_cursor):
    migrated_cursor.execute("SELECT id, guard_version FROM admin_guard")

    assert migrated_cursor.fetchall() == [(1, 1)]


def test_admin_guard_rejects_second_row(migrated_cursor):
    # The guard row is inserted with an explicit id, so the identity sequence
    # is not advanced. Other ids are refused by the single-row check.
    with pytest.raises(psycopg.errors.CheckViolation):
        migrated_cursor.execute("INSERT INTO admin_guard (id) VALUES (2)")

    with pytest.raises(psycopg.errors.CheckViolation):
        migrated_cursor.execute("INSERT INTO admin_guard (id) VALUES (3)")

    assert count_rows(migrated_cursor, "admin_guard") == 1


def test_admin_guard_rejects_zero_version(migrated_cursor):
    with pytest.raises(psycopg.errors.CheckViolation):
        migrated_cursor.execute("UPDATE admin_guard SET guard_version = 0 WHERE id = 1")

    migrated_cursor.execute("SELECT guard_version FROM admin_guard WHERE id = 1")
    assert migrated_cursor.fetchone() == (1,)


# DELETE OF A USER WITH AUTHENTICATION RECORDS (ON DELETE RESTRICT)


@pytest.mark.parametrize(
    ("table", "insert_record"),
    [
        ("account_auth_state", insert_auth_state),
        ("password_credentials", insert_credential),
        ("external_identities", insert_identity),
        ("sessions", insert_session_row),
        ("one_time_tokens", insert_token_row),
    ],
    ids=["account_auth_state", "password_credentials", "external_identities", "sessions", "one_time_tokens"],
)
def test_deleting_user_with_auth_record_is_restricted(migrated_cursor, table, insert_record):
    user_id = insert_user(migrated_cursor)
    insert_record(migrated_cursor, user_id)

    with pytest.raises(psycopg.errors.ForeignKeyViolation):
        migrated_cursor.execute("DELETE FROM users WHERE id = %s", (user_id,))

    # The rejected delete removed nothing
    migrated_cursor.execute("SELECT COUNT(*) FROM users WHERE id = %s", (user_id,))
    assert migrated_cursor.fetchone()[0] == 1
    assert count_rows(migrated_cursor, table) == 1


def test_deleting_user_without_auth_records_still_works(migrated_cursor):
    user_id = insert_user(migrated_cursor)

    migrated_cursor.execute("DELETE FROM users WHERE id = %s", (user_id,))

    migrated_cursor.execute("SELECT COUNT(*) FROM users WHERE id = %s", (user_id,))
    assert migrated_cursor.fetchone()[0] == 0
