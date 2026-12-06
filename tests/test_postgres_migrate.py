from datetime import datetime
from unittest.mock import Mock

import pytest
from psycopg import pq

from carelog.database import postgres_migrate
from carelog.database.repositories.select_visit_note_history import select_visit_note_history
from carelog.database.postgres_migrations import (
    v001_users,
    v002_clients,
    v003_services,
    v004_trips,
    v005_visits,
    v006_visit_notes,
    v007_expenses,
    v008_business_constraints,
    v009_visit_scheduling,
    v010_visit_constraints,
    v011_visit_trip_legs,
    v012_foreign_key_indexes,
    v014_user_tracking,
    v017_authentication,
    v018_auth_integrity,
)
from tests.postgres_helpers import (
    get_columns,
    insert_client,
    insert_service,
    insert_user,
    insert_visit,
    set_actor,
    table_exists,
)


EXPECTED_VERSIONS = set(range(1, 21))

# The versions before the authentication tables of v017
VERSIONS_UNTIL_V016 = set(range(1, 17))

# The versions before the nullable password of v016
VERSIONS_UNTIL_V015 = set(range(1, 16))

# The versions before user tracking (v014)
VERSIONS_UNTIL_V013 = set(range(1, 14))


@pytest.fixture
def migration_database(postgres_cursor, connect_to_test_postgres, monkeypatch):
    postgres_cursor.execute("SELECT current_database()")
    database = postgres_cursor.fetchone()[0]

    # Only a temporary test database is ever used
    assert database.startswith("carelog_test_")

    def get_test_connection(database=None, user=None, password=None):
        assert user == "carelog_migrator"
        assert password == "test-only"
        return connect_to_test_postgres(database=database)

    monkeypatch.setattr(postgres_migrate, "get_postgres_connection", get_test_connection)

    return database


def use_migrations_until(monkeypatch, last_version):
    # The runner knows only the migrations up to last_version, as an
    # earlier release did. v014 refuses rows without a known creator, so
    # the upgrade tests of old databases with rows stop at v013.
    migrations = []

    for version, table, upgrade in postgres_migrate.MIGRATIONS:
        if version <= last_version:
            migrations.append((version, table, upgrade))

    monkeypatch.setattr(postgres_migrate, "MIGRATIONS", migrations)


def build_database_until(cursor, last_version):
    # A database as an earlier release left it: the migrations up to
    # last_version and their version records.
    postgres_migrate.create_migrations_table(cursor)

    for version, table, upgrade in postgres_migrate.MIGRATIONS:
        if version <= last_version:
            upgrade(cursor)
            postgres_migrate.record_migration(cursor, version)


def function_exists(cursor, name):
    cursor.execute("SELECT COUNT(*) FROM pg_proc WHERE proname = %s", (name,))
    return cursor.fetchone()[0] == 1


def insert_pre_v017_user(cursor, email="test.user@example.com", role="worker", is_active=True):
    # Before v017 users.password_hash is NOT NULL, so the historical tests
    # give every user a synthetic hash. Used only for databases up to v016.
    cursor.execute(
        "INSERT INTO users (email, display_name, role, is_active, password_hash) "
        "VALUES (%s, 'Test User', %s, %s, 'test-only-hash') RETURNING id",
        (email, role, is_active),
    )
    return cursor.fetchone()[0]


def test_run_migrations_requires_password():
    with pytest.raises(ValueError):
        postgres_migrate.run_postgres_migrations(password="")


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ("CHECK (role = 'ADMIN')", "role='ADMIN'"),
        ("CHECK (role = 'ad min')", "role='ad min'"),
        ("""CHECK (role = 'O''Brien " Admin " (::text)')""",
         """role='O''Brien " Admin " (::text)'"""),
        (r"CHECK (role = E'O\'Brien Admin')", r"role=E'O\'Brien Admin'"),
        ('CHECK ("position" > 0)', "position>0"),
    ],
)
def test_normalize_check_condition_preserves_quoted_values(condition, expected):
    assert postgres_migrate.normalize_check_condition(condition) == expected


@pytest.mark.parametrize("role", ["admin", "ADMIN", "ad min"])
def test_validate_business_constraints_distinguishes_role_literals(role):
    cursor = Mock()
    definition = (
        f"CHECK (((role)::text = ANY ((ARRAY['{role}'::character varying, "
        "'worker'::character varying])::text[])))"
    )
    cursor.fetchall.return_value = [("users", "chk_users_role", True, definition)]

    if role == "admin":
        postgres_migrate.validate_business_constraints(cursor, {1})
    else:
        with pytest.raises(RuntimeError, match=r"Invalid CHECK constraint: users\.chk_users_role"):
            postgres_migrate.validate_business_constraints(cursor, {1})


def test_run_migrations_creates_tables(postgres_cursor, migration_database):
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    tables = [
        "users",
        "clients",
        "services",
        "trips",
        "visits",
        "visit_notes",
        "expenses",
        "visit_trip_legs",
        "visit_note_history",
        "session_revocations",
        "one_time_token_consumptions",
        "schema_migrations",
    ]

    for table in tables:
        assert table_exists(postgres_cursor, table)


def test_run_migrations_records_versions(postgres_cursor, migration_database):
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert postgres_migrate.get_applied_versions(postgres_cursor) == EXPECTED_VERSIONS


def test_run_migrations_can_be_run_twice(postgres_cursor, migration_database):
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert postgres_migrate.get_applied_versions(postgres_cursor) == EXPECTED_VERSIONS
    postgres_migrate.validate_schema(postgres_cursor, EXPECTED_VERSIONS)


def test_validate_table_accepts_full_index(postgres_cursor):
    v001_users.upgrade(postgres_cursor)

    postgres_migrate.validate_table(postgres_cursor, "users", {1})


def test_validate_table_rejects_partial_index(postgres_cursor):
    v001_users.upgrade(postgres_cursor)
    postgres_cursor.execute("DROP INDEX uq_users_email")
    postgres_cursor.execute(
        "CREATE UNIQUE INDEX uq_users_email ON users (lower(email)) WHERE is_active"
    )

    with pytest.raises(RuntimeError, match=r"Unexpected partial index: users\.uq_users_email"):
        postgres_migrate.validate_table(postgres_cursor, "users", {1})


def test_validate_table_reports_first_schema_error(postgres_cursor):
    cursor = postgres_cursor
    v001_users.upgrade(cursor)
    cursor.execute("ALTER TABLE users ADD COLUMN extra TEXT")
    cursor.execute("ALTER TABLE users DROP CONSTRAINT users_pkey")
    cursor.execute("DROP INDEX uq_users_email")
    cursor.execute(
        "CREATE UNIQUE INDEX uq_users_email ON users (lower(email)) WHERE is_active"
    )

    with pytest.raises(RuntimeError, match="Invalid columns in table: users"):
        postgres_migrate.validate_table(cursor, "users", {1})

    cursor.execute("ALTER TABLE users DROP COLUMN extra")

    with pytest.raises(RuntimeError, match="Invalid primary key in table: users"):
        postgres_migrate.validate_table(cursor, "users", {1})

    cursor.execute("ALTER TABLE users ADD PRIMARY KEY (id)")

    with pytest.raises(RuntimeError, match=r"Unexpected partial index: users\.uq_users_email"):
        postgres_migrate.validate_table(cursor, "users", {1})


def test_run_migrations_creates_correct_columns(postgres_cursor, migration_database):
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    users = get_columns(postgres_cursor, "users")
    clients = get_columns(postgres_cursor, "clients")
    services = get_columns(postgres_cursor, "services")
    visits = get_columns(postgres_cursor, "visits")
    expenses = get_columns(postgres_cursor, "expenses")

    assert ("role", "character varying", "NO", "'worker'::character varying") in users
    assert ("is_active", "boolean", "NO", "true") in users

    assert ("street_address", "character varying", "YES", None) in clients
    assert ("archived_at", "timestamp without time zone", "YES", None) in clients

    assert ("description", "text", "YES", None) in services
    assert ("default_hourly_rate", "numeric", "YES", None) in services

    assert ("priority", "smallint", "NO", "2") in visits
    assert ("planned_date", "date", "YES", None) in visits
    assert ("duration_minutes", "integer", "YES", None) in visits
    assert ("description", "character varying", "YES", None) in expenses

    # User tracking of v014: the worker and the creator are required, the
    # latest editor is empty until the first change.
    assert ("created_by_user_id", "integer", "NO", None) in clients
    assert ("updated_by_user_id", "integer", "YES", None) in clients
    assert ("user_id", "integer", "NO", None) in visits
    assert ("user_id", "integer", "NO", None) in expenses
    assert (
        "updated_at",
        "timestamp without time zone",
        "NO",
        "(CURRENT_TIMESTAMP AT TIME ZONE 'UTC'::text)",
    ) in services

    for column in visits:
        assert column[0] != "assigned_user_id"

    for column in clients:
        assert column[0] != "personal_identity_code"


def test_run_migrations_creates_business_constraints(postgres_cursor, migration_database):
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    postgres_cursor.execute("""
        SELECT r.relname, c.conname
        FROM pg_constraint AS c
        JOIN pg_class AS r ON r.oid = c.conrelid
        WHERE r.relnamespace = 'public'::regnamespace
          AND c.contype = 'c'
    """)

    constraints = set(postgres_cursor.fetchall())

    expected = {
        ("users", "chk_users_role"),
        ("clients", "chk_clients_distance"),
        ("services", "chk_services_rate"),
        ("trips", "chk_trips_distance"),
        ("visits", "chk_visits_distance"),
        ("visits", "chk_visits_price"),
        ("visits", "chk_visits_time"),
        ("visits", "chk_visits_planned_duration"),
        ("visits", "chk_visits_duration"),
        ("visits", "chk_visits_priority"),
        ("visits", "chk_visits_status"),
        ("visit_trip_legs", "chk_trip_legs_position"),
        ("visit_trip_legs", "chk_trip_legs_distance"),
        ("visit_notes", "chk_notes_content"),
        ("expenses", "chk_expenses_amount"),
    }

    # The CHECK constraints of the authentication tables of v017
    expected |= {
        ("account_auth_state", "chk_account_auth_state_generation"),
        ("password_credentials", "chk_password_credentials_verifier"),
        ("password_credentials", "chk_password_credentials_format"),
        ("password_credentials", "chk_password_credentials_version"),
        ("external_identities", "chk_external_identities_issuer"),
        ("external_identities", "chk_external_identities_subject"),
        ("external_identities", "chk_external_identities_state"),
        ("external_identities", "chk_external_identities_version"),
        ("sessions", "chk_sessions_token_digest"),
        ("sessions", "chk_sessions_generation"),
        ("sessions", "chk_sessions_assurance"),
        ("sessions", "chk_sessions_expiry"),
        ("one_time_tokens", "chk_one_time_tokens_purpose"),
        ("one_time_tokens", "chk_one_time_tokens_token_digest"),
        ("one_time_tokens", "chk_one_time_tokens_expiry"),
        ("admin_guard", "chk_admin_guard_single_row"),
        ("admin_guard", "chk_admin_guard_version"),
        # v018: the Argon2id format check replaces the removed flag checks
        ("password_credentials", "chk_password_credentials_argon2id"),
    }

    # v019: the rate limit counters and the capacity slots
    expected |= {
        ("rate_limit_counters", "chk_rate_limit_counters_bucket_id"),
        ("rate_limit_counters", "chk_rate_limit_counters_count"),
        ("auth_capacity_slots", "chk_auth_capacity_slots_pool"),
        ("auth_capacity_slots", "chk_auth_capacity_slots_number"),
        ("auth_capacity_slots", "chk_auth_capacity_slots_lease_id"),
        ("auth_capacity_slots", "chk_auth_capacity_slots_state"),
    }

    # v020: multi-factor authentication
    expected |= {
        ("mfa_authenticator_activations", "chk_mfa_authenticator_activations_sequence"),
        ("mfa_authenticators", "chk_mfa_authenticators_aad_version"),
        ("mfa_authenticators", "chk_mfa_authenticators_dek_id"),
        ("mfa_authenticators", "chk_mfa_authenticators_enrollment_expiry"),
        ("mfa_authenticators", "chk_mfa_authenticators_id"),
        ("mfa_authenticators", "chk_mfa_authenticators_kek_id"),
        ("mfa_authenticators", "chk_mfa_authenticators_kek_version"),
        ("mfa_authenticators", "chk_mfa_authenticators_kind"),
        ("mfa_authenticators", "chk_mfa_authenticators_payload"),
        ("mfa_authenticators", "chk_mfa_authenticators_provider_id"),
        ("mfa_authenticators", "chk_mfa_authenticators_version"),
        ("mfa_authenticators", "chk_mfa_authenticators_wrapped_key"),
        ("mfa_challenges", "chk_mfa_challenges_credential_id"),
        ("mfa_challenges", "chk_mfa_challenges_credential_version"),
        ("mfa_challenges", "chk_mfa_challenges_digest"),
        ("mfa_challenges", "chk_mfa_challenges_expiry"),
        ("mfa_challenges", "chk_mfa_challenges_generation"),
        ("mfa_challenges", "chk_mfa_challenges_purpose"),
        ("mfa_recovery_codes", "chk_mfa_recovery_codes_digest"),
        ("mfa_recovery_sets", "chk_mfa_recovery_sets_code_count"),
        ("mfa_recovery_sets", "chk_mfa_recovery_sets_sequence"),
        ("mfa_totp_steps", "chk_mfa_totp_steps_time_step"),
    }

    assert constraints == expected


def test_upgrade_from_v008_database(postgres_cursor, migration_database, monkeypatch):
    # The old rows have no creator, so this upgrade stops at v013
    use_migrations_until(monkeypatch, 13)

    # Build a database as an earlier release would have left it: versions 1–8.
    postgres_migrate.create_migrations_table(postgres_cursor)

    old_migrations = [
        (1, v001_users),
        (2, v002_clients),
        (3, v003_services),
        (4, v004_trips),
        (5, v005_visits),
        (6, v006_visit_notes),
        (7, v007_expenses),
        (8, v008_business_constraints),
    ]

    for version, migration in old_migrations:
        migration.upgrade(postgres_cursor)
        postgres_migrate.record_migration(postgres_cursor, version)

    visit_id = insert_visit(postgres_cursor)

    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert postgres_migrate.get_applied_versions(postgres_cursor) == VERSIONS_UNTIL_V013

    postgres_cursor.execute(
        "SELECT status, priority, planned_date, duration_minutes "
        "FROM visits WHERE id = %s",
        (visit_id,),
    )

    # The old visit is kept and the new columns are empty.
    assert postgres_cursor.fetchone() == ("planned", 2, None, None)


def test_run_migrations_creates_foreign_key_indexes(postgres_cursor, migration_database):
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    postgres_cursor.execute("""
        SELECT tablename, indexname
        FROM pg_indexes
        WHERE schemaname = 'public'
          AND indexname LIKE 'idx_%'
        ORDER BY tablename, indexname
    """)

    # ORDER BY both columns keeps the order of a table's indexes stable
    assert postgres_cursor.fetchall() == [
        ("expenses", "idx_expenses_user_id"),
        ("expenses", "idx_expenses_visit_id"),
        ("external_identities", "idx_external_identities_user_id"),
        ("mfa_authenticators", "idx_mfa_authenticators_user_id"),
        ("mfa_challenges", "idx_mfa_challenges_expires_at"),
        ("mfa_recovery_codes", "idx_mfa_recovery_codes_set_id"),
        ("one_time_tokens", "idx_one_time_tokens_expires_at"),
        ("one_time_tokens", "idx_one_time_tokens_user_id"),
        ("rate_limit_counters", "idx_rate_limit_counters_expires_at"),
        ("sessions", "idx_sessions_expires_at"),
        ("sessions", "idx_sessions_user_id"),
        ("trips", "idx_trips_client_id"),
        ("visit_note_history", "idx_visit_note_history_note_id"),
        ("visit_notes", "idx_visit_notes_visit_id"),
        ("visits", "idx_visits_client_id"),
        ("visits", "idx_visits_user_id"),
    ]

    # visit_trip_legs.visit_id is already the first column of the unique
    # index, so no copy of it is created.
    postgres_cursor.execute(
        "SELECT indexname FROM pg_indexes WHERE tablename = 'visit_trip_legs' ORDER BY 1"
    )

    assert postgres_cursor.fetchall() == [
        ("uq_trip_legs_visit_position",),
        ("visit_trip_legs_pkey",),
    ]


def test_upgrade_from_v011_database(postgres_cursor, migration_database, monkeypatch):
    # The old rows have no creator, so this upgrade stops at v013
    use_migrations_until(monkeypatch, 13)

    # Build a database as the previous release left it: versions 1–11.
    postgres_migrate.create_migrations_table(postgres_cursor)

    old_migrations = [
        (1, v001_users),
        (2, v002_clients),
        (3, v003_services),
        (4, v004_trips),
        (5, v005_visits),
        (6, v006_visit_notes),
        (7, v007_expenses),
        (8, v008_business_constraints),
        (9, v009_visit_scheduling),
        (10, v010_visit_constraints),
        (11, v011_visit_trip_legs),
    ]

    for version, migration in old_migrations:
        migration.upgrade(postgres_cursor)
        postgres_migrate.record_migration(postgres_cursor, version)

    visit_id = insert_visit(postgres_cursor)

    # The first run adds v012 and v013, the second run changes nothing.
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert postgres_migrate.get_applied_versions(postgres_cursor) == VERSIONS_UNTIL_V013

    postgres_cursor.execute("SELECT COUNT(*) FROM pg_indexes WHERE indexname LIKE 'idx_%'")
    assert postgres_cursor.fetchone()[0] == 5

    postgres_cursor.execute("SELECT id FROM visits")
    assert postgres_cursor.fetchall() == [(visit_id,)]


def test_upgrade_from_v012_database(postgres_cursor, migration_database, monkeypatch):
    # The old rows have no creator, so this upgrade stops at v013
    use_migrations_until(monkeypatch, 13)

    # Build a database as the previous release left it: versions 1–12.
    postgres_migrate.create_migrations_table(postgres_cursor)

    old_migrations = [
        (1, v001_users),
        (2, v002_clients),
        (3, v003_services),
        (4, v004_trips),
        (5, v005_visits),
        (6, v006_visit_notes),
        (7, v007_expenses),
        (8, v008_business_constraints),
        (9, v009_visit_scheduling),
        (10, v010_visit_constraints),
        (11, v011_visit_trip_legs),
        (12, v012_foreign_key_indexes),
    ]

    for version, migration in old_migrations:
        migration.upgrade(postgres_cursor)
        postgres_migrate.record_migration(postgres_cursor, version)

    # The v012 schema has no updated_at in visit_notes, and the check
    # does not ask for it before v013.
    postgres_migrate.validate_schema(postgres_cursor, set(range(1, 13)))

    visit_id = insert_visit(postgres_cursor)
    postgres_cursor.execute(
        "INSERT INTO visit_notes (visit_id, content, created_at) "
        "VALUES (%s, 'Vanha muistiinpano', '2026-11-18 09:00') RETURNING id",
        (visit_id,),
    )
    note_id = postgres_cursor.fetchone()[0]

    # The first run adds only v013, the second run changes nothing.
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert postgres_migrate.get_applied_versions(postgres_cursor) == VERSIONS_UNTIL_V013

    # The old note is kept, and it is not marked as edited
    postgres_cursor.execute(
        "SELECT content, created_at, updated_at FROM visit_notes WHERE id = %s",
        (note_id,),
    )
    assert postgres_cursor.fetchone() == (
        "Vanha muistiinpano",
        datetime(2026, 11, 18, 9, 0),
        datetime(2026, 11, 18, 9, 0),
    )

    postgres_cursor.execute("SELECT COUNT(*) FROM visit_note_history")
    assert postgres_cursor.fetchone()[0] == 0

    # A new note gets updated_at from the default value
    postgres_cursor.execute(
        "INSERT INTO visit_notes (visit_id, content) VALUES (%s, 'Uusi') "
        "RETURNING created_at = updated_at",
        (visit_id,),
    )
    assert postgres_cursor.fetchone()[0] is True


def test_failed_migration_is_rolled_back(postgres_cursor, migration_database, monkeypatch):
    def create_table_then_fail(cursor):
        v011_visit_trip_legs.upgrade(cursor)
        raise RuntimeError("Simulated migration failure")

    original_migrations = postgres_migrate.MIGRATIONS
    failing_migrations = []

    for version, table, upgrade in original_migrations:
        if version == 11:
            upgrade = create_table_then_fail

        failing_migrations.append((version, table, upgrade))

    monkeypatch.setattr(postgres_migrate, "MIGRATIONS", failing_migrations)

    with pytest.raises(RuntimeError, match="Simulated migration failure"):
        postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    # Migrations 1–10 were saved. CREATE TABLE of v011 was rolled back
    # together with its version record.
    assert postgres_migrate.get_applied_versions(postgres_cursor) == set(range(1, 11))
    assert not table_exists(postgres_cursor, "visit_trip_legs")

    # The next run completes the migration.
    monkeypatch.setattr(postgres_migrate, "MIGRATIONS", original_migrations)
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert postgres_migrate.get_applied_versions(postgres_cursor) == EXPECTED_VERSIONS
    assert table_exists(postgres_cursor, "visit_trip_legs")



def test_failed_schema_check_rolls_back_the_migration(
    postgres_cursor,
    migration_database,
    monkeypatch
):
    # v014 runs, but leaves an index that the schema check does not
    # expect. The check fails after the changes, inside the same
    # transaction as the migration and its version record.
    def upgrade_with_unexpected_index(cursor):
        v014_user_tracking.upgrade(cursor)
        cursor.execute("CREATE INDEX idx_visits_unexpected ON visits (status)")

    original_migrations = postgres_migrate.MIGRATIONS
    changed_migrations = []

    for version, table, upgrade in original_migrations:
        if version == 14:
            upgrade = upgrade_with_unexpected_index

        changed_migrations.append((version, table, upgrade))

    monkeypatch.setattr(postgres_migrate, "MIGRATIONS", changed_migrations)

    with pytest.raises(RuntimeError, match="Invalid indexes in table: visits"):
        postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    # Migrations 1–13 stay. Every change of v014 was rolled back with its
    # version record.
    assert postgres_migrate.get_applied_versions(postgres_cursor) == VERSIONS_UNTIL_V013

    for column in get_columns(postgres_cursor, "clients"):
        assert column[0] != "created_by_user_id"

    assert not function_exists(postgres_cursor, "prevent_created_by_change")

    # The real v014 completes the migration
    monkeypatch.setattr(postgres_migrate, "MIGRATIONS", original_migrations)
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert postgres_migrate.get_applied_versions(postgres_cursor) == EXPECTED_VERSIONS


def test_apply_migrations_rejects_autocommit_connection(
    postgres_cursor,
    migration_database,
    connect_to_test_postgres
):
    connection = connect_to_test_postgres(database=migration_database, autocommit=True)

    try:
        with pytest.raises(RuntimeError, match="autocommit off"):
            postgres_migrate.apply_migrations(connection)
    finally:
        connection.close()

    # Nothing was changed
    assert not table_exists(postgres_cursor, "schema_migrations")


def test_apply_migrations_rejects_open_transaction(
    postgres_cursor,
    migration_database,
    connect_to_test_postgres
):
    connection = connect_to_test_postgres(database=migration_database)

    try:
        # The caller's own change is waiting in an open transaction
        connection.execute("CREATE TABLE caller_table (id INT)")

        with pytest.raises(RuntimeError, match="open transaction"):
            postgres_migrate.apply_migrations(connection)

        # The caller's transaction was neither committed nor rolled back
        assert connection.info.transaction_status == pq.TransactionStatus.INTRANS

        connection.rollback()
    finally:
        connection.close()

    assert not table_exists(postgres_cursor, "caller_table")
    assert not table_exists(postgres_cursor, "schema_migrations")


def test_run_migrations_uses_apply_migrations_and_closes_connection(monkeypatch):
    # The production runner only opens the connection, calls the shared
    # apply_migrations() and closes the connection, also after an error.
    class FakeConnection:
        def __init__(self):
            self.closed = False

        def close(self):
            self.closed = True

    connection = FakeConnection()
    calls = []

    def get_test_connection(database=None, user=None, password=None):
        return connection

    def apply_then_fail(given_connection):
        calls.append(given_connection)
        raise RuntimeError("Simulated migration failure")

    monkeypatch.setattr(postgres_migrate, "get_postgres_connection", get_test_connection)
    monkeypatch.setattr(postgres_migrate, "apply_migrations", apply_then_fail)

    with pytest.raises(RuntimeError, match="Simulated migration failure"):
        postgres_migrate.run_postgres_migrations(password="test-only")

    assert calls == [connection]
    assert connection.closed is True


def test_template_database_is_migrated_like_production(migrated_cursor):
    # The test template is built with apply_migrations(), so it has the
    # same version records and passes the same schema check.
    assert postgres_migrate.get_applied_versions(migrated_cursor) == EXPECTED_VERSIONS
    postgres_migrate.validate_schema(migrated_cursor, EXPECTED_VERSIONS)

def test_upgrade_from_v013_database(postgres_cursor, migration_database):
    build_database_until(postgres_cursor, 13)

    # The check accepts the v013 schema before the upgrade
    postgres_migrate.validate_schema(postgres_cursor, VERSIONS_UNTIL_V013)

    # Users may exist already. v014 does not change the users table.
    user_id = insert_pre_v017_user(postgres_cursor)

    # The first run adds v014 to v016, the second run changes nothing.
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert postgres_migrate.get_applied_versions(postgres_cursor) == EXPECTED_VERSIONS
    postgres_migrate.validate_schema(postgres_cursor, EXPECTED_VERSIONS)

    # A new visit has a worker and a creator, and no editor yet
    visit_id = insert_visit(postgres_cursor, user_id)

    postgres_cursor.execute(
        "SELECT user_id, created_by_user_id, updated_by_user_id FROM visits WHERE id = %s",
        (visit_id,),
    )

    assert postgres_cursor.fetchone() == (user_id, user_id, None)


def test_v015_preserves_legacy_history_and_reads_it_in_edit_order(
    postgres_cursor, migration_database, connect_to_test_postgres
):
    cursor = postgres_cursor
    with cursor.connection.transaction():
        build_database_until(cursor, 14)
    worker_id = insert_pre_v017_user(cursor)
    admin_id = insert_pre_v017_user(cursor, "admin.test@example.com", "admin")
    visit_id = insert_visit(cursor, worker_id)
    cursor.execute(
        "INSERT INTO visit_notes (visit_id, content, created_by_user_id) "
        "VALUES (%s, 'Original', %s) RETURNING id",
        (visit_id, worker_id),
    )
    note_id = cursor.fetchone()[0]
    update_note = "UPDATE visit_notes SET content = %s WHERE id = %s"

    # The v014 trigger timestamps the second edit with the older
    # transaction's start time, even though the first edit commits first.
    with connect_to_test_postgres(database=migration_database) as early_connection:
        with early_connection.cursor() as early_cursor:
            set_actor(early_cursor, worker_id)
            with cursor.connection.transaction():
                set_actor(cursor, admin_id)
                cursor.execute(update_note, ("First edit", note_id))
            early_cursor.execute(update_note, ("Second edit", note_id))

    read_history = "SELECT * FROM visit_note_history WHERE note_id = %s ORDER BY id"
    cursor.execute(read_history, (note_id,))
    original_rows = cursor.fetchall()
    assert len(original_rows) == 2

    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert postgres_migrate.get_applied_versions(cursor) == EXPECTED_VERSIONS
    cursor.execute(read_history, (note_id,))
    assert cursor.fetchall() == original_rows

    first, second = select_visit_note_history(cursor, note_id, worker_id)
    assert first["id"] < second["id"]
    assert first["edited_at"] > second["edited_at"]
    assert first["new_content"] == second["old_content"] == "First edit"
    assert second["new_content"] == "Second edit"
    assert first["edited_by_user_id"] == admin_id
    assert second["edited_by_user_id"] == worker_id


def test_upgrade_from_v015_database_keeps_users_and_hashes(postgres_cursor, migration_database):
    # v014 needs a transaction for LOCK TABLE, so the old database is built in one
    with postgres_cursor.connection.transaction():
        build_database_until(postgres_cursor, 15)

    # The check accepts the v015 schema before the upgrade
    postgres_migrate.validate_schema(postgres_cursor, VERSIONS_UNTIL_V015)

    # An existing account keeps its password hash through the upgrade
    user_id = insert_pre_v017_user(postgres_cursor)
    postgres_cursor.execute(
        "UPDATE users SET password_hash = 'test-only-hash' WHERE id = %s",
        (user_id,),
    )

    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert postgres_migrate.get_applied_versions(postgres_cursor) == EXPECTED_VERSIONS
    postgres_migrate.validate_schema(postgres_cursor, EXPECTED_VERSIONS)

    # The hash moved to password_credentials; users keeps the profile
    postgres_cursor.execute(
        "SELECT email, is_active FROM users WHERE id = %s",
        (user_id,),
    )

    assert postgres_cursor.fetchone() == ("test.user@example.com", True)

    postgres_cursor.execute(
        "SELECT verifier, verifier_format FROM password_credentials WHERE user_id = %s",
        (user_id,),
    )

    assert postgres_cursor.fetchone() == ("test-only-hash", "legacy")


def test_run_migrations_allows_users_without_password(postgres_cursor, migration_database):
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    for column in get_columns(postgres_cursor, "users"):
        assert column[0] != "password_hash"

    # An account without a password is valid after the fresh install: it
    # has no credential row, so no password sign-in is possible.
    postgres_cursor.execute(
        "INSERT INTO users (email, display_name) "
        "VALUES ('no.password.test@example.com', 'No Password') RETURNING id"
    )
    user_id = postgres_cursor.fetchone()[0]

    postgres_cursor.execute(
        "SELECT COUNT(*) FROM password_credentials WHERE user_id = %s",
        (user_id,),
    )

    assert postgres_cursor.fetchone() == (0,)


def test_v014_stops_when_records_have_unknown_creator(postgres_cursor, migration_database):
    build_database_until(postgres_cursor, 13)

    # Development data from before user tracking. A user exists, but the
    # old rows are never linked to it automatically.
    user_id = insert_pre_v017_user(postgres_cursor)
    client_id = insert_client(postgres_cursor)
    service_id = insert_service(postgres_cursor)

    with pytest.raises(RuntimeError, match="creator is unknown: clients, services"):
        postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    # Nothing of v014 was saved, and the v013 schema is still valid
    assert postgres_migrate.get_applied_versions(postgres_cursor) == VERSIONS_UNTIL_V013
    postgres_migrate.validate_schema(postgres_cursor, VERSIONS_UNTIL_V013)

    for column in get_columns(postgres_cursor, "clients"):
        assert column[0] != "created_by_user_id"

    assert not function_exists(postgres_cursor, "prevent_created_by_change")

    # The old rows were kept, and no user was created or linked
    postgres_cursor.execute("SELECT id FROM clients")
    assert postgres_cursor.fetchall() == [(client_id,)]

    postgres_cursor.execute("SELECT id FROM services")
    assert postgres_cursor.fetchall() == [(service_id,)]

    postgres_cursor.execute("SELECT id FROM users")
    assert postgres_cursor.fetchall() == [(user_id,)]

    # When the administrator has removed the development data, the
    # migration can be run again.
    postgres_cursor.execute("DELETE FROM services")
    postgres_cursor.execute("DELETE FROM clients")

    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert postgres_migrate.get_applied_versions(postgres_cursor) == EXPECTED_VERSIONS


def test_run_migrations_rejects_unknown_version(postgres_cursor, migration_database):
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")
    postgres_migrate.record_migration(postgres_cursor, max(EXPECTED_VERSIONS) + 1)

    with pytest.raises(RuntimeError, match="Unknown migration versions"):
        postgres_migrate.run_postgres_migrations(migration_database, password="test-only")


def test_run_migrations_rejects_missing_version(postgres_cursor, migration_database):
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")
    postgres_cursor.execute("DELETE FROM schema_migrations WHERE version = 5")

    with pytest.raises(RuntimeError, match="missing versions"):
        postgres_migrate.run_postgres_migrations(migration_database, password="test-only")


def test_run_migrations_rejects_table_without_history(postgres_cursor, migration_database):
    # The tables exist, but their versions were never recorded
    v001_users.upgrade(postgres_cursor)
    v002_clients.upgrade(postgres_cursor)

    with pytest.raises(RuntimeError, match="exists without migration history"):
        postgres_migrate.run_postgres_migrations(migration_database, password="test-only")


def test_run_migrations_rejects_missing_table(postgres_cursor, migration_database):
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")
    postgres_cursor.execute("DROP TABLE visit_trip_legs")

    with pytest.raises(RuntimeError, match="table visit_trip_legs is missing"):
        postgres_migrate.run_postgres_migrations(migration_database, password="test-only")


@pytest.mark.parametrize(
    ("change_sql", "message"),
    [
        (
            "ALTER TABLE clients DROP CONSTRAINT chk_clients_distance",
            "Missing CHECK constraints",
        ),
        (
            "ALTER TABLE clients DROP CONSTRAINT chk_clients_distance; "
            "ALTER TABLE clients ADD CONSTRAINT chk_clients_distance "
            "CHECK (distance_from_home_km >= 0) NOT VALID",
            "Invalid CHECK constraint",
        ),
        (
            "ALTER TABLE expenses ADD CONSTRAINT chk_extra CHECK (amount < 1000)",
            "Unexpected CHECK constraint",
        ),
        (
            "ALTER TABLE visits ALTER COLUMN description TYPE VARCHAR(500)",
            "Invalid columns in table: visits",
        ),
        (
            "DROP INDEX uq_users_email",
            "Invalid indexes in table: users",
        ),
        (
            "DROP INDEX idx_visits_client_id",
            "Invalid indexes in table: visits",
        ),
        (
            "ALTER TABLE expenses DROP CONSTRAINT chk_expenses_amount; "
            "ALTER TABLE expenses ADD CONSTRAINT chk_expenses_amount "
            "CHECK (amount >= -100)",
            "Invalid CHECK constraint: expenses.chk_expenses_amount",
        ),
        (
            "ALTER TABLE visits DROP CONSTRAINT chk_visits_status; "
            "ALTER TABLE visits ADD CONSTRAINT chk_visits_status "
            "CHECK (status IN ('planned', 'completed', 'cancelled', 'deleted'))",
            "Invalid CHECK constraint: visits.chk_visits_status",
        ),
        (
            "ALTER TABLE visits DROP CONSTRAINT chk_visits_time; "
            "ALTER TABLE visits ADD CONSTRAINT chk_visits_time "
            "CHECK (ended_at IS NOT NULL)",
            "Invalid CHECK constraint: visits.chk_visits_time",
        ),
        (
            "ALTER TABLE trips DROP CONSTRAINT trips_client_id_fkey",
            "Invalid foreign keys in table: trips",
        ),
        (
            "ALTER TABLE clients DISABLE TRIGGER trg_clients_updated_at",
            "Invalid triggers in table: clients",
        ),
        (
            "ALTER TABLE visit_notes DISABLE TRIGGER trg_visit_notes_history",
            "Invalid triggers in table: visit_notes",
        ),
        (
            "ALTER TABLE visit_notes ALTER COLUMN updated_at DROP NOT NULL",
            "Invalid columns in table: visit_notes",
        ),
        (
            "ALTER FUNCTION save_visit_note_history() SECURITY INVOKER",
            "Invalid function settings: save_visit_note_history",
        ),
        (
            "ALTER FUNCTION save_visit_note_history() RESET search_path",
            "Invalid function settings: save_visit_note_history",
        ),
        (
            "ALTER FUNCTION save_visit_note_history() SET search_path = public",
            "Invalid function settings: save_visit_note_history",
        ),
        (
            "GRANT EXECUTE ON FUNCTION save_visit_note_history() TO PUBLIC",
            "Invalid function privileges: save_visit_note_history",
        ),
        # User tracking of v014
        (
            "ALTER TABLE visits ALTER COLUMN user_id DROP NOT NULL",
            "Invalid columns in table: visits",
        ),
        (
            "ALTER TABLE visit_note_history ALTER COLUMN edited_by_user_id DROP NOT NULL",
            "Invalid columns in table: visit_note_history",
        ),
        (
            "ALTER TABLE expenses DROP CONSTRAINT expenses_user_id_fkey",
            "Invalid foreign keys in table: expenses",
        ),
        (
            "DROP INDEX idx_expenses_user_id",
            "Invalid indexes in table: expenses",
        ),
        (
            "ALTER TABLE services DISABLE TRIGGER trg_services_updated_at",
            "Invalid triggers in table: services",
        ),
        (
            "ALTER TABLE clients DISABLE TRIGGER trg_clients_created_by",
            "Invalid triggers in table: clients",
        ),
        (
            "DROP TRIGGER trg_visit_trip_legs_created_by ON visit_trip_legs",
            "Invalid triggers in table: visit_trip_legs",
        ),
        # Password of v017: the hash column was dropped, so it must not
        # come back to users
        (
            "ALTER TABLE users ADD COLUMN password_hash VARCHAR(255)",
            "Invalid columns in table: users",
        ),
        # Authentication tables of v017
        (
            "ALTER TABLE sessions ALTER COLUMN token_digest TYPE VARCHAR(64)",
            "Invalid columns in table: sessions",
        ),
        (
            "ALTER TABLE password_credentials DROP CONSTRAINT chk_password_credentials_format; "
            "ALTER TABLE password_credentials ADD CONSTRAINT chk_password_credentials_format "
            "CHECK (verifier_format IN ('legacy', 'argon2id', 'plain'))",
            "Invalid CHECK constraint: password_credentials.chk_password_credentials_format",
        ),
        (
            "DROP INDEX idx_sessions_user_id",
            "Invalid indexes in table: sessions",
        ),
        (
            "ALTER TABLE admin_guard DROP CONSTRAINT chk_admin_guard_single_row; "
            "ALTER TABLE admin_guard ADD CONSTRAINT chk_admin_guard_single_row CHECK (id >= 1)",
            "Invalid CHECK constraint: admin_guard.chk_admin_guard_single_row",
        ),
        (
            "ALTER TABLE external_identities DROP CONSTRAINT external_identities_user_id_fkey",
            "Invalid foreign keys in table: external_identities",
        ),
        # Migration v018: append-only ledger, markers and Argon2id check
        (
            "ALTER TABLE account_auth_state ADD CONSTRAINT uq_account_auth_state_user_id "
            "UNIQUE (user_id)",
            "Invalid indexes in table: account_auth_state",
        ),
        (
            "ALTER TABLE account_auth_state DROP CONSTRAINT uq_account_auth_state_user_generation",
            "Invalid indexes in table: account_auth_state",
        ),
        (
            "ALTER TABLE sessions ADD COLUMN revoked_at TIMESTAMP",
            "Invalid columns in table: sessions",
        ),
        (
            "ALTER TABLE one_time_tokens ADD COLUMN consumed_at TIMESTAMP",
            "Invalid columns in table: one_time_tokens",
        ),
        (
            "ALTER TABLE session_revocations DROP CONSTRAINT session_revocations_session_id_fkey",
            "Invalid foreign keys in table: session_revocations",
        ),
        (
            "ALTER TABLE one_time_token_consumptions "
            "DROP CONSTRAINT one_time_token_consumptions_token_id_fkey",
            "Invalid foreign keys in table: one_time_token_consumptions",
        ),
        (
            "ALTER TABLE password_credentials DROP CONSTRAINT chk_password_credentials_argon2id",
            "Missing CHECK constraints",
        ),
        (
            "ALTER TABLE password_credentials DROP CONSTRAINT chk_password_credentials_argon2id; "
            "ALTER TABLE password_credentials ADD CONSTRAINT chk_password_credentials_argon2id "
            "CHECK (verifier_format <> 'argon2id')",
            "Invalid CHECK constraint: password_credentials.chk_password_credentials_argon2id",
        ),
    ],
)
def test_run_migrations_detects_changed_schema(
    postgres_cursor,
    migration_database,
    change_sql,
    message
):
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")
    postgres_cursor.execute(change_sql)

    with pytest.raises(RuntimeError, match=message):
        postgres_migrate.run_postgres_migrations(migration_database, password="test-only")


def test_run_migrations_requires_public_schema(postgres_cursor, migration_database):
    # New connections to the test database would create tables in "other"
    postgres_cursor.execute("CREATE SCHEMA other")
    postgres_cursor.execute(f'ALTER DATABASE "{migration_database}" SET search_path = other')

    with pytest.raises(RuntimeError, match="Invalid schema for migrations: other"):
        postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert not table_exists(postgres_cursor, "schema_migrations")


# Migration v017: authentication tables and the move of password hashes

AUTH_TABLES = (
    "account_auth_state",
    "password_credentials",
    "external_identities",
    "sessions",
    "one_time_tokens",
    "admin_guard",
)


def build_v016_database(cursor):
    # v014 needs a transaction for LOCK TABLE, so the old database is built
    # in one transaction.
    with cursor.connection.transaction():
        build_database_until(cursor, 16)


def set_password_hash(cursor, user_id, password_hash):
    cursor.execute(
        "UPDATE users SET password_hash = %s WHERE id = %s",
        (password_hash, user_id),
    )


def get_user_profiles(cursor):
    cursor.execute(
        "SELECT id, email, display_name, role, is_active "
        "FROM users ORDER BY id"
    )
    return cursor.fetchall()


def test_run_migrations_creates_authentication_tables(postgres_cursor, migration_database):
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    for table in AUTH_TABLES:
        assert table_exists(postgres_cursor, table)

    column_names = []

    for column in get_columns(postgres_cursor, "users"):
        column_names.append(column[0])

    assert "password_hash" not in column_names

    # The single guard row exists from the start
    postgres_cursor.execute("SELECT id, guard_version FROM admin_guard")
    assert postgres_cursor.fetchall() == [(1, 1)]

    postgres_cursor.execute("SELECT COUNT(*) FROM account_auth_state")
    assert postgres_cursor.fetchone()[0] == 0

    postgres_migrate.validate_schema(postgres_cursor, EXPECTED_VERSIONS)

    # A second run changes nothing, also not the guard row
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert postgres_migrate.get_applied_versions(postgres_cursor) == EXPECTED_VERSIONS
    postgres_cursor.execute("SELECT id, guard_version FROM admin_guard")
    assert postgres_cursor.fetchall() == [(1, 1)]


def test_upgrade_from_v016_database_moves_password_hashes(postgres_cursor, migration_database):
    build_v016_database(postgres_cursor)

    admin_id = insert_user(postgres_cursor, "admin.hash.test@example.com", "admin")
    worker_id = insert_user(postgres_cursor, "worker.hash.test@example.com", "worker")
    inactive_id = insert_user(postgres_cursor, "inactive.hash.test@example.com", "worker", False)

    # Synthetic verifiers with characters that a copy could damage
    admin_hash = "test-only-hash$argon2id$v=19$m=65536,t=3,p=4+/=="
    worker_hash = "test-only-hash-worker"

    set_password_hash(postgres_cursor, admin_id, admin_hash)
    set_password_hash(postgres_cursor, worker_id, worker_hash)

    # A NULL hash means no password. The inactive user has none.
    visit_id = insert_visit(postgres_cursor, admin_id)
    profiles_before = get_user_profiles(postgres_cursor)

    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert postgres_migrate.get_applied_versions(postgres_cursor) == EXPECTED_VERSIONS
    postgres_migrate.validate_schema(postgres_cursor, EXPECTED_VERSIONS)

    # The profile columns and the ids are unchanged
    assert get_user_profiles(postgres_cursor) == profiles_before

    # The guard row was added once, by the first run only
    postgres_cursor.execute("SELECT id, guard_version FROM admin_guard")
    assert postgres_cursor.fetchall() == [(1, 1)]

    # Every non-NULL hash is copied byte-identical as a legacy verifier
    postgres_cursor.execute(
        "SELECT user_id, verifier, verifier_format "
        "FROM password_credentials ORDER BY user_id"
    )
    assert postgres_cursor.fetchall() == [
        (admin_id, admin_hash, "legacy"),
        (worker_id, worker_hash, "legacy"),
    ]

    # The NULL account has no credential row
    postgres_cursor.execute(
        "SELECT COUNT(*) FROM password_credentials WHERE user_id = %s",
        (inactive_id,),
    )
    assert postgres_cursor.fetchone()[0] == 0

    # Every user has an authorization state, and nothing else was invented
    postgres_cursor.execute(
        "SELECT user_id, auth_generation FROM account_auth_state ORDER BY user_id"
    )
    assert postgres_cursor.fetchall() == [
        (admin_id, 1),
        (worker_id, 1),
        (inactive_id, 1),
    ]

    for table in ("sessions", "one_time_tokens", "external_identities"):
        postgres_cursor.execute(f"SELECT COUNT(*) FROM {table}")
        assert postgres_cursor.fetchone()[0] == 0

    # The old business rows still point to the same users
    postgres_cursor.execute(
        "SELECT user_id, created_by_user_id FROM visits WHERE id = %s",
        (visit_id,),
    )
    assert postgres_cursor.fetchone() == (admin_id, admin_id)


@pytest.mark.parametrize("blank_hash", ["", "   "])
def test_upgrade_from_v016_stops_on_blank_hash(postgres_cursor, migration_database, blank_hash):
    build_v016_database(postgres_cursor)

    user_id = insert_user(postgres_cursor, "blank.hash.test@example.com")
    set_password_hash(postgres_cursor, user_id, blank_hash)
    profiles_before = get_user_profiles(postgres_cursor)

    with pytest.raises(RuntimeError, match="1 user accounts have a blank password hash") as error:
        postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    # The message names no account and no hash value
    assert "blank.hash.test@example.com" not in str(error.value)

    # Nothing of v017 was saved
    assert postgres_migrate.get_applied_versions(postgres_cursor) == VERSIONS_UNTIL_V016
    postgres_migrate.validate_schema(postgres_cursor, VERSIONS_UNTIL_V016)

    for table in AUTH_TABLES:
        assert not table_exists(postgres_cursor, table)

    postgres_cursor.execute("SELECT password_hash FROM users WHERE id = %s", (user_id,))
    assert postgres_cursor.fetchone() == (blank_hash,)
    assert get_user_profiles(postgres_cursor) == profiles_before

    # After the administrator fixes the account by hand, the migration runs
    set_password_hash(postgres_cursor, user_id, None)
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert postgres_migrate.get_applied_versions(postgres_cursor) == EXPECTED_VERSIONS


@pytest.mark.parametrize(
    ("extra_sql", "message"),
    [
        (None, "Simulated migration failure"),
        (
            "CREATE INDEX idx_sessions_unexpected ON sessions (assurance_level)",
            "Invalid indexes in table: sessions",
        ),
    ],
)
def test_failed_authentication_migration_is_rolled_back(
    postgres_cursor,
    migration_database,
    monkeypatch,
    extra_sql,
    message
):
    build_v016_database(postgres_cursor)

    user_id = insert_user(postgres_cursor, "rollback.hash.test@example.com")
    set_password_hash(postgres_cursor, user_id, "test-only-hash-rollback")
    profiles_before = get_user_profiles(postgres_cursor)

    # The real v017 runs first, then the failure happens inside the same
    # transaction, after the tables and the copy exist.
    def upgrade_then_fail(cursor):
        v017_authentication.upgrade(cursor)

        if extra_sql is None:
            raise RuntimeError("Simulated migration failure")

        cursor.execute(extra_sql)

    original_migrations = postgres_migrate.MIGRATIONS
    failing_migrations = []

    for version, table, upgrade in original_migrations:
        if version == 17:
            upgrade = upgrade_then_fail

        failing_migrations.append((version, table, upgrade))

    monkeypatch.setattr(postgres_migrate, "MIGRATIONS", failing_migrations)

    with pytest.raises(RuntimeError, match=message):
        postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    # No auth table, no version record, and the hash is still in users
    assert postgres_migrate.get_applied_versions(postgres_cursor) == VERSIONS_UNTIL_V016

    for table in AUTH_TABLES:
        assert not table_exists(postgres_cursor, table)

    postgres_cursor.execute("SELECT password_hash FROM users WHERE id = %s", (user_id,))
    assert postgres_cursor.fetchone() == ("test-only-hash-rollback",)
    assert get_user_profiles(postgres_cursor) == profiles_before

    # The next run without the failure completes the migration
    monkeypatch.setattr(postgres_migrate, "MIGRATIONS", original_migrations)
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert postgres_migrate.get_applied_versions(postgres_cursor) == EXPECTED_VERSIONS
    postgres_cursor.execute(
        "SELECT verifier FROM password_credentials WHERE user_id = %s",
        (user_id,),
    )
    assert postgres_cursor.fetchone() == ("test-only-hash-rollback",)


# Migration v018: append-only authorization ledger, revocation and
# consumption markers, and the Argon2id format check (SEC-14).

# Fixed synthetic values of a v017 database. The times are in the past
# and the future, so the tests do not depend on the day they run.
V017_CREATED_AT = datetime(2000, 1, 1, 9, 0)
V017_ISSUED_AT = datetime(2000, 1, 1, 9, 0)
V017_FUTURE = datetime(2099, 1, 1)
REVOKED_AT = datetime(2000, 1, 2, 10, 0)
CONSUMED_AT = datetime(2000, 1, 3, 11, 30)

V018_MARKER_TABLES = ("session_revocations", "one_time_token_consumptions")

REVOKED_DIGEST = b"\x01" * 32
LIVE_DIGEST = b"\x02" * 32
CONSUMED_DIGEST = b"\x03" * 32
UNCONSUMED_DIGEST = b"\x04" * 32


def build_v017_database(cursor):
    # A database as the release before SEC-14 left it: migrations 1 to 17.
    with cursor.connection.transaction():
        build_database_until(cursor, 17)


def fetch_rows(cursor, query, values=()):
    cursor.execute(query, values)
    return cursor.fetchall()


def get_session_rows(cursor):
    return fetch_rows(
        cursor,
        "SELECT id, user_id, token_digest, auth_generation, assurance_level, "
        "created_at, expires_at FROM sessions ORDER BY id",
    )


def get_token_rows(cursor):
    return fetch_rows(
        cursor,
        "SELECT id, user_id, purpose, token_digest, issued_at, expires_at "
        "FROM one_time_tokens ORDER BY id",
    )


def get_constraint_count(cursor, name):
    return fetch_rows(
        cursor, "SELECT COUNT(*) FROM pg_constraint WHERE conname = %s", (name,)
    )[0][0]


def test_upgrade_from_v017_database_moves_flags_to_markers(postgres_cursor, migration_database):
    build_v017_database(postgres_cursor)

    admin_id = insert_user(postgres_cursor, "admin.v018.test@example.com", "admin")
    worker_id = insert_user(postgres_cursor, "worker.v018.test@example.com", "worker")
    row_less_id = insert_user(postgres_cursor, "norow.v018.test@example.com", "worker")

    # The admin has a generation 4 row, the worker a generation 1 row
    postgres_cursor.execute(
        "INSERT INTO account_auth_state (user_id, auth_generation) VALUES (%s, 4)",
        (admin_id,),
    )
    postgres_cursor.execute(
        "INSERT INTO account_auth_state (user_id) VALUES (%s)", (worker_id,)
    )

    # The row-less account: its state row is removed by hand, as an older
    # release could leave it
    postgres_cursor.execute(
        "INSERT INTO account_auth_state (user_id) VALUES (%s)", (row_less_id,)
    )
    postgres_cursor.execute(
        "DELETE FROM account_auth_state WHERE user_id = %s", (row_less_id,)
    )

    postgres_cursor.execute(
        "INSERT INTO password_credentials (user_id, verifier, verifier_format) "
        "VALUES (%s, 'test-only-hash-v018', 'legacy')",
        (admin_id,),
    )

    # One revoked and one live session, one consumed and one unconsumed token
    postgres_cursor.execute(
        "INSERT INTO sessions (user_id, token_digest, auth_generation, assurance_level, "
        "created_at, expires_at, revoked_at) "
        "VALUES (%s, %s, 1, 'aal1', %s, %s, %s) RETURNING id",
        (admin_id, REVOKED_DIGEST, V017_CREATED_AT, V017_FUTURE, REVOKED_AT),
    )
    revoked_session_id = postgres_cursor.fetchone()[0]
    postgres_cursor.execute(
        "INSERT INTO sessions (user_id, token_digest, auth_generation, assurance_level, "
        "created_at, expires_at) VALUES (%s, %s, 1, 'aal1', %s, %s)",
        (worker_id, LIVE_DIGEST, V017_CREATED_AT, V017_FUTURE),
    )
    postgres_cursor.execute(
        "INSERT INTO one_time_tokens (user_id, purpose, token_digest, issued_at, "
        "expires_at, consumed_at) VALUES (%s, 'activation', %s, %s, %s, %s) RETURNING id",
        (worker_id, CONSUMED_DIGEST, V017_ISSUED_AT, V017_FUTURE, CONSUMED_AT),
    )
    consumed_token_id = postgres_cursor.fetchone()[0]
    postgres_cursor.execute(
        "INSERT INTO one_time_tokens (user_id, purpose, token_digest, issued_at, "
        "expires_at) VALUES (%s, 'password-reset', %s, %s, %s)",
        (admin_id, UNCONSUMED_DIGEST, V017_ISSUED_AT, V017_FUTURE),
    )

    profiles_before = get_user_profiles(postgres_cursor)
    sessions_before = get_session_rows(postgres_cursor)
    tokens_before = get_token_rows(postgres_cursor)
    credentials_before = fetch_rows(
        postgres_cursor,
        "SELECT user_id, verifier, verifier_format FROM password_credentials ORDER BY user_id",
    )

    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert postgres_migrate.get_applied_versions(postgres_cursor) == EXPECTED_VERSIONS
    postgres_migrate.validate_schema(postgres_cursor, EXPECTED_VERSIONS)

    # Every account has a ledger row; the existing generation is kept and
    # the row-less account gets generation 1
    ledger = fetch_rows(
        postgres_cursor,
        "SELECT user_id, auth_generation FROM account_auth_state ORDER BY user_id",
    )
    assert ledger == [(admin_id, 4), (worker_id, 1), (row_less_id, 1)]

    # The markers hold exactly the former flags, with their times
    revocations = fetch_rows(
        postgres_cursor,
        "SELECT session_id, revoked_at FROM session_revocations ORDER BY session_id",
    )
    assert revocations == [(revoked_session_id, REVOKED_AT)]

    consumptions = fetch_rows(
        postgres_cursor,
        "SELECT token_id, consumed_at FROM one_time_token_consumptions ORDER BY token_id",
    )
    assert consumptions == [(consumed_token_id, CONSUMED_AT)]

    # The flag columns are gone
    session_columns = []
    for column in get_columns(postgres_cursor, "sessions"):
        session_columns.append(column[0])
    token_columns = []
    for column in get_columns(postgres_cursor, "one_time_tokens"):
        token_columns.append(column[0])
    assert "revoked_at" not in session_columns
    assert "consumed_at" not in token_columns

    # Profiles, credentials, sessions and tokens are unchanged: nothing
    # was invented or lost
    assert get_user_profiles(postgres_cursor) == profiles_before
    assert fetch_rows(
        postgres_cursor,
        "SELECT user_id, verifier, verifier_format FROM password_credentials ORDER BY user_id",
    ) == credentials_before
    assert get_session_rows(postgres_cursor) == sessions_before
    assert get_token_rows(postgres_cursor) == tokens_before

    # A second run changes nothing
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert get_user_profiles(postgres_cursor) == profiles_before
    assert fetch_rows(
        postgres_cursor,
        "SELECT user_id, auth_generation FROM account_auth_state ORDER BY user_id",
    ) == ledger
    assert fetch_rows(postgres_cursor, "SELECT COUNT(*) FROM session_revocations") == [(1,)]
    assert fetch_rows(postgres_cursor, "SELECT COUNT(*) FROM one_time_token_consumptions") == [(1,)]


def test_interrupted_v018_migration_is_rolled_back(postgres_cursor, migration_database, monkeypatch):
    build_v017_database(postgres_cursor)

    admin_id = insert_user(postgres_cursor, "rollback.v018.test@example.com", "admin")
    postgres_cursor.execute(
        "INSERT INTO account_auth_state (user_id) VALUES (%s)", (admin_id,)
    )
    postgres_cursor.execute(
        "INSERT INTO sessions (user_id, token_digest, auth_generation, assurance_level, "
        "created_at, expires_at, revoked_at) "
        "VALUES (%s, %s, 1, 'aal1', %s, %s, %s)",
        (admin_id, REVOKED_DIGEST, V017_CREATED_AT, V017_FUTURE, REVOKED_AT),
    )
    profiles_before = get_user_profiles(postgres_cursor)
    sessions_before = get_session_rows(postgres_cursor)

    # The real v018 runs first, then a failure happens in the same
    # transaction, after the marker tables and the copy exist.
    def upgrade_then_fail(cursor):
        v018_auth_integrity.upgrade(cursor)
        raise RuntimeError("Simulated migration failure")

    original_migrations = postgres_migrate.MIGRATIONS
    failing_migrations = []

    for version, table, upgrade in original_migrations:
        if version == 18:
            upgrade = upgrade_then_fail

        failing_migrations.append((version, table, upgrade))

    monkeypatch.setattr(postgres_migrate, "MIGRATIONS", failing_migrations)

    with pytest.raises(RuntimeError) as error:
        postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert str(error.value) == "Simulated migration failure"

    # Version 18 is not recorded, the v017 schema is intact and no marker
    # table exists
    assert postgres_migrate.get_applied_versions(postgres_cursor) == set(range(1, 18))
    assert get_constraint_count(postgres_cursor, "uq_account_auth_state_user_id") == 1
    assert get_constraint_count(postgres_cursor, "uq_account_auth_state_user_generation") == 0
    assert get_constraint_count(postgres_cursor, "chk_password_credentials_argon2id") == 0

    session_columns = []
    for column in get_columns(postgres_cursor, "sessions"):
        session_columns.append(column[0])
    assert "revoked_at" in session_columns

    for table in V018_MARKER_TABLES:
        assert not table_exists(postgres_cursor, table)

    assert get_user_profiles(postgres_cursor) == profiles_before
    assert get_session_rows(postgres_cursor) == sessions_before

    # The next run without the failure completes the migration
    monkeypatch.setattr(postgres_migrate, "MIGRATIONS", original_migrations)
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert postgres_migrate.get_applied_versions(postgres_cursor) == EXPECTED_VERSIONS
    assert fetch_rows(
        postgres_cursor,
        "SELECT session_id, revoked_at FROM session_revocations",
    ) == [(sessions_before[0][0], REVOKED_AT)]


def test_v018_copy_mismatch_reports_no_verifier_text(postgres_cursor, migration_database, monkeypatch):
    build_v017_database(postgres_cursor)

    verifier = "SECRET-MARKER-VERIFIER"
    admin_id = insert_user(postgres_cursor, "mismatch.v018.test@example.com", "admin")
    postgres_cursor.execute(
        "INSERT INTO password_credentials (user_id, verifier, verifier_format) "
        "VALUES (%s, %s, 'legacy')",
        (admin_id, verifier),
    )
    postgres_cursor.execute(
        "INSERT INTO sessions (user_id, token_digest, auth_generation, assurance_level, "
        "created_at, expires_at, revoked_at) "
        "VALUES (%s, %s, 1, 'aal1', %s, %s, %s)",
        (admin_id, REVOKED_DIGEST, V017_CREATED_AT, V017_FUTURE, REVOKED_AT),
    )

    # The copy of the revoked sessions is skipped, so verify_copy must
    # find the mismatch
    def skip_copy(cursor):
        return None

    monkeypatch.setattr(v018_auth_integrity, "copy_markers", skip_copy)

    with pytest.raises(RuntimeError) as error:
        postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert "number of copied session revocations does not match" in str(error.value)
    assert verifier not in str(error.value)
    assert error.value.__context__ is None
    assert error.value.__cause__ is None

    # Nothing of v018 was saved
    assert postgres_migrate.get_applied_versions(postgres_cursor) == set(range(1, 18))
    assert get_constraint_count(postgres_cursor, "uq_account_auth_state_user_id") == 1
    for table in V018_MARKER_TABLES:
        assert not table_exists(postgres_cursor, table)
