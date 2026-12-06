import re

from psycopg import pq

from carelog.database.postgres_connection import get_postgres_connection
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
    v013_visit_note_history,
    v014_user_tracking,
    v015_note_history_clock,
    v016_user_without_password,
    v017_authentication,
    v018_auth_integrity,
    v019_rate_limiting,
    v020_multi_factor_authentication,
)
from carelog.database.postgres_migrations.v017_authentication import AUTH_TABLES
from carelog.database.postgres_migrations.v018_auth_integrity import (
    AUTH_INTEGRITY_TABLES,
)
from carelog.database.postgres_migrations.v019_rate_limiting import (
    RATE_LIMIT_TABLES,
)
from carelog.database.postgres_migrations.v020_multi_factor_authentication import (
    MFA_TABLES,
)


# Migrations in order: version, created table (None if the migration
# changes existing tables, or a tuple of names if it creates several
# tables), upgrade function.
MIGRATIONS = [
    (1, "users", v001_users.upgrade),
    (2, "clients", v002_clients.upgrade),
    (3, "services", v003_services.upgrade),
    (4, "trips", v004_trips.upgrade),
    (5, "visits", v005_visits.upgrade),
    (6, "visit_notes", v006_visit_notes.upgrade),
    (7, "expenses", v007_expenses.upgrade),
    (8, None, v008_business_constraints.upgrade),
    (9, None, v009_visit_scheduling.upgrade),
    (10, None, v010_visit_constraints.upgrade),
    (11, "visit_trip_legs", v011_visit_trip_legs.upgrade),
    (12, None, v012_foreign_key_indexes.upgrade),
    (13, "visit_note_history", v013_visit_note_history.upgrade),
    (14, None, v014_user_tracking.upgrade),
    (15, None, v015_note_history_clock.upgrade),
    (16, None, v016_user_without_password.upgrade),
    (17, AUTH_TABLES, v017_authentication.upgrade),
    (18, AUTH_INTEGRITY_TABLES, v018_auth_integrity.upgrade),
    (19, RATE_LIMIT_TABLES, v019_rate_limiting.upgrade),
    (20, MFA_TABLES, v020_multi_factor_authentication.upgrade),
]


# Default value of the time columns, as PostgreSQL shows it.
UTC_NOW = "(CURRENT_TIMESTAMP AT TIME ZONE 'UTC'::text)"


# Expected column structure: name, type, nullable, default value.
# Types and defaults are written as PostgreSQL shows them in its system
# catalog. Keep these definitions consistent with the migration files.
EXPECTED_COLUMNS = {
    "users": [
        ("id", "integer", "NO", None),
        ("email", "character varying(254)", "NO", None),
        ("display_name", "character varying(150)", "NO", None),
        ("password_hash", "character varying(255)", "NO", None),
        ("role", "character varying(20)", "NO", "'worker'::character varying"),
        ("is_active", "boolean", "NO", "true"),
        ("created_at", "timestamp without time zone", "NO", UTC_NOW),
        ("updated_at", "timestamp without time zone", "NO", UTC_NOW),
    ],
    "clients": [
        ("id", "integer", "NO", None),
        ("first_name", "character varying(100)", "NO", None),
        ("last_name", "character varying(100)", "NO", None),
        ("phone", "character varying(50)", "YES", None),
        ("email", "character varying(255)", "YES", None),
        ("street_address", "character varying(255)", "YES", None),
        ("postal_code", "character varying(20)", "YES", None),
        ("city", "character varying(100)", "YES", None),
        ("distance_from_home_km", "numeric(10,2)", "YES", None),
        ("archived_at", "timestamp without time zone", "YES", None),
        ("created_at", "timestamp without time zone", "NO", UTC_NOW),
        ("updated_at", "timestamp without time zone", "NO", UTC_NOW),
    ],
    "services": [
        ("id", "integer", "NO", None),
        ("name", "character varying(150)", "NO", None),
        ("description", "text", "YES", None),
        ("default_hourly_rate", "numeric(10,2)", "YES", None),
    ],
    "trips": [
        ("id", "integer", "NO", None),
        ("client_id", "integer", "NO", None),
        ("start_location", "character varying(255)", "NO", None),
        ("destination", "character varying(255)", "NO", None),
        ("distance_km", "numeric(10,2)", "YES", None),
    ],
    "visits": [
        ("id", "integer", "NO", None),
        ("client_id", "integer", "NO", None),
        ("service_id", "integer", "NO", None),
        ("status", "character varying(20)", "NO", "'planned'::character varying"),
        ("priority", "smallint", "NO", "2"),
        ("planned_week", "date", "YES", None),
        ("planned_at", "timestamp without time zone", "YES", None),
        ("started_at", "timestamp without time zone", "YES", None),
        ("ended_at", "timestamp without time zone", "YES", None),
        ("description", "text", "YES", None),
        ("distance_km", "numeric(10,2)", "YES", None),
        ("price", "numeric(10,2)", "YES", None),
        ("created_at", "timestamp without time zone", "NO", UTC_NOW),
        ("updated_at", "timestamp without time zone", "NO", UTC_NOW),
    ],
    "visit_notes": [
        ("id", "integer", "NO", None),
        ("visit_id", "integer", "NO", None),
        ("content", "text", "NO", None),
        ("created_at", "timestamp without time zone", "NO", UTC_NOW),
    ],
    "expenses": [
        ("id", "integer", "NO", None),
        ("visit_id", "integer", "YES", None),
        ("expense_date", "date", "NO", None),
        ("amount", "numeric(10,2)", "NO", None),
        ("category", "character varying(20)", "NO", None),
        ("description", "character varying(255)", "YES", None),
    ],
    "visit_trip_legs": [
        ("id", "integer", "NO", None),
        ("visit_id", "integer", "NO", None),
        ("position", "integer", "NO", None),
        ("start_location", "character varying(255)", "NO", None),
        ("destination", "character varying(255)", "NO", None),
        ("distance_km", "numeric(10,2)", "YES", None),
    ],
    "visit_note_history": [
        ("id", "integer", "NO", None),
        ("note_id", "integer", "NO", None),
        ("old_content", "text", "NO", None),
        ("new_content", "text", "NO", None),
        ("edited_at", "timestamp without time zone", "NO", UTC_NOW),
        ("edited_by_user_id", "integer", "YES", None),
    ],
    # The tables of migration v017. Keep these consistent with
    # v017_authentication.py.
    "account_auth_state": [
        ("id", "integer", "NO", None),
        ("user_id", "integer", "NO", None),
        ("auth_generation", "bigint", "NO", "1"),
        ("created_at", "timestamp without time zone", "NO", UTC_NOW),
        ("updated_at", "timestamp without time zone", "NO", UTC_NOW),
    ],
    "password_credentials": [
        ("id", "integer", "NO", None),
        ("user_id", "integer", "NO", None),
        ("verifier", "character varying(512)", "NO", None),
        ("verifier_format", "character varying(20)", "NO", None),
        ("version", "integer", "NO", "1"),
        ("created_at", "timestamp without time zone", "NO", UTC_NOW),
        ("changed_at", "timestamp without time zone", "NO", UTC_NOW),
    ],
    "external_identities": [
        ("id", "integer", "NO", None),
        ("user_id", "integer", "NO", None),
        ("issuer", "character varying(255)", "NO", None),
        ("subject", "character varying(255)", "NO", None),
        ("state", "character varying(20)", "NO", "'linked'::character varying"),
        ("verified_at", "timestamp without time zone", "NO", None),
        ("version", "integer", "NO", "1"),
        ("created_at", "timestamp without time zone", "NO", UTC_NOW),
        ("updated_at", "timestamp without time zone", "NO", UTC_NOW),
    ],
    "sessions": [
        ("id", "bigint", "NO", None),
        ("user_id", "integer", "NO", None),
        ("token_digest", "bytea", "NO", None),
        ("auth_generation", "bigint", "NO", None),
        ("assurance_level", "character varying(10)", "NO", None),
        ("created_at", "timestamp without time zone", "NO", UTC_NOW),
        ("expires_at", "timestamp without time zone", "NO", None),
        ("revoked_at", "timestamp without time zone", "YES", None),
    ],
    "one_time_tokens": [
        ("id", "bigint", "NO", None),
        ("user_id", "integer", "NO", None),
        ("purpose", "character varying(30)", "NO", None),
        ("token_digest", "bytea", "NO", None),
        ("issued_at", "timestamp without time zone", "NO", UTC_NOW),
        ("expires_at", "timestamp without time zone", "NO", None),
        ("consumed_at", "timestamp without time zone", "YES", None),
    ],
    "admin_guard": [
        ("id", "integer", "NO", None),
        ("guard_version", "bigint", "NO", "1"),
    ],
    # The tables of migration v018. Keep these consistent with
    # v018_auth_integrity.py.
    "session_revocations": [
        ("id", "bigint", "NO", None),
        ("session_id", "bigint", "NO", None),
        ("revoked_at", "timestamp without time zone", "NO", UTC_NOW),
    ],
    "one_time_token_consumptions": [
        ("id", "bigint", "NO", None),
        ("token_id", "bigint", "NO", None),
        ("consumed_at", "timestamp without time zone", "NO", UTC_NOW),
    ],
    # The tables of migration v019. Keep these consistent with
    # v019_rate_limiting.py.
    "rate_limit_counters": [
        ("id", "bigint", "NO", None),
        ("bucket_id", "bytea", "NO", None),
        ("attempt_count", "integer", "NO", None),
        ("expires_at", "timestamp without time zone", "NO", None),
        ("created_at", "timestamp without time zone", "NO", UTC_NOW),
    ],
    "auth_capacity_slots": [
        ("id", "bigint", "NO", None),
        ("pool", "text", "NO", None),
        ("slot_number", "integer", "NO", None),
        ("lease_id", "bytea", "YES", None),
        ("leased_at", "timestamp without time zone", "YES", None),
        ("expires_at", "timestamp without time zone", "YES", None),
    ],
    # The tables of migration v020. Keep these consistent with
    # v020_multi_factor_authentication.py.
    "mfa_challenges": [
        ("id", "bigint", "NO", None),
        ("user_id", "integer", "NO", None),
        ("purpose", "character varying(20)", "NO", None),
        ("challenge_digest", "bytea", "NO", None),
        ("credential_id", "integer", "NO", None),
        ("credential_version", "integer", "NO", None),
        ("auth_generation", "bigint", "NO", None),
        ("issued_at", "timestamp without time zone", "NO", UTC_NOW),
        ("expires_at", "timestamp without time zone", "NO", None),
    ],
    "mfa_challenge_consumptions": [
        ("id", "bigint", "NO", None),
        ("challenge_id", "bigint", "NO", None),
        ("consumed_at", "timestamp without time zone", "NO", UTC_NOW),
    ],
    "mfa_authenticators": [
        ("id", "bigint", "NO", None),
        ("user_id", "integer", "NO", None),
        ("kind", "character varying(10)", "NO", None),
        ("version", "integer", "NO", "1"),
        ("aad_version", "integer", "NO", None),
        ("dek_id", "bytea", "NO", None),
        ("provider_id", "character varying(64)", "NO", None),
        ("kek_id", "character varying(64)", "NO", None),
        ("kek_version", "integer", "NO", None),
        ("wrapped_key", "bytea", "NO", None),
        ("payload", "bytea", "NO", None),
        ("created_at", "timestamp without time zone", "NO", UTC_NOW),
        ("enrollment_expires_at", "timestamp without time zone", "NO", None),
    ],
    "mfa_authenticator_activations": [
        ("id", "bigint", "NO", None),
        ("authenticator_id", "bigint", "NO", None),
        ("user_id", "integer", "NO", None),
        ("sequence", "integer", "NO", None),
        ("activated_at", "timestamp without time zone", "NO", UTC_NOW),
    ],
    "mfa_authenticator_revocations": [
        ("id", "bigint", "NO", None),
        ("authenticator_id", "bigint", "NO", None),
        ("revoked_at", "timestamp without time zone", "NO", UTC_NOW),
    ],
    "mfa_totp_steps": [
        ("id", "bigint", "NO", None),
        ("authenticator_id", "bigint", "NO", None),
        ("time_step", "bigint", "NO", None),
        ("accepted_at", "timestamp without time zone", "NO", UTC_NOW),
    ],
    "mfa_recovery_sets": [
        ("id", "bigint", "NO", None),
        ("user_id", "integer", "NO", None),
        ("sequence", "integer", "NO", None),
        ("code_count", "integer", "NO", None),
        ("issued_at", "timestamp without time zone", "NO", UTC_NOW),
    ],
    "mfa_recovery_set_revocations": [
        ("id", "bigint", "NO", None),
        ("set_id", "bigint", "NO", None),
        ("revoked_at", "timestamp without time zone", "NO", UTC_NOW),
    ],
    "mfa_recovery_codes": [
        ("id", "bigint", "NO", None),
        ("set_id", "bigint", "NO", None),
        ("user_id", "integer", "NO", None),
        ("code_digest", "bytea", "NO", None),
    ],
    "mfa_recovery_code_consumptions": [
        ("id", "bigint", "NO", None),
        ("code_id", "bigint", "NO", None),
        ("consumed_at", "timestamp without time zone", "NO", UTC_NOW),
    ],
}


# Columns added to the end of the visits table by migration v009.
# Keep these definitions consistent with v009_visit_scheduling.py.
EXPECTED_V009_COLUMNS = [
    ("planned_date", "date", "YES", None),
    ("completed_date", "date", "YES", None),
    ("planned_duration_minutes", "integer", "YES", None),
    ("duration_minutes", "integer", "YES", None),
]

# Column added to the end of the visit_notes table by migration v013.
# Keep this definition consistent with v013_visit_note_history.py.
EXPECTED_V013_COLUMNS = [
    ("updated_at", "timestamp without time zone", "NO", UTC_NOW),
]

# Columns added to the end of existing tables by migration v014.
# Keep these definitions consistent with v014_user_tracking.py.
EXPECTED_V014_COLUMNS = {
    "clients": [
        ("created_by_user_id", "integer", "NO", None),
        ("updated_by_user_id", "integer", "YES", None),
    ],
    "services": [
        ("created_by_user_id", "integer", "NO", None),
        ("updated_by_user_id", "integer", "YES", None),
        ("updated_at", "timestamp without time zone", "NO", UTC_NOW),
    ],
    "trips": [
        ("created_by_user_id", "integer", "NO", None),
        ("updated_by_user_id", "integer", "YES", None),
        ("updated_at", "timestamp without time zone", "NO", UTC_NOW),
    ],
    "visits": [
        ("user_id", "integer", "NO", None),
        ("created_by_user_id", "integer", "NO", None),
        ("updated_by_user_id", "integer", "YES", None),
    ],
    "visit_notes": [
        ("created_by_user_id", "integer", "NO", None),
        ("updated_by_user_id", "integer", "YES", None),
    ],
    "expenses": [
        ("user_id", "integer", "NO", None),
        ("created_by_user_id", "integer", "NO", None),
        ("updated_by_user_id", "integer", "YES", None),
        ("updated_at", "timestamp without time zone", "NO", UTC_NOW),
    ],
    "visit_trip_legs": [
        ("created_by_user_id", "integer", "NO", None),
    ],
}

# Existing columns that migration v014 makes NOT NULL.
EXPECTED_V014_NOT_NULL_COLUMNS = {
    "visit_note_history": ["edited_by_user_id"],
}


# Existing columns that migration v016 makes nullable.
# Keep this definition consistent with v016_user_without_password.py.
EXPECTED_V016_NULLABLE_COLUMNS = {
    "users": ["password_hash"],
}


# Existing columns that migration v017 drops. The password hashes move to
# password_credentials. Keep this consistent with v017_authentication.py.
EXPECTED_V017_DROPPED_COLUMNS = {
    "users": ["password_hash"],
}

# Existing columns that migration v018 drops. The revocation and the
# consumption move to marker tables. Keep this consistent with
# v018_auth_integrity.py.
EXPECTED_V018_DROPPED_COLUMNS = {
    "sessions": ["revoked_at"],
    "one_time_tokens": ["consumed_at"],
}

# Indexes that a later migration drops: version that drops the index,
# and (table, index name). Once the version is applied, the index is no
# longer expected.
EXPECTED_DROPPED_INDEXES = {
    18: [
        ("account_auth_state", "uq_account_auth_state_user_id"),
    ],
}

# CHECK constraints that a later migration drops: version that drops the
# constraint, and (table, constraint name). Once the version is applied,
# the constraint is no longer expected.
EXPECTED_DROPPED_CHECKS = {
    18: [
        ("sessions", "chk_sessions_revoked"),
        ("one_time_tokens", "chk_one_time_tokens_consumed"),
    ],
}


# Indexes other than the primary key: version that creates the index,
# index name, unique, and its key columns as PostgreSQL shows them.
# The users index compares emails without letter case.
EXPECTED_INDEXES = {
    "users": [
        (1, "uq_users_email", True, ["lower(email::text)"]),
    ],
    "trips": [
        (12, "idx_trips_client_id", False, ["client_id"]),
    ],
    "visits": [
        (12, "idx_visits_client_id", False, ["client_id"]),
        (14, "idx_visits_user_id", False, ["user_id"]),
    ],
    "visit_notes": [
        (12, "idx_visit_notes_visit_id", False, ["visit_id"]),
    ],
    "expenses": [
        (12, "idx_expenses_visit_id", False, ["visit_id"]),
        (14, "idx_expenses_user_id", False, ["user_id"]),
    ],
    "visit_trip_legs": [
        (11, "uq_trip_legs_visit_position", True, ["visit_id", "\"position\""]),
    ],
    "visit_note_history": [
        (13, "idx_visit_note_history_note_id", False, ["note_id"]),
    ],
    "account_auth_state": [
        (17, "uq_account_auth_state_user_id", True, ["user_id"]),
        (
            18,
            "uq_account_auth_state_user_generation",
            True,
            ["user_id", "auth_generation"],
        ),
    ],
    "password_credentials": [
        (17, "uq_password_credentials_user_id", True, ["user_id"]),
    ],
    "external_identities": [
        (17, "idx_external_identities_user_id", False, ["user_id"]),
        (17, "uq_external_identities_issuer_subject", True, ["issuer", "subject"]),
    ],
    "sessions": [
        (17, "idx_sessions_expires_at", False, ["expires_at"]),
        (17, "idx_sessions_user_id", False, ["user_id"]),
        (17, "uq_sessions_token_digest", True, ["token_digest"]),
    ],
    "one_time_tokens": [
        (17, "idx_one_time_tokens_expires_at", False, ["expires_at"]),
        (17, "idx_one_time_tokens_user_id", False, ["user_id"]),
        (17, "uq_one_time_tokens_token_digest", True, ["token_digest"]),
    ],
    "session_revocations": [
        (18, "uq_session_revocations_session_id", True, ["session_id"]),
    ],
    "one_time_token_consumptions": [
        (18, "uq_one_time_token_consumptions_token_id", True, ["token_id"]),
    ],
    "rate_limit_counters": [
        (19, "idx_rate_limit_counters_expires_at", False, ["expires_at"]),
        (19, "uq_rate_limit_counters_bucket_id", True, ["bucket_id"]),
    ],
    "auth_capacity_slots": [
        (19, "uq_auth_capacity_slots_pool_slot", True, ["pool", "slot_number"]),
    ],
    "mfa_challenges": [
        (20, "idx_mfa_challenges_expires_at", False, ["expires_at"]),
        (20, "uq_mfa_challenges_challenge_digest", True, ["challenge_digest"]),
    ],
    "mfa_challenge_consumptions": [
        (20, "uq_mfa_challenge_consumptions_challenge_id", True, ["challenge_id"]),
    ],
    "mfa_authenticators": [
        (20, "idx_mfa_authenticators_user_id", False, ["user_id"]),
    ],
    "mfa_authenticator_activations": [
        (
            20,
            "uq_mfa_authenticator_activations_authenticator_id",
            True,
            ["authenticator_id"],
        ),
        (
            20,
            "uq_mfa_authenticator_activations_user_sequence",
            True,
            ["user_id", "sequence"],
        ),
    ],
    "mfa_authenticator_revocations": [
        (
            20,
            "uq_mfa_authenticator_revocations_authenticator_id",
            True,
            ["authenticator_id"],
        ),
    ],
    "mfa_totp_steps": [
        (
            20,
            "uq_mfa_totp_steps_authenticator_step",
            True,
            ["authenticator_id", "time_step"],
        ),
    ],
    "mfa_recovery_sets": [
        (20, "uq_mfa_recovery_sets_user_sequence", True, ["user_id", "sequence"]),
    ],
    "mfa_recovery_set_revocations": [
        (20, "uq_mfa_recovery_set_revocations_set_id", True, ["set_id"]),
    ],
    "mfa_recovery_codes": [
        (20, "idx_mfa_recovery_codes_set_id", False, ["set_id"]),
        (20, "uq_mfa_recovery_codes_code_digest", True, ["code_digest"]),
    ],
    "mfa_recovery_code_consumptions": [
        (20, "uq_mfa_recovery_code_consumptions_code_id", True, ["code_id"]),
    ],
}


# A foreign key from a column to users.id, created by migration v014.
USER_REFERENCE = ("users", "id", "RESTRICT", "RESTRICT")

# Foreign keys: version that creates the foreign key, column, referenced
# table, referenced column, DELETE, UPDATE.
EXPECTED_FOREIGN_KEYS = {
    "clients": [
        (14, "created_by_user_id") + USER_REFERENCE,
        (14, "updated_by_user_id") + USER_REFERENCE,
    ],
    "services": [
        (14, "created_by_user_id") + USER_REFERENCE,
        (14, "updated_by_user_id") + USER_REFERENCE,
    ],
    "trips": [
        (4, "client_id", "clients", "id", "CASCADE", "RESTRICT"),
        (14, "created_by_user_id") + USER_REFERENCE,
        (14, "updated_by_user_id") + USER_REFERENCE,
    ],
    "visits": [
        (5, "client_id", "clients", "id", "RESTRICT", "RESTRICT"),
        (5, "service_id", "services", "id", "RESTRICT", "RESTRICT"),
        (14, "user_id") + USER_REFERENCE,
        (14, "created_by_user_id") + USER_REFERENCE,
        (14, "updated_by_user_id") + USER_REFERENCE,
    ],
    "visit_notes": [
        (6, "visit_id", "visits", "id", "RESTRICT", "RESTRICT"),
        (14, "created_by_user_id") + USER_REFERENCE,
        (14, "updated_by_user_id") + USER_REFERENCE,
    ],
    "expenses": [
        (7, "visit_id", "visits", "id", "RESTRICT", "RESTRICT"),
        (14, "user_id") + USER_REFERENCE,
        (14, "created_by_user_id") + USER_REFERENCE,
        (14, "updated_by_user_id") + USER_REFERENCE,
    ],
    "visit_trip_legs": [
        (11, "visit_id", "visits", "id", "RESTRICT", "RESTRICT"),
        (14, "created_by_user_id") + USER_REFERENCE,
    ],
    "visit_note_history": [
        (13, "edited_by_user_id") + USER_REFERENCE,
        (13, "note_id", "visit_notes", "id", "RESTRICT", "RESTRICT"),
    ],
    "account_auth_state": [
        (17, "user_id") + USER_REFERENCE,
    ],
    "password_credentials": [
        (17, "user_id") + USER_REFERENCE,
    ],
    "external_identities": [
        (17, "user_id") + USER_REFERENCE,
    ],
    "sessions": [
        (17, "user_id") + USER_REFERENCE,
    ],
    "one_time_tokens": [
        (17, "user_id") + USER_REFERENCE,
    ],
    # The marker rows are removed together with their session or token.
    "session_revocations": [
        (18, "session_id", "sessions", "id", "CASCADE", "RESTRICT"),
    ],
    "one_time_token_consumptions": [
        (18, "token_id", "one_time_tokens", "id", "CASCADE", "RESTRICT"),
    ],
    "mfa_challenges": [
        (20, "user_id") + USER_REFERENCE,
    ],
    # The marker rows are removed together with their challenge, authenticator,
    # recovery set or recovery code.
    "mfa_challenge_consumptions": [
        (20, "challenge_id", "mfa_challenges", "id", "CASCADE", "RESTRICT"),
    ],
    "mfa_authenticators": [
        (20, "user_id") + USER_REFERENCE,
    ],
    "mfa_authenticator_activations": [
        (20, "authenticator_id", "mfa_authenticators", "id", "CASCADE", "RESTRICT"),
        (20, "user_id") + USER_REFERENCE,
    ],
    "mfa_authenticator_revocations": [
        (20, "authenticator_id", "mfa_authenticators", "id", "CASCADE", "RESTRICT"),
    ],
    "mfa_totp_steps": [
        (20, "authenticator_id", "mfa_authenticators", "id", "CASCADE", "RESTRICT"),
    ],
    "mfa_recovery_sets": [
        (20, "user_id") + USER_REFERENCE,
    ],
    "mfa_recovery_set_revocations": [
        (20, "set_id", "mfa_recovery_sets", "id", "CASCADE", "RESTRICT"),
    ],
    "mfa_recovery_codes": [
        (20, "set_id", "mfa_recovery_sets", "id", "CASCADE", "RESTRICT"),
        (20, "user_id") + USER_REFERENCE,
    ],
    "mfa_recovery_code_consumptions": [
        (20, "code_id", "mfa_recovery_codes", "id", "CASCADE", "RESTRICT"),
    ],
}


# Foreign key rules as single letters in pg_constraint. NO ACTION (a)
# works like RESTRICT here.
FOREIGN_KEY_RULES = {
    "a": "RESTRICT",
    "r": "RESTRICT",
    "c": "CASCADE",
    "n": "SET NULL",
    "d": "SET DEFAULT",
}


# Tables whose updated_at is kept current by the trigger
# trg_<table>_updated_at, which calls set_updated_at(), and the version
# that creates the trigger.
UPDATED_AT_TABLES = {
    "users": 1,
    "clients": 2,
    "visits": 5,
    "services": 14,
    "trips": 14,
    "expenses": 14,
}

# Tables whose created_by_user_id is kept unchanged by the trigger
# trg_<table>_created_by of migration v014, and its function. Keep these
# consistent with v014_user_tracking.py.
CREATED_BY_TABLES = (
    "clients",
    "services",
    "trips",
    "visits",
    "visit_notes",
    "expenses",
    "visit_trip_legs",
)
CREATED_BY_FUNCTION = "prevent_created_by_change"

# pg_trigger.tgtype of a BEFORE UPDATE FOR EACH ROW trigger:
# 1 (FOR EACH ROW) + 2 (BEFORE) + 16 (UPDATE).
BEFORE_UPDATE_ROW_TRIGGER = 19

# The note history trigger of migration v013 and its function. Keep these
# consistent with v013_visit_note_history.py.
NOTE_HISTORY_TRIGGER = "trg_visit_notes_history"
NOTE_HISTORY_FUNCTION = "save_visit_note_history"
NOTE_HISTORY_SEARCH_PATH = ["search_path=pg_catalog, pg_temp"]


# CHECK constraints by the migration that creates them:
# (table, constraint name): the condition. The conditions are written as
# PostgreSQL stores them (for example IN becomes = ANY), but without the
# type casts and parentheses it adds; see normalize_check_condition().
# Keep these consistent with the migration files.
EXPECTED_CHECKS = {
    1: {
        ("users", "chk_users_role"): "role = ANY (ARRAY['admin', 'worker'])",
    },
    8: {
        ("clients", "chk_clients_distance"): "distance_from_home_km >= 0",
        ("services", "chk_services_rate"): "default_hourly_rate >= 0",
        ("trips", "chk_trips_distance"): "distance_km >= 0",
        ("visits", "chk_visits_distance"): "distance_km >= 0",
        ("visits", "chk_visits_price"): "price >= 0",
        ("visits", "chk_visits_time"): "ended_at >= started_at",
        ("visit_notes", "chk_notes_content"): "TRIM(BOTH FROM content) <> ''",
        ("expenses", "chk_expenses_amount"): "amount > 0",
    },
    10: {
        ("visits", "chk_visits_planned_duration"): "planned_duration_minutes > 0",
        ("visits", "chk_visits_duration"): "duration_minutes > 0",
        ("visits", "chk_visits_priority"): "priority >= 1 AND priority <= 3",
        (
            "visits",
            "chk_visits_status",
        ): "status = ANY (ARRAY['planned', 'completed', 'cancelled'])",
    },
    11: {
        ("visit_trip_legs", "chk_trip_legs_position"): "position > 0",
        ("visit_trip_legs", "chk_trip_legs_distance"): "distance_km >= 0",
    },
    17: {
        (
            "account_auth_state",
            "chk_account_auth_state_generation",
        ): "auth_generation >= 1",
        (
            "password_credentials",
            "chk_password_credentials_verifier",
        ): "char_length(verifier) > 0",
        (
            "password_credentials",
            "chk_password_credentials_format",
        ): "verifier_format = ANY (ARRAY['legacy', 'argon2id'])",
        ("password_credentials", "chk_password_credentials_version"): "version >= 1",
        (
            "external_identities",
            "chk_external_identities_issuer",
        ): "left(issuer, 8) = 'https://'",
        (
            "external_identities",
            "chk_external_identities_subject",
        ): "char_length(subject) > 0",
        (
            "external_identities",
            "chk_external_identities_state",
        ): "state = ANY (ARRAY['linked', 'disabled'])",
        ("external_identities", "chk_external_identities_version"): "version >= 1",
        ("sessions", "chk_sessions_token_digest"): "octet_length(token_digest) = 32",
        ("sessions", "chk_sessions_generation"): "auth_generation >= 1",
        (
            "sessions",
            "chk_sessions_assurance",
        ): "assurance_level = ANY (ARRAY['aal1', 'aal2', 'aal3'])",
        ("sessions", "chk_sessions_expiry"): "expires_at > created_at",
        ("sessions", "chk_sessions_revoked"): "revoked_at >= created_at",
        (
            "one_time_tokens",
            "chk_one_time_tokens_purpose",
        ): "purpose = ANY (ARRAY['activation', 'password-reset'])",
        (
            "one_time_tokens",
            "chk_one_time_tokens_token_digest",
        ): "octet_length(token_digest) = 32",
        ("one_time_tokens", "chk_one_time_tokens_expiry"): "expires_at > issued_at",
        (
            "one_time_tokens",
            "chk_one_time_tokens_consumed",
        ): "consumed_at >= issued_at",
        ("admin_guard", "chk_admin_guard_single_row"): "id = 1",
        ("admin_guard", "chk_admin_guard_version"): "guard_version >= 1",
    },
    18: {
        (
            "password_credentials",
            "chk_password_credentials_argon2id",
        ): "verifier_format <> 'argon2id' OR left(verifier, 10) = '$argon2id$'",
    },
    19: {
        (
            "rate_limit_counters",
            "chk_rate_limit_counters_bucket_id",
        ): "octet_length(bucket_id) = 32",
        ("rate_limit_counters", "chk_rate_limit_counters_count"): "attempt_count >= 1",
        (
            "auth_capacity_slots",
            "chk_auth_capacity_slots_pool",
        ): "pool = ANY (ARRAY['argon2id_standard', 'argon2id_strong'])",
        (
            "auth_capacity_slots",
            "chk_auth_capacity_slots_number",
        ): "slot_number >= 1 AND slot_number <= 32",
        (
            "auth_capacity_slots",
            "chk_auth_capacity_slots_lease_id",
        ): "lease_id IS NULL OR octet_length(lease_id) = 16",
        (
            "auth_capacity_slots",
            "chk_auth_capacity_slots_state",
        ): (
            "(lease_id IS NULL AND leased_at IS NULL AND expires_at IS NULL) "
            "OR (lease_id IS NOT NULL AND leased_at IS NOT NULL "
            "AND expires_at IS NOT NULL AND expires_at > leased_at)"
        ),
    },
    20: {
        (
            "mfa_challenges",
            "chk_mfa_challenges_purpose",
        ): "purpose = ANY (ARRAY['mfa-login', 'recovery-proof'])",
        (
            "mfa_challenges",
            "chk_mfa_challenges_digest",
        ): "octet_length(challenge_digest) = 32",
        ("mfa_challenges", "chk_mfa_challenges_credential_id"): "credential_id >= 1",
        (
            "mfa_challenges",
            "chk_mfa_challenges_credential_version",
        ): "credential_version >= 1",
        ("mfa_challenges", "chk_mfa_challenges_generation"): "auth_generation >= 1",
        ("mfa_challenges", "chk_mfa_challenges_expiry"): "expires_at > issued_at",
        ("mfa_authenticators", "chk_mfa_authenticators_id"): "id >= 1",
        ("mfa_authenticators", "chk_mfa_authenticators_kind"): "kind = 'totp'",
        ("mfa_authenticators", "chk_mfa_authenticators_version"): "version >= 1",
        (
            "mfa_authenticators",
            "chk_mfa_authenticators_aad_version",
        ): "aad_version >= 1",
        (
            "mfa_authenticators",
            "chk_mfa_authenticators_dek_id",
        ): "octet_length(dek_id) = 16",
        (
            "mfa_authenticators",
            "chk_mfa_authenticators_provider_id",
        ): "char_length(provider_id) > 0",
        (
            "mfa_authenticators",
            "chk_mfa_authenticators_kek_id",
        ): "char_length(kek_id) > 0",
        (
            "mfa_authenticators",
            "chk_mfa_authenticators_kek_version",
        ): "kek_version >= 1",
        (
            "mfa_authenticators",
            "chk_mfa_authenticators_wrapped_key",
        ): "octet_length(wrapped_key) >= 1 AND octet_length(wrapped_key) <= 4096",
        (
            "mfa_authenticators",
            "chk_mfa_authenticators_payload",
        ): "octet_length(payload) >= 1",
        (
            "mfa_authenticators",
            "chk_mfa_authenticators_enrollment_expiry",
        ): "enrollment_expires_at > created_at",
        (
            "mfa_authenticator_activations",
            "chk_mfa_authenticator_activations_sequence",
        ): "sequence >= 1",
        ("mfa_totp_steps", "chk_mfa_totp_steps_time_step"): "time_step >= 0",
        ("mfa_recovery_sets", "chk_mfa_recovery_sets_sequence"): "sequence >= 1",
        (
            "mfa_recovery_sets",
            "chk_mfa_recovery_sets_code_count",
        ): "code_count >= 1 AND code_count <= 20",
        (
            "mfa_recovery_codes",
            "chk_mfa_recovery_codes_digest",
        ): "octet_length(code_digest) = 32",
    },
}


def normalize_check_condition(condition):
    # Split off SQL strings and quoted identifiers before normalizing
    # PostgreSQL's formatting. A doubled quote stays inside its token.
    quoted_sql = r"""(\b[eE]'(?:[^'\\]|\\.|'')*'|'(?:[^']|'')*'|"(?:[^"]|"")*")"""
    parts = re.split(quoted_sql, condition)
    normalized = []

    for index, part in enumerate(parts):
        if index % 2 == 0:
            part = part.lower()
            if index == 0:
                part = part.removeprefix("check ")
            part = re.sub(r"::[a-z ]+(\[\])?", "", part)
            for character in ("(", ")", " "):
                part = part.replace(character, "")
        elif re.fullmatch(r'"[a-z_][a-z_0-9]*"', part):
            # PostgreSQL can quote lowercase names such as "position".
            part = part[1:-1]

        normalized.append(part)

    return "".join(normalized)


def check_schema(cursor):
    # CareLog tables belong to the public schema. If the migration account
    # had its own schema first in search_path, the tables would be created
    # there and the application would not find them.
    cursor.execute("SELECT current_schema()")
    schema = cursor.fetchone()[0]

    if schema != "public":
        raise RuntimeError(f"Invalid schema for migrations: {schema}")


def create_migrations_table(cursor):
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INT PRIMARY KEY,
            applied_at TIMESTAMP NOT NULL
                DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')
        )
    """)


def get_applied_versions(cursor):
    cursor.execute("""
        SELECT version FROM schema_migrations
    """)

    results = cursor.fetchall()
    versions = set()

    for result in results:
        version = result[0]
        versions.add(version)

    return versions


def record_migration(cursor, version):
    cursor.execute("""
        INSERT INTO schema_migrations (version)
        VALUES (%s)
    """, (version,))


def table_exists(cursor, table):
    cursor.execute("""
        SELECT 1
        FROM pg_tables
        WHERE schemaname = current_schema()
          AND tablename = %s
    """, (table,))

    return cursor.fetchone() is not None


def validate_table(cursor, table, applied_versions):
    _validate_table_columns(cursor, table, applied_versions)
    _validate_table_primary_key(cursor, table)
    _validate_table_indexes(cursor, table, applied_versions)
    _validate_table_foreign_keys(cursor, table, applied_versions)
    _validate_table_triggers(cursor, table, applied_versions)


def _validate_table_columns(cursor, table, applied_versions):
    # pg_attribute holds the columns and pg_attrdef their default values.
    # attidentity is 'd' for GENERATED BY DEFAULT AS IDENTITY.
    cursor.execute("""
        SELECT a.attname,
               format_type(a.atttypid, a.atttypmod),
               a.attnotnull,
               pg_get_expr(d.adbin, d.adrelid),
               a.attidentity
        FROM pg_attribute AS a
        LEFT JOIN pg_attrdef AS d
          ON d.adrelid = a.attrelid
         AND d.adnum = a.attnum
        WHERE a.attrelid = %s::regclass
          AND a.attnum > 0
          AND NOT a.attisdropped
        ORDER BY a.attnum
    """, (table,))

    columns = []

    for column in cursor.fetchall():
        name, column_type, not_null, default, identity = column

        if not_null:
            nullable = "NO"
        else:
            nullable = "YES"

        columns.append((name, column_type, nullable, default))

        expected_identity = ""

        if name == "id":
            expected_identity = "d"

        if identity != expected_identity:
            raise RuntimeError(f"Invalid column settings: {table}.{name}")

    expected_columns = EXPECTED_COLUMNS[table]

    # Later migrations add columns to the end of the table, in the order
    # of the migrations.
    if table == "visits" and 9 in applied_versions:
        expected_columns = expected_columns + EXPECTED_V009_COLUMNS

    if table == "visit_notes" and 13 in applied_versions:
        expected_columns = expected_columns + EXPECTED_V013_COLUMNS

    if 14 in applied_versions:

        if table in EXPECTED_V014_COLUMNS:
            expected_columns = expected_columns + EXPECTED_V014_COLUMNS[table]

        # Existing columns that v014 makes NOT NULL
        if table in EXPECTED_V014_NOT_NULL_COLUMNS:
            changed_columns = []

            for name, column_type, nullable, default in expected_columns:
                if name in EXPECTED_V014_NOT_NULL_COLUMNS[table]:
                    nullable = "NO"

                changed_columns.append((name, column_type, nullable, default))

            expected_columns = changed_columns

    # Existing columns that v016 makes nullable
    if 16 in applied_versions and table in EXPECTED_V016_NULLABLE_COLUMNS:
        changed_columns = []

        for name, column_type, nullable, default in expected_columns:
            if name in EXPECTED_V016_NULLABLE_COLUMNS[table]:
                nullable = "YES"

            changed_columns.append((name, column_type, nullable, default))

        expected_columns = changed_columns

    # Existing columns that v017 drops
    if 17 in applied_versions and table in EXPECTED_V017_DROPPED_COLUMNS:
        remaining_columns = []

        for column in expected_columns:
            if column[0] not in EXPECTED_V017_DROPPED_COLUMNS[table]:
                remaining_columns.append(column)

        expected_columns = remaining_columns

    # Existing columns that v018 drops
    if 18 in applied_versions and table in EXPECTED_V018_DROPPED_COLUMNS:
        remaining_columns = []

        for column in expected_columns:
            if column[0] not in EXPECTED_V018_DROPPED_COLUMNS[table]:
                remaining_columns.append(column)

        expected_columns = remaining_columns

    if columns != expected_columns:
        raise RuntimeError(f"Invalid columns in table: {table}")


def _validate_table_primary_key(cursor, table):
    # contype 'p' is a primary key. conkey lists its column numbers.
    cursor.execute("""
        SELECT a.attname
        FROM pg_constraint AS c
        JOIN pg_attribute AS a
          ON a.attrelid = c.conrelid
         AND a.attnum = ANY (c.conkey)
        WHERE c.conrelid = %s::regclass
          AND c.contype = 'p'
        ORDER BY a.attnum
    """, (table,))

    primary_key = []

    for row in cursor.fetchall():
        primary_key.append(row[0])

    if primary_key != ["id"]:
        raise RuntimeError(f"Invalid primary key in table: {table}")


def _validate_table_indexes(cursor, table, applied_versions):
    # pg_index holds the indexes. pg_get_indexdef(index, k, true) shows
    # key column number k. CareLog expects only full, valid indexes.
    cursor.execute("""
        SELECT c.relname,
               i.indisunique,
               i.indisvalid,
               i.indpred IS NULL,
               ARRAY(
                   SELECT pg_get_indexdef(i.indexrelid, k, true)
                   FROM generate_series(1, i.indnkeyatts) AS k
                   ORDER BY k
               )
        FROM pg_index AS i
        JOIN pg_class AS c
          ON c.oid = i.indexrelid
        WHERE i.indrelid = %s::regclass
          AND NOT i.indisprimary
        ORDER BY c.relname
    """, (table,))

    indexes = []

    for name, unique, valid, is_full, keys in cursor.fetchall():
        if not valid:
            raise RuntimeError(f"Invalid index in table: {table}.{name}")

        if not is_full:
            raise RuntimeError(f"Unexpected partial index: {table}.{name}")

        indexes.append((name, unique, keys))

    # An index that an applied later migration dropped is not expected.
    dropped_indexes = []

    for version, dropped in EXPECTED_DROPPED_INDEXES.items():
        if version in applied_versions:
            for dropped_table, dropped_name in dropped:
                if dropped_table == table:
                    dropped_indexes.append(dropped_name)

    expected_indexes = []

    for version, name, unique, keys in EXPECTED_INDEXES.get(table, []):
        if version in applied_versions and name not in dropped_indexes:
            expected_indexes.append((name, unique, keys))

    expected_indexes.sort()

    if indexes != expected_indexes:
        raise RuntimeError(f"Invalid indexes in table: {table}")


def _validate_table_foreign_keys(cursor, table, applied_versions):
    # contype 'f' is a foreign key. Every CareLog foreign key has one column.
    cursor.execute("""
        SELECT a.attname,
               n.nspname,
               r.relname,
               ra.attname,
               c.confdeltype,
               c.confupdtype,
               c.convalidated,
               cardinality(c.conkey)
        FROM pg_constraint AS c
        JOIN pg_attribute AS a
          ON a.attrelid = c.conrelid
         AND a.attnum = c.conkey[1]
        JOIN pg_class AS r
          ON r.oid = c.confrelid
        JOIN pg_namespace AS n
          ON n.oid = r.relnamespace
        JOIN pg_attribute AS ra
          ON ra.attrelid = c.confrelid
         AND ra.attnum = c.confkey[1]
        WHERE c.conrelid = %s::regclass
          AND c.contype = 'f'
        ORDER BY a.attname
    """, (table,))

    foreign_key_rows = cursor.fetchall()

    foreign_keys = []

    for row in foreign_key_rows:
        (
            column,
            schema,
            reference_table,
            reference_column,
            delete_rule,
            update_rule,
            validated,
            column_count,
        ) = row

        if schema != "public":
            raise RuntimeError(f"Foreign key references another schema: {table}")

        if not validated or column_count != 1:
            raise RuntimeError(f"Invalid foreign keys in table: {table}")

        foreign_key = (
            column,
            reference_table,
            reference_column,
            FOREIGN_KEY_RULES[delete_rule],
            FOREIGN_KEY_RULES[update_rule],
        )

        foreign_keys.append(foreign_key)

    # Only the foreign keys of applied migrations, sorted by the column
    # name like the query above.
    expected_foreign_keys = []

    for version, column, reference_table, reference_column, delete_rule, update_rule in (
        EXPECTED_FOREIGN_KEYS.get(table, [])
    ):
        if version in applied_versions:
            expected_foreign_keys.append(
                (column, reference_table, reference_column, delete_rule, update_rule)
            )

    expected_foreign_keys.sort()

    if foreign_keys != expected_foreign_keys:
        raise RuntimeError(f"Invalid foreign keys in table: {table}")


def _validate_table_triggers(cursor, table, applied_versions):
    # pg_trigger holds the triggers and pg_proc the function they call.
    # tgenabled is 'O' for an enabled trigger. A disabled trigger would
    # not update updated_at or save the note history.
    cursor.execute("""
        SELECT t.tgname, p.proname, t.tgtype, t.tgenabled
        FROM pg_trigger AS t
        JOIN pg_proc AS p
          ON p.oid = t.tgfoid
        WHERE t.tgrelid = %s::regclass
          AND NOT t.tgisinternal
        ORDER BY t.tgname
    """, (table,))

    triggers = cursor.fetchall()
    expected_triggers = []

    if table in UPDATED_AT_TABLES and UPDATED_AT_TABLES[table] in applied_versions:
        expected_triggers.append(
            (
                f"trg_{table}_updated_at",
                "set_updated_at",
                BEFORE_UPDATE_ROW_TRIGGER,
                "O",
            )
        )

    if table == "visit_notes" and 13 in applied_versions:
        expected_triggers.append(
            (
                NOTE_HISTORY_TRIGGER,
                NOTE_HISTORY_FUNCTION,
                BEFORE_UPDATE_ROW_TRIGGER,
                "O",
            )
        )

    if table in CREATED_BY_TABLES and 14 in applied_versions:
        expected_triggers.append(
            (
                f"trg_{table}_created_by",
                CREATED_BY_FUNCTION,
                BEFORE_UPDATE_ROW_TRIGGER,
                "O",
            )
        )

    # Sorted by the trigger name like the query above
    expected_triggers.sort()

    if triggers != expected_triggers:
        raise RuntimeError(f"Invalid triggers in table: {table}")


def validate_note_history_function(cursor):
    # The history function runs with the rights of its owner (SECURITY
    # DEFINER), so its settings are checked:
    # - the owner is the owner of the history table, not another account
    # - the search path is fixed (proconfig), so the caller cannot change
    #   which tables and functions it finds
    # - only the owner may execute it. proacl NULL means the default
    #   privileges, where PUBLIC may execute every new function.
    cursor.execute("""
        SELECT p.prosecdef,
               p.proconfig,
               p.proowner = r.relowner,
               p.proacl IS NOT NULL,
               EXISTS (
                   SELECT 1
                   FROM aclexplode(p.proacl) AS a
                   WHERE a.grantee <> p.proowner
               )
        FROM pg_proc AS p
        JOIN pg_class AS r
          ON r.oid = 'visit_note_history'::regclass
        WHERE p.pronamespace = current_schema()::regnamespace
          AND p.proname = %s
    """, (NOTE_HISTORY_FUNCTION,))

    rows = cursor.fetchall()

    if len(rows) != 1:
        raise RuntimeError(f"Invalid function: {NOTE_HISTORY_FUNCTION}")

    security_definer, config, owner_matches, has_acl, others_can_execute = rows[0]

    if not security_definer or config != NOTE_HISTORY_SEARCH_PATH:
        raise RuntimeError(f"Invalid function settings: {NOTE_HISTORY_FUNCTION}")

    if not owner_matches:
        raise RuntimeError(f"Invalid function owner: {NOTE_HISTORY_FUNCTION}")

    if not has_acl or others_can_execute:
        raise RuntimeError(f"Invalid function privileges: {NOTE_HISTORY_FUNCTION}")


def validate_created_by_function(cursor):
    # The owner of the function of the created_by triggers (v014) must be
    # the owner of the tables, so no other account can replace it with a
    # function that lets created_by_user_id change.
    cursor.execute("""
        SELECT p.proowner = r.relowner
        FROM pg_proc AS p
        JOIN pg_class AS r
          ON r.oid = 'clients'::regclass
        WHERE p.pronamespace = current_schema()::regnamespace
          AND p.proname = %s
    """, (CREATED_BY_FUNCTION,))

    rows = cursor.fetchall()

    if len(rows) != 1:
        raise RuntimeError(f"Invalid function: {CREATED_BY_FUNCTION}")

    owner_matches = rows[0][0]

    if not owner_matches:
        raise RuntimeError(f"Invalid function owner: {CREATED_BY_FUNCTION}")


def validate_business_constraints(cursor, applied_versions):
    # contype 'c' is a CHECK constraint. convalidated is false for a
    # constraint added with NOT VALID, which does not check old rows.
    cursor.execute("""
        SELECT r.relname, c.conname, c.convalidated, pg_get_constraintdef(c.oid)
        FROM pg_constraint AS c
        JOIN pg_class AS r
          ON r.oid = c.conrelid
        WHERE r.relnamespace = current_schema()::regnamespace
          AND c.contype = 'c'
    """)

    # Every CHECK constraint of an applied migration must exist, and no
    # other CHECK constraints are allowed.
    expected_checks = {}

    for version, checks in EXPECTED_CHECKS.items():
        if version in applied_versions:
            expected_checks.update(checks)

    # A CHECK constraint that an applied later migration dropped is not
    # expected.
    for version, dropped in EXPECTED_DROPPED_CHECKS.items():
        if version in applied_versions:
            for key in dropped:
                expected_checks.pop(key, None)

    found = set()

    for table, name, validated, definition in cursor.fetchall():
        key = (table, name)
        expected_condition = expected_checks.get(key)

        if expected_condition is None:
            raise RuntimeError(f"Unexpected CHECK constraint: {table}.{name}")

        actual = normalize_check_condition(definition)
        expected = normalize_check_condition(expected_condition)

        if not validated or actual != expected:
            raise RuntimeError(
                f"Invalid CHECK constraint: {table}.{name} "
                f"(expected={expected!r}, actual={actual!r})"
            )

        found.add(key)

    missing = sorted(set(expected_checks) - found)

    if missing:
        raise RuntimeError(f"Missing CHECK constraints: {missing}")


def get_migration_tables(table):
    # The table entry of a migration is None, one table name or a tuple of
    # table names. This returns the names as a list.
    if table is None:
        return []

    if isinstance(table, str):
        return [table]

    tables = []

    for name in table:
        tables.append(name)

    return tables


def validate_schema(cursor, applied_versions):
    for version, table, upgrade in MIGRATIONS:
        if version not in applied_versions:
            continue

        for table_name in get_migration_tables(table):
            validate_table(cursor, table_name, applied_versions)

    if 13 in applied_versions:
        validate_note_history_function(cursor)

    if 14 in applied_versions:
        validate_created_by_function(cursor)

    validate_business_constraints(cursor, applied_versions)


def apply_migrations(connection):
    # Runs the pending migrations on an open connection. Both
    # run_postgres_migrations() and the test fixtures use this function,
    # so the migrations always run the same way.
    #
    # The caller owns the connection and closes it. This function owns
    # its cursor and the transactions: every migration, its version
    # record and the schema check are committed together, and a failed
    # migration is rolled back. Migrations committed before it stay.

    # A migration needs its own transaction, for example for LOCK TABLE
    # in v014, so autocommit must be off.
    if connection.autocommit:
        raise RuntimeError("Migrations need a connection with autocommit off")

    # An open transaction of the caller would be committed or rolled back
    # together with the migrations, so it is not allowed. Nothing is
    # changed before these checks.
    if connection.info.transaction_status != pq.TransactionStatus.IDLE:
        raise RuntimeError("Migrations need a connection without an open transaction")

    cursor = None

    try:
        cursor = connection.cursor()
        check_schema(cursor)
        create_migrations_table(cursor)
        applied_versions = get_applied_versions(cursor)

        known_versions = set()

        for version, table, upgrade in MIGRATIONS:
            known_versions.add(version)

        unknown_versions = applied_versions - known_versions

        if unknown_versions:
            raise RuntimeError(
                f"Unknown migration versions: {sorted(unknown_versions)}"
            )

        if applied_versions:
            last_version = max(applied_versions)
            required_versions = set(range(1, last_version + 1))

            if applied_versions != required_versions:
                raise RuntimeError("Migration history contains missing versions")

        # PostgreSQL rolls back a failed migration completely, so a table
        # can exist without its version only if it was created by hand.
        for version, table, upgrade in MIGRATIONS:
            for table_name in get_migration_tables(table):
                if table_exists(cursor, table_name):
                    if version not in applied_versions:
                        raise RuntimeError(
                            f"Table {table_name} exists without migration history"
                        )

                elif version in applied_versions:
                    raise RuntimeError(
                        f"Migration {version} is recorded but table "
                        f"{table_name} is missing"
                    )

        # Check that the existing tables match the recorded history
        # before anything is changed.
        validate_schema(cursor, applied_versions)
        connection.commit()

        for version, table, upgrade in MIGRATIONS:
            if version in applied_versions:
                continue

            # The changes, their check and the version record are saved
            # in one transaction: all of them or none.
            upgrade(cursor)
            record_migration(cursor, version)
            applied_versions.add(version)
            validate_schema(cursor, applied_versions)
            connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        if cursor is not None:
            cursor.close()


def run_postgres_migrations(database=None, *, password):
    if not password:
        raise ValueError("A password for carelog_migrator is required")

    connection = None

    try:
        # A new connection has autocommit off and no open transaction
        connection = get_postgres_connection(
            database=database,
            user="carelog_migrator",
            password=password,
        )

        apply_migrations(connection)

    except Exception as error:
        print(f"Migration error: {error}")
        raise

    finally:
        if connection is not None:
            connection.close()


if __name__ == "__main__":
    raise SystemExit("Run database migrations through: bash install.sh")
