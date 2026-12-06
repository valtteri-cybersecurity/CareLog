from psycopg import sql

from carelog.database.postgres_connection import get_postgres_connection


# The migration account creates and owns the CareLog tables.
MIGRATION_USER = "carelog_migrator"

# Table privileges of the application account. Grant only what the
# repositories need. The user columns of v014 need no new privileges: a
# foreign key to users is checked with the rights of the table owner.
# The users and account_auth_state tables are not listed: they have only
# column privileges, below.
APP_TABLE_PRIVILEGES = {
    "clients": ("SELECT", "INSERT", "UPDATE"),
    "services": ("SELECT", "INSERT", "UPDATE"),
    "trips": ("SELECT", "INSERT", "UPDATE", "DELETE"),
    "visits": ("SELECT", "INSERT", "UPDATE"),
    "visit_notes": ("SELECT", "INSERT", "UPDATE"),
    "expenses": ("SELECT", "INSERT", "UPDATE"),
    "visit_trip_legs": ("SELECT", "INSERT", "DELETE"),
    # The history is written only by the trigger function of v013, which
    # runs with the rights of the migration account. The application may
    # only read it, so it cannot change or remove earlier versions.
    "visit_note_history": ("SELECT",),
}

# The application may read only these columns of users. Password
# verifiers are not in users: they are in password_credentials, which the
# application account cannot access.
APP_USERS_COLUMNS = ("id", "email", "display_name", "role", "is_active")

# Columns the application may give for a new user and change later. It
# cannot write id or the times, and it cannot delete users.
APP_USERS_INSERT_COLUMNS = ("email", "display_name", "role")
APP_USERS_UPDATE_COLUMNS = ("email", "display_name", "role", "is_active")

# All column privileges of the application account on users.
APP_USERS_PRIVILEGES = {
    "SELECT": APP_USERS_COLUMNS,
    "INSERT": APP_USERS_INSERT_COLUMNS,
    "UPDATE": APP_USERS_UPDATE_COLUMNS,
}

# The application account administers users for now, so it appends a new
# generation to account_auth_state in the same transaction as a user
# change. It may read and insert the two columns below. It has no UPDATE
# and no DELETE: a generation can never be lowered or removed. It has no
# access to the other authentication tables.
APP_AUTH_STATE_PRIVILEGES = {
    "SELECT": ("user_id", "auth_generation"),
    "INSERT": ("user_id", "auth_generation"),
}

# Tables where the application account has only column privileges:
# table -> privilege -> columns. Every other column and privilege is
# excessive. Granted by grant_app_permissions() and verified by
# check_app_permissions().
APP_COLUMN_PRIVILEGES = {
    "users": APP_USERS_PRIVILEGES,
    "account_auth_state": APP_AUTH_STATE_PRIVILEGES,
}

# All table privileges in PostgreSQL 16.
TABLE_PRIVILEGES = (
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)

# Privileges that can also be granted for single columns.
COLUMN_PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "REFERENCES")


def grant_app_permissions(cursor, app_user, owner_user):
    # sql.Identifier quotes the account names safely. The privilege and
    # table names are fixed values from this file.
    user = sql.Identifier(app_user)
    owner = sql.Identifier(owner_user)

    # Remove earlier privileges first, so that only the listed ones remain.
    # Revoking a table privilege also revokes its column privileges.
    cursor.execute(
        sql.SQL("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {}").format(user)
    )
    cursor.execute(
        sql.SQL("REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {}").format(user)
    )

    # Default privileges are given automatically to tables and sequences
    # that owner_user creates later. The application gets no default
    # privileges. A REVOKE IN SCHEMA public does not remove a default that
    # was granted for all schemas, so both kinds are removed.
    default_privileges = [
        "ALTER DEFAULT PRIVILEGES FOR ROLE {} IN SCHEMA public "
        "REVOKE ALL ON TABLES FROM {}",
        "ALTER DEFAULT PRIVILEGES FOR ROLE {} IN SCHEMA public "
        "REVOKE ALL ON SEQUENCES FROM {}",
        "ALTER DEFAULT PRIVILEGES FOR ROLE {} REVOKE ALL ON TABLES FROM {}",
        "ALTER DEFAULT PRIVILEGES FOR ROLE {} REVOKE ALL ON SEQUENCES FROM {}",
    ]

    for query in default_privileges:
        cursor.execute(sql.SQL(query).format(owner, user))

    for table, privileges in APP_TABLE_PRIVILEGES.items():
        query = sql.SQL("GRANT " + ", ".join(privileges) + " ON TABLE {} TO {}")
        cursor.execute(query.format(sql.Identifier(table), user))

    # The column names come only from the fixed definitions above.
    for table, privileges in APP_COLUMN_PRIVILEGES.items():
        for privilege, columns in privileges.items():
            query = sql.SQL(
                "GRANT " + privilege + " (" + ", ".join(columns) + ") ON TABLE {} TO {}"
            )
            cursor.execute(query.format(sql.Identifier(table), user))


def check_app_view_permissions(cursor, app_user):
    # The application has no privileges on user-defined views. Include
    # other schemas and use relation IDs so search_path cannot hide a view.
    cursor.execute("""
        SELECT c.oid, n.nspname, c.relname
        FROM pg_class AS c
        JOIN pg_namespace AS n ON n.oid = c.relnamespace
        WHERE c.relkind IN ('v', 'm')
          AND left(n.nspname, 3) <> 'pg_'
          AND n.nspname <> 'information_schema'
        ORDER BY n.nspname, c.relname
    """)

    for view_id, schema, view in cursor.fetchall():
        for privilege in TABLE_PRIVILEGES:
            # PostgreSQL checks effective rights, including PUBLIC and
            # inherited grants. Column-only grants must also be rejected.
            cursor.execute(
                "SELECT has_table_privilege(%s, %s::oid, %s)",
                (app_user, view_id, privilege),
            )
            has_privilege = cursor.fetchone()[0]

            if not has_privilege and privilege in COLUMN_PRIVILEGES:
                cursor.execute(
                    "SELECT has_any_column_privilege(%s, %s::oid, %s)",
                    (app_user, view_id, privilege),
                )
                has_privilege = cursor.fetchone()[0]

            if has_privilege:
                raise RuntimeError(
                    f"Application account has excessive privilege: "
                    f"{privilege} on view {schema}.{view}. Manual review required"
                )


def check_app_table_columns(cursor, app_user, table):
    # Every column of the table must have exactly the privileges listed in
    # APP_COLUMN_PRIVILEGES. The privileges that are not listed (for
    # example UPDATE or REFERENCES) must be missing on every column.
    # has_column_privilege() is also true for a privilege on the whole
    # table, so a table-wide grant is found as well.
    allowed_privileges = APP_COLUMN_PRIVILEGES[table]

    cursor.execute("""
        SELECT a.attname
        FROM pg_attribute AS a
        WHERE a.attrelid = %s::regclass
          AND a.attnum > 0
          AND NOT a.attisdropped
        ORDER BY a.attnum
    """, (table,))

    columns = []

    for row in cursor.fetchall():
        columns.append(row[0])

    for column in columns:
        for privilege in COLUMN_PRIVILEGES:
            allowed_columns = allowed_privileges.get(privilege, ())

            cursor.execute(
                "SELECT has_column_privilege(%s, %s, %s, %s)",
                (app_user, table, column, privilege),
            )
            has_privilege = cursor.fetchone()[0]

            if column in allowed_columns:
                if has_privilege:
                    continue

                if privilege == "SELECT":
                    raise RuntimeError(
                        f"Application account cannot read {table}.{column}"
                    )

                raise RuntimeError(
                    f"Application account is missing privilege: "
                    f"{privilege} on {table}.{column}"
                )

            if not has_privilege:
                continue

            if privilege == "SELECT":
                raise RuntimeError(
                    f"Application account can read {table}.{column}. "
                    "Manual review required"
                )

            raise RuntimeError(
                f"Application account has excessive privilege: "
                f"{privilege} on {table}.{column}. Manual review required"
            )


def check_app_users_columns(cursor, app_user):
    # Every column of users must have exactly the listed privileges.
    check_app_table_columns(cursor, app_user, "users")


def check_app_permissions(cursor, app_user):
    # The application account must be an ordinary login account.
    cursor.execute("""
        SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
        FROM pg_roles
        WHERE rolname = %s
    """, (app_user,))

    result = cursor.fetchone()

    if result is None:
        raise RuntimeError("Application account is missing")

    for value in result:
        if value:
            raise RuntimeError(
                "Application account has excessive role attributes. "
                "Manual review required"
            )

    # A member of another role also gets the privileges of that role.
    cursor.execute("""
        SELECT COUNT(*)
        FROM pg_auth_members AS m
        JOIN pg_roles AS r
          ON r.oid = m.member
        WHERE r.rolname = %s
    """, (app_user,))

    if cursor.fetchone()[0] != 0:
        raise RuntimeError(
            "Application account is a member of another role. "
            "Manual review required"
        )

    # The owner of a table, function, schema or database can always change
    # it. The owner of a trigger function could, for example, replace the
    # function that keeps created_by_user_id unchanged.
    cursor.execute("""
        SELECT
            (SELECT COUNT(*) FROM pg_class WHERE relowner = r.oid),
            (SELECT COUNT(*) FROM pg_proc WHERE proowner = r.oid),
            (SELECT COUNT(*) FROM pg_namespace WHERE nspowner = r.oid),
            (SELECT COUNT(*) FROM pg_database
             WHERE datname = current_database() AND datdba = r.oid)
        FROM pg_roles AS r
        WHERE r.rolname = %s
    """, (app_user,))

    for count in cursor.fetchone():
        if count != 0:
            raise RuntimeError(
                "Application account owns database objects. "
                "Manual review required"
            )

    # CREATE would allow new tables in the schema or new schemas.
    cursor.execute("""
        SELECT has_schema_privilege(%s, 'public', 'CREATE'),
               has_database_privilege(%s, current_database(), 'CREATE')
    """, (app_user, app_user))

    for value in cursor.fetchone():
        if value:
            raise RuntimeError(
                "Application account can create database objects. "
                "Manual review required"
            )

    # Default privileges of any account must not give the application
    # privileges on tables (r) or sequences (S) created later. Grants to
    # PUBLIC (grantee 0) reach every account, so they are checked too.
    # PostgreSQL gives PUBLIC no default privileges on tables or sequences,
    # so such a row is always an added grant. A row with no schema
    # (defaclnamespace 0) applies to all schemas.
    cursor.execute("""
        SELECT a.grantee, r.rolname, d.defaclnamespace, d.defaclobjtype,
               a.privilege_type
        FROM pg_default_acl AS d
        JOIN pg_roles AS r
          ON r.oid = d.defaclrole
        CROSS JOIN LATERAL aclexplode(d.defaclacl) AS a
        WHERE (a.grantee = (SELECT oid FROM pg_roles WHERE rolname = %s)
               OR a.grantee = 0)
          AND d.defaclobjtype IN ('r', 'S')
        ORDER BY a.grantee, r.rolname, d.defaclobjtype, a.privilege_type
    """, (app_user,))

    result = cursor.fetchone()

    if result is not None:
        grantee, owner, schema, object_type, privilege = result

        if grantee == 0:
            receiver = "PUBLIC"
        else:
            receiver = "Application account"

        if object_type == "r":
            objects = "tables"
        else:
            objects = "sequences"

        if schema == 0:
            scope = "in all schemas"
        else:
            scope = "in a schema"

        # The migration account cannot safely remove grants of other
        # accounts or grants to PUBLIC, so an administrator must do it.
        raise RuntimeError(
            f"{receiver} has default privilege {privilege} on new "
            f"{objects} of {owner} {scope}. An administrator must remove it "
            "with ALTER DEFAULT PRIVILEGES. Manual review required"
        )

    # Every table in the schema, including schema_migrations, must have
    # exactly the listed privileges.
    cursor.execute("""
        SELECT tablename
        FROM pg_tables
        WHERE schemaname = 'public'
        ORDER BY tablename
    """)

    tables = []

    for row in cursor.fetchall():
        tables.append(row[0])

    for table in tables:
        expected_privileges = APP_TABLE_PRIVILEGES.get(table, ())

        for privilege in TABLE_PRIVILEGES:
            cursor.execute(
                "SELECT has_table_privilege(%s, %s, %s)",
                (app_user, table, privilege)
            )
            table_privilege = cursor.fetchone()[0]

            # has_any_column_privilege() is also true for a privilege on
            # only one column.
            column_privilege = False

            if privilege in COLUMN_PRIVILEGES:
                cursor.execute(
                    "SELECT has_any_column_privilege(%s, %s, %s)",
                    (app_user, table, privilege)
                )
                column_privilege = cursor.fetchone()[0]

            if privilege in expected_privileges:
                if not table_privilege:
                    raise RuntimeError(
                        f"Application account is missing privilege: "
                        f"{privilege} on {table}"
                    )

            # users and account_auth_state are checked column by column
            # below.
            elif table in APP_COLUMN_PRIVILEGES and privilege == "SELECT":
                if table_privilege:
                    raise RuntimeError(
                        f"Application account can read every {table} column. "
                        "Manual review required"
                    )

            # A privilege on the whole table is excessive also for the
            # privileges that are allowed on some columns.
            elif (
                table in APP_COLUMN_PRIVILEGES
                and privilege in APP_COLUMN_PRIVILEGES[table]
            ):
                if table_privilege:
                    raise RuntimeError(
                        f"Application account has excessive privilege: "
                        f"{privilege} on {table}. Manual review required"
                    )

            elif table_privilege or column_privilege:
                raise RuntimeError(
                    f"Application account has excessive privilege: "
                    f"{privilege} on {table}. Manual review required"
                )

    for table in APP_COLUMN_PRIVILEGES:
        if table in tables:
            check_app_table_columns(cursor, app_user, table)

    check_app_view_permissions(cursor, app_user)

    # Identity columns do not need sequence privileges. Changing a sequence
    # could break the id values of new rows.
    cursor.execute("""
        SELECT sequencename
        FROM pg_sequences
        WHERE schemaname = 'public'
        ORDER BY sequencename
    """)

    sequences = []

    for row in cursor.fetchall():
        sequences.append(row[0])

    for sequence in sequences:
        cursor.execute(
            "SELECT has_sequence_privilege(%s, %s, 'USAGE, SELECT, UPDATE')",
            (app_user, sequence)
        )

        if cursor.fetchone()[0]:
            raise RuntimeError(
                f"Application account has privileges on sequence {sequence}. "
                "Manual review required"
            )


def apply_app_permissions(app_user, database=None, *, password):
    if not password:
        raise ValueError("A password for carelog_migrator is required")

    connection = None
    cursor = None

    try:
        # The migration account owns the tables, so it can grant and
        # revoke their privileges.
        connection = get_postgres_connection(
            database=database,
            user=MIGRATION_USER,
            password=password,
        )

        cursor = connection.cursor()
        grant_app_permissions(cursor, app_user, MIGRATION_USER)
        check_app_permissions(cursor, app_user)
        connection.commit()

    except Exception:
        if connection is not None:
            connection.rollback()

        raise

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


# Runtime capabilities for the authentication accounts (SEC-13, SEC-14). A
# runtime account gets exactly one capability. Each capability lists the
# table privileges: table -> privilege -> columns. SELECT, INSERT and
# UPDATE are granted for the listed columns only, so a column added later
# is not exposed by default. DELETE is a table privilege and is given as
# True.
#
# Since migration 18 the generation ledger (account_auth_state), the session
# revocations and the token consumptions are append-only: no runtime
# account has UPDATE on them, and DELETE only where noted. So a runtime
# account cannot lower a generation, un-revoke a session or un-consume a
# token. The application account carelog_app gets only the column
# privileges of APP_AUTH_STATE_PRIVILEGES on account_auth_state.
ACCOUNT_AUTH_STATE_COLUMNS = (
    "id",
    "user_id",
    "auth_generation",
    "created_at",
)
PASSWORD_CREDENTIALS_COLUMNS = (
    "id",
    "user_id",
    "verifier",
    "verifier_format",
    "version",
    "created_at",
    "changed_at",
)
EXTERNAL_IDENTITIES_COLUMNS = (
    "id",
    "user_id",
    "issuer",
    "subject",
    "state",
    "verified_at",
    "version",
    "created_at",
    "updated_at",
)
SESSIONS_COLUMNS = (
    "id",
    "user_id",
    "token_digest",
    "auth_generation",
    "assurance_level",
    "created_at",
    "expires_at",
)
SESSION_REVOCATIONS_COLUMNS = ("id", "session_id", "revoked_at")
ONE_TIME_TOKENS_COLUMNS = (
    "id",
    "user_id",
    "purpose",
    "token_digest",
    "issued_at",
    "expires_at",
)
ONE_TIME_TOKEN_CONSUMPTIONS_COLUMNS = ("id", "token_id", "consumed_at")
ADMIN_GUARD_COLUMNS = ("id", "guard_version")
RATE_LIMIT_COUNTERS_COLUMNS = (
    "id",
    "bucket_id",
    "attempt_count",
    "expires_at",
    "created_at",
)
AUTH_CAPACITY_SLOTS_COLUMNS = (
    "id",
    "pool",
    "slot_number",
    "lease_id",
    "leased_at",
    "expires_at",
)

MFA_CHALLENGES_COLUMNS = (
    "id",
    "user_id",
    "purpose",
    "challenge_digest",
    "credential_id",
    "credential_version",
    "auth_generation",
    "issued_at",
    "expires_at",
)
MFA_CHALLENGE_CONSUMPTIONS_COLUMNS = ("id", "challenge_id", "consumed_at")
# The columns of an authenticator that hold no secret. The seed envelope
# (the wrapped key and the ciphertext) is read only by the "mfa" capability.
MFA_AUTHENTICATORS_PUBLIC_COLUMNS = (
    "id",
    "user_id",
    "kind",
    "version",
    "created_at",
    "enrollment_expires_at",
)
MFA_AUTHENTICATORS_COLUMNS = (
    "id",
    "user_id",
    "kind",
    "version",
    "aad_version",
    "dek_id",
    "provider_id",
    "kek_id",
    "kek_version",
    "wrapped_key",
    "payload",
    "created_at",
    "enrollment_expires_at",
)
MFA_AUTHENTICATORS_INSERT_COLUMNS = (
    "id",
    "user_id",
    "kind",
    "aad_version",
    "dek_id",
    "provider_id",
    "kek_id",
    "kek_version",
    "wrapped_key",
    "payload",
    "created_at",
    "enrollment_expires_at",
)
MFA_AUTHENTICATOR_ACTIVATIONS_COLUMNS = (
    "id",
    "authenticator_id",
    "user_id",
    "sequence",
    "activated_at",
)
MFA_AUTHENTICATOR_REVOCATIONS_COLUMNS = ("id", "authenticator_id", "revoked_at")
MFA_TOTP_STEPS_COLUMNS = ("id", "authenticator_id", "time_step", "accepted_at")
MFA_RECOVERY_SETS_COLUMNS = ("id", "user_id", "sequence", "code_count", "issued_at")
MFA_RECOVERY_SET_REVOCATIONS_COLUMNS = ("id", "set_id", "revoked_at")
MFA_RECOVERY_CODES_COLUMNS = ("id", "set_id", "user_id", "code_digest")
MFA_RECOVERY_CODE_CONSUMPTIONS_COLUMNS = ("id", "code_id", "consumed_at")

RUNTIME_CAPABILITIES = {
    # Sessions, password credentials and one-time tokens.
    "auth": {
        "users": {
            "SELECT": ("id", "role", "is_active"),
        },
        # Append-only: a new generation is a new row.
        "account_auth_state": {
            "SELECT": ACCOUNT_AUTH_STATE_COLUMNS,
            "INSERT": ("user_id", "auth_generation"),
        },
        "password_credentials": {
            "SELECT": PASSWORD_CREDENTIALS_COLUMNS,
            "INSERT": ("user_id", "verifier", "verifier_format"),
            "UPDATE": ("verifier", "verifier_format", "version", "changed_at"),
            "DELETE": True,
        },
        "sessions": {
            "SELECT": SESSIONS_COLUMNS,
            "INSERT": (
                "user_id",
                "token_digest",
                "auth_generation",
                "assurance_level",
                "expires_at",
            ),
        },
        # A revoked session is a marker row. It cannot be removed.
        "session_revocations": {
            "SELECT": SESSION_REVOCATIONS_COLUMNS,
            "INSERT": ("session_id",),
        },
        "one_time_tokens": {
            "SELECT": ONE_TIME_TOKENS_COLUMNS,
            "INSERT": ("user_id", "purpose", "token_digest", "expires_at"),
        },
        # A consumed token is a marker row. It cannot be removed.
        "one_time_token_consumptions": {
            "SELECT": ONE_TIME_TOKEN_CONSUMPTIONS_COLUMNS,
            "INSERT": ("token_id",),
        },
        "admin_guard": {
            "SELECT": ADMIN_GUARD_COLUMNS,
            "UPDATE": ("guard_version",),
        },
        # The completion of an authentication (SEC-25): a challenge, its
        # consumption, the accepted TOTP steps and the authenticator
        # lifecycle markers. All of them are append-only: INSERT, no UPDATE
        # and no DELETE, so no marker can be undone. This account can read
        # no seed: it has no privilege on the secret columns of an
        # authenticator.
        "mfa_challenges": {
            "SELECT": MFA_CHALLENGES_COLUMNS,
            "INSERT": (
                "user_id",
                "purpose",
                "challenge_digest",
                "credential_id",
                "credential_version",
                "auth_generation",
                "issued_at",
                "expires_at",
            ),
        },
        "mfa_challenge_consumptions": {
            "SELECT": MFA_CHALLENGE_CONSUMPTIONS_COLUMNS,
            "INSERT": ("challenge_id",),
        },
        "mfa_authenticators": {
            "SELECT": MFA_AUTHENTICATORS_PUBLIC_COLUMNS,
        },
        "mfa_authenticator_activations": {
            "SELECT": MFA_AUTHENTICATOR_ACTIVATIONS_COLUMNS,
            "INSERT": ("authenticator_id", "user_id", "sequence"),
        },
        "mfa_authenticator_revocations": {
            "SELECT": MFA_AUTHENTICATOR_REVOCATIONS_COLUMNS,
            "INSERT": ("authenticator_id",),
        },
        "mfa_totp_steps": {
            "SELECT": MFA_TOTP_STEPS_COLUMNS,
            "INSERT": ("authenticator_id", "time_step"),
        },
        # A recovery code is redeemed here. Only digests exist, and they are
        # keyed, so reading them does not give a usable code.
        "mfa_recovery_sets": {
            "SELECT": MFA_RECOVERY_SETS_COLUMNS,
        },
        "mfa_recovery_set_revocations": {
            "SELECT": MFA_RECOVERY_SET_REVOCATIONS_COLUMNS,
        },
        "mfa_recovery_codes": {
            "SELECT": MFA_RECOVERY_CODES_COLUMNS,
        },
        "mfa_recovery_code_consumptions": {
            "SELECT": MFA_RECOVERY_CODE_CONSUMPTIONS_COLUMNS,
            "INSERT": ("code_id",),
        },
    },
    # External (OIDC) identities.
    "identity": {
        "users": {
            "SELECT": ("id", "is_active"),
        },
        # Read only: only the "auth" capability and the user administration
        # of the application account add generations.
        "account_auth_state": {
            "SELECT": ("user_id", "auth_generation"),
        },
        "external_identities": {
            "SELECT": EXTERNAL_IDENTITIES_COLUMNS,
            "INSERT": ("user_id", "issuer", "subject", "state", "verified_at"),
            "UPDATE": ("state", "version", "updated_at"),
            "DELETE": True,
        },
        "admin_guard": {
            "SELECT": ADMIN_GUARD_COLUMNS,
            "UPDATE": ("guard_version",),
        },
    },
    # Removal of expired sessions and one-time tokens. Their revocation and
    # consumption markers have no privileges here: the foreign keys remove
    # them together with their session or token (ON DELETE CASCADE).
    "auth_maintenance": {
        "sessions": {
            "SELECT": ("id", "expires_at"),
            "DELETE": True,
        },
        "one_time_tokens": {
            "SELECT": ("id", "expires_at"),
            "DELETE": True,
        },
    },
    # Distributed rate limiting and the limit of concurrent heavy
    # authentication operations (SEC-19). This account reads and writes only
    # these two tables. It cannot read any account, credential or session
    # data, and the accounts of the other capabilities cannot touch these
    # tables. A counter is created or counted up, never lowered or removed
    # here: its UPDATE is limited to attempt_count and the SQL of the
    # repository only adds one. A capacity slot is a fixed row, so there is
    # no INSERT and no DELETE: a lease is taken and given back with UPDATE.
    "rate_limit": {
        "rate_limit_counters": {
            "SELECT": RATE_LIMIT_COUNTERS_COLUMNS,
            "INSERT": ("bucket_id", "attempt_count", "expires_at"),
            "UPDATE": ("attempt_count",),
        },
        "auth_capacity_slots": {
            "SELECT": AUTH_CAPACITY_SLOTS_COLUMNS,
            "UPDATE": ("lease_id", "leased_at", "expires_at"),
        },
    },
    # Removal of counters of ended windows. It can see only the expiry time.
    "rate_limit_maintenance": {
        "rate_limit_counters": {
            "SELECT": ("id", "expires_at"),
            "DELETE": True,
        },
    },
    # The custody of MFA secrets (SEC-25). This account reads the seed
    # envelope of an authenticator (the application still needs the key
    # service to open it) and enrolls new authenticators and recovery code
    # sets. It cannot consume a challenge, accept a TOTP step, activate or
    # revoke an authenticator or issue a session: it has no INSERT on those
    # tables. A recovery code set is replaced by revoking the older sets
    # with new marker rows. It reads no user row: whether the account is
    # active is decided by the validated session and by the "auth" capability.
    # The business account (carelog_app) has no privilege on any of these
    # tables.
    "mfa": {
        "mfa_authenticators": {
            "SELECT": MFA_AUTHENTICATORS_COLUMNS,
            "INSERT": MFA_AUTHENTICATORS_INSERT_COLUMNS,
        },
        "mfa_authenticator_activations": {
            "SELECT": MFA_AUTHENTICATOR_ACTIVATIONS_COLUMNS,
        },
        "mfa_authenticator_revocations": {
            "SELECT": MFA_AUTHENTICATOR_REVOCATIONS_COLUMNS,
        },
        "mfa_recovery_sets": {
            "SELECT": MFA_RECOVERY_SETS_COLUMNS,
            "INSERT": ("user_id", "sequence", "code_count"),
        },
        "mfa_recovery_set_revocations": {
            "SELECT": MFA_RECOVERY_SET_REVOCATIONS_COLUMNS,
            "INSERT": ("set_id",),
        },
        "mfa_recovery_codes": {
            "INSERT": ("set_id", "user_id", "code_digest"),
        },
    },
    # Removal of ended MFA records (SEC-25). It sees only the columns that
    # decide whether a row has ended. The markers of a removed row go with it
    # (ON DELETE CASCADE). It cannot read a seed or a digest.
    "mfa_maintenance": {
        "mfa_challenges": {
            "SELECT": ("id", "expires_at"),
            "DELETE": True,
        },
        "mfa_authenticators": {
            "SELECT": ("id", "enrollment_expires_at"),
            "DELETE": True,
        },
        "mfa_authenticator_activations": {
            "SELECT": ("authenticator_id",),
        },
        "mfa_authenticator_revocations": {
            "SELECT": ("authenticator_id", "revoked_at"),
        },
        "mfa_recovery_sets": {
            "SELECT": ("id",),
            "DELETE": True,
        },
        "mfa_recovery_set_revocations": {
            "SELECT": ("set_id", "revoked_at"),
        },
    },
}


def get_runtime_privileges(capability):
    if capability not in RUNTIME_CAPABILITIES:
        raise ValueError("Unknown runtime capability")

    return RUNTIME_CAPABILITIES[capability]


def grant_runtime_permissions(cursor, role_user, owner_user, capability):
    privileges_by_table = get_runtime_privileges(capability)

    if role_user == MIGRATION_USER or role_user == owner_user:
        raise ValueError("A runtime account cannot be the migration or owner account")

    # sql.Identifier quotes the account, table and column names safely.
    # The privilege, table and column names come only from the fixed
    # definitions above.
    user = sql.Identifier(role_user)
    owner = sql.Identifier(owner_user)

    # Remove earlier privileges first, so that only the listed ones remain.
    # Revoking a table privilege also revokes its column privileges.
    cursor.execute(
        sql.SQL("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {}").format(user)
    )
    cursor.execute(
        sql.SQL("REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {}").format(user)
    )

    # A runtime account gets no default privileges on future objects of
    # the owner. Both the schema and the global defaults are removed.
    default_privileges = [
        "ALTER DEFAULT PRIVILEGES FOR ROLE {} IN SCHEMA public "
        "REVOKE ALL ON TABLES FROM {}",
        "ALTER DEFAULT PRIVILEGES FOR ROLE {} IN SCHEMA public "
        "REVOKE ALL ON SEQUENCES FROM {}",
        "ALTER DEFAULT PRIVILEGES FOR ROLE {} REVOKE ALL ON TABLES FROM {}",
        "ALTER DEFAULT PRIVILEGES FOR ROLE {} REVOKE ALL ON SEQUENCES FROM {}",
    ]

    for query in default_privileges:
        cursor.execute(sql.SQL(query).format(owner, user))

    for table, privileges in privileges_by_table.items():
        for privilege, columns in privileges.items():
            if privilege == "DELETE":
                query = sql.SQL("GRANT DELETE ON TABLE {} TO {}")
                cursor.execute(query.format(sql.Identifier(table), user))
                continue

            if privilege not in ("SELECT", "INSERT", "UPDATE"):
                raise ValueError("Invalid runtime privilege")

            column_names = []

            for column in columns:
                column_names.append(sql.Identifier(column))

            query = sql.SQL("GRANT " + privilege + " ({}) ON TABLE {} TO {}")
            cursor.execute(
                query.format(
                    sql.SQL(", ").join(column_names),
                    sql.Identifier(table),
                    user,
                )
            )


def check_runtime_role(cursor, role_user):
    # A runtime account must be an ordinary login account.
    cursor.execute("""
        SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
        FROM pg_roles
        WHERE rolname = %s
    """, (role_user,))

    result = cursor.fetchone()

    if result is None:
        raise RuntimeError("Runtime account is missing")

    for value in result:
        if value:
            raise RuntimeError(
                "Runtime account has excessive role attributes. "
                "Manual review required"
            )

    # A member of another role gets the privileges of that role. A role
    # that is a member of the account gives its own privileges to it.
    cursor.execute("""
        SELECT COUNT(*)
        FROM pg_auth_members AS m
        JOIN pg_roles AS r
          ON r.oid = m.member OR r.oid = m.roleid
        WHERE r.rolname = %s
    """, (role_user,))

    if cursor.fetchone()[0] != 0:
        raise RuntimeError(
            "Runtime account has role memberships. Manual review required"
        )

    # The owner of a table, function, schema or database can always change
    # it.
    cursor.execute("""
        SELECT
            (SELECT COUNT(*) FROM pg_class WHERE relowner = r.oid),
            (SELECT COUNT(*) FROM pg_proc WHERE proowner = r.oid),
            (SELECT COUNT(*) FROM pg_namespace WHERE nspowner = r.oid),
            (SELECT COUNT(*) FROM pg_database
             WHERE datname = current_database() AND datdba = r.oid)
        FROM pg_roles AS r
        WHERE r.rolname = %s
    """, (role_user,))

    for count in cursor.fetchone():
        if count != 0:
            raise RuntimeError(
                "Runtime account owns database objects. Manual review required"
            )

    # CREATE would allow new tables in the schema or new schemas.
    cursor.execute("""
        SELECT has_schema_privilege(%s, 'public', 'CREATE'),
               has_database_privilege(%s, current_database(), 'CREATE')
    """, (role_user, role_user))

    for value in cursor.fetchone():
        if value:
            raise RuntimeError(
                "Runtime account can create database objects. "
                "Manual review required"
            )


def check_runtime_default_privileges(cursor, role_user):
    # Default privileges of any account must not give the runtime account
    # (or PUBLIC, grantee 0) privileges on tables (r) or sequences (S)
    # created later.
    cursor.execute("""
        SELECT a.grantee, d.defaclobjtype, a.privilege_type
        FROM pg_default_acl AS d
        CROSS JOIN LATERAL aclexplode(d.defaclacl) AS a
        WHERE (a.grantee = (SELECT oid FROM pg_roles WHERE rolname = %s)
               OR a.grantee = 0)
          AND d.defaclobjtype IN ('r', 'S')
        ORDER BY a.grantee, d.defaclobjtype, a.privilege_type
    """, (role_user,))

    result = cursor.fetchone()

    if result is not None:
        grantee, object_type, privilege = result

        if grantee == 0:
            receiver = "PUBLIC"
        else:
            receiver = "Runtime account"

        if object_type == "r":
            objects = "tables"
        else:
            objects = "sequences"

        raise RuntimeError(
            f"{receiver} has default privilege {privilege} on new {objects}. "
            "An administrator must remove it with ALTER DEFAULT PRIVILEGES. "
            "Manual review required"
        )


def check_runtime_grant_options(cursor, role_user):
    # The runtime account must not be able to pass privileges on. Check the
    # table ACLs and the column ACLs of the public tables.
    cursor.execute("""
        SELECT COUNT(*)
        FROM pg_class AS c
        CROSS JOIN LATERAL aclexplode(c.relacl) AS a
        WHERE c.relnamespace = 'public'::regnamespace
          AND c.relkind IN ('r', 'p')
          AND a.grantee = (SELECT oid FROM pg_roles WHERE rolname = %s)
          AND a.is_grantable
    """, (role_user,))

    table_grant_options = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*)
        FROM pg_attribute AS t
        JOIN pg_class AS c
          ON c.oid = t.attrelid
        CROSS JOIN LATERAL aclexplode(t.attacl) AS a
        WHERE c.relnamespace = 'public'::regnamespace
          AND c.relkind IN ('r', 'p')
          AND NOT t.attisdropped
          AND a.grantee = (SELECT oid FROM pg_roles WHERE rolname = %s)
          AND a.is_grantable
    """, (role_user,))

    column_grant_options = cursor.fetchone()[0]

    if table_grant_options != 0 or column_grant_options != 0:
        raise RuntimeError(
            "Runtime account has grant options. Manual review required"
        )


def check_runtime_view_permissions(cursor, role_user):
    # The runtime account has no privileges on user-defined views. Include
    # other schemas and use relation IDs so search_path cannot hide a view.
    cursor.execute("""
        SELECT c.oid, n.nspname, c.relname
        FROM pg_class AS c
        JOIN pg_namespace AS n ON n.oid = c.relnamespace
        WHERE c.relkind IN ('v', 'm')
          AND left(n.nspname, 3) <> 'pg_'
          AND n.nspname <> 'information_schema'
        ORDER BY n.nspname, c.relname
    """)

    for view_id, schema, view in cursor.fetchall():
        for privilege in TABLE_PRIVILEGES:
            cursor.execute(
                "SELECT has_table_privilege(%s, %s::oid, %s)",
                (role_user, view_id, privilege),
            )
            has_privilege = cursor.fetchone()[0]

            if not has_privilege and privilege in COLUMN_PRIVILEGES:
                cursor.execute(
                    "SELECT has_any_column_privilege(%s, %s::oid, %s)",
                    (role_user, view_id, privilege),
                )
                has_privilege = cursor.fetchone()[0]

            if has_privilege:
                raise RuntimeError(
                    f"Runtime account has excessive privilege: "
                    f"{privilege} on view {schema}.{view}. Manual review required"
                )


def check_runtime_table_columns(cursor, role_user, table, allowed_columns_by_privilege):
    # Every column of the table must have exactly the listed column
    # privileges. has_column_privilege() is also true when the privilege is
    # held for the whole table, so a table-wide grant is found as well.
    cursor.execute("""
        SELECT a.attname
        FROM pg_attribute AS a
        WHERE a.attrelid = %s::regclass
          AND a.attnum > 0
          AND NOT a.attisdropped
        ORDER BY a.attnum
    """, (table,))

    columns = []

    for row in cursor.fetchall():
        columns.append(row[0])

    for column in columns:
        for privilege in COLUMN_PRIVILEGES:
            allowed_columns = allowed_columns_by_privilege.get(privilege, ())

            cursor.execute(
                "SELECT has_column_privilege(%s, %s, %s, %s)",
                (role_user, table, column, privilege),
            )
            has_privilege = cursor.fetchone()[0]

            if column in allowed_columns:
                if not has_privilege:
                    raise RuntimeError(
                        f"Runtime account is missing privilege: "
                        f"{privilege} on {table}.{column}"
                    )

            elif has_privilege:
                raise RuntimeError(
                    f"Runtime account has excessive privilege: "
                    f"{privilege} on {table}.{column}. Manual review required"
                )


def check_runtime_permissions(cursor, role_user, capability):
    privileges_by_table = get_runtime_privileges(capability)

    check_runtime_role(cursor, role_user)
    check_runtime_default_privileges(cursor, role_user)

    cursor.execute("""
        SELECT tablename
        FROM pg_tables
        WHERE schemaname = 'public'
        ORDER BY tablename
    """)

    tables = []

    for row in cursor.fetchall():
        tables.append(row[0])

    for table in privileges_by_table:
        if table not in tables:
            raise RuntimeError(f"Runtime account table is missing: {table}")

    for table in tables:
        allowed = privileges_by_table.get(table, {})

        # Table-level privileges: only DELETE can be given for the whole
        # table. All others, including SELECT, INSERT and UPDATE, are
        # column privileges.
        for privilege in TABLE_PRIVILEGES:
            cursor.execute(
                "SELECT has_table_privilege(%s, %s, %s)",
                (role_user, table, privilege),
            )
            table_privilege = cursor.fetchone()[0]

            if privilege == "DELETE" and allowed.get("DELETE", False):
                if not table_privilege:
                    raise RuntimeError(
                        f"Runtime account is missing privilege: "
                        f"{privilege} on {table}"
                    )

            elif table_privilege:
                raise RuntimeError(
                    f"Runtime account has excessive privilege: "
                    f"{privilege} on {table}. Manual review required"
                )

        check_runtime_table_columns(cursor, role_user, table, allowed)

    check_runtime_view_permissions(cursor, role_user)
    check_runtime_grant_options(cursor, role_user)

    # Identity columns do not need sequence privileges. Changing a sequence
    # could break the id values of new rows.
    cursor.execute("""
        SELECT sequencename
        FROM pg_sequences
        WHERE schemaname = 'public'
        ORDER BY sequencename
    """)

    sequences = []

    for row in cursor.fetchall():
        sequences.append(row[0])

    for sequence in sequences:
        cursor.execute(
            "SELECT has_sequence_privilege(%s, %s, 'USAGE, SELECT, UPDATE')",
            (role_user, sequence),
        )

        if cursor.fetchone()[0]:
            raise RuntimeError(
                f"Runtime account has privileges on sequence {sequence}. "
                "Manual review required"
            )


def apply_runtime_permissions(role_user, capability, database=None, *, password):
    if not password:
        raise ValueError("A password for carelog_migrator is required")

    connection = None
    cursor = None

    try:
        # The migration account owns the tables, so it can grant and
        # revoke their privileges.
        connection = get_postgres_connection(
            database=database,
            user=MIGRATION_USER,
            password=password,
        )

        cursor = connection.cursor()
        grant_runtime_permissions(cursor, role_user, MIGRATION_USER, capability)
        check_runtime_permissions(cursor, role_user, capability)
        connection.commit()

    except Exception:
        if connection is not None:
            connection.rollback()

        raise

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()
