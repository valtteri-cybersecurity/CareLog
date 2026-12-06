from datetime import datetime

from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def select_pending_mfa_authenticator_secret(
    cursor: Cursor,
    user_id: int,
    authenticator_id: int,
    now: datetime
) -> dict | None:

    # Used by the "mfa" database capability.
    # Reads the seed ENVELOPE of one PENDING authenticator of the user
    # (the activation checks that the account is active), to check the first code of an enrollment. The authenticator
    # must belong to the user, must not have expired, and must have neither an
    # activation nor a revocation marker. The values are stored values that the
    # caller must open with the key service and the trusted context.
    # Returns None if no such pending authenticator exists.
    execute_auth_statement(
        cursor,
        """
        SELECT a.id, a.version, a.aad_version, a.dek_id, a.provider_id,
               a.kek_id, a.kek_version, a.wrapped_key, a.payload
        FROM mfa_authenticators AS a
        WHERE a.id = %s
          AND a.user_id = %s
          AND a.enrollment_expires_at > %s
          AND NOT EXISTS (
              SELECT 1
              FROM mfa_authenticator_activations AS act
              WHERE act.authenticator_id = a.id
          )
          AND NOT EXISTS (
              SELECT 1
              FROM mfa_authenticator_revocations AS r
              WHERE r.authenticator_id = a.id
          )
        """,
        (authenticator_id, user_id, now)
    )

    row = cursor.fetchone()

    if row is None:
        return None

    return {
        "id": row[0],
        "version": row[1],
        "aad_version": row[2],
        "dek_id": bytes(row[3]),
        "provider_id": row[4],
        "kek_id": row[5],
        "kek_version": row[6],
        "wrapped_key": bytes(row[7]),
        "payload": bytes(row[8]),
    }
