from datetime import datetime

from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def insert_mfa_activation(
    cursor: Cursor,
    authenticator_id: int,
    user_id: int,
    now: datetime
) -> int | None:

    # Used by the "auth" database capability.
    # ONE statement activates a pending authenticator: it belongs to the user,
    # its enrollment has not expired, it has no activation and no revocation
    # marker, the account is active, and the user has NO OTHER active
    # authenticator (a replaced authenticator must be revoked first, in the
    # same transaction). The new row gets the next sequence number of the
    # user. Two concurrent activations compute the same number, so the unique
    # constraint on (user, sequence) lets only one of them insert.
    # Returns the sequence number, or None if any check failed.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO mfa_authenticator_activations (
            authenticator_id, user_id, sequence
        )
        SELECT a.id, a.user_id, (
            SELECT COALESCE(MAX(x.sequence), 0) + 1
            FROM mfa_authenticator_activations AS x
            WHERE x.user_id = a.user_id
        )
        FROM mfa_authenticators AS a
        WHERE a.id = %s
          AND a.user_id = %s
          AND a.enrollment_expires_at > %s
          AND NOT EXISTS (
              SELECT 1
              FROM mfa_authenticator_activations AS own
              WHERE own.authenticator_id = a.id
          )
          AND NOT EXISTS (
              SELECT 1
              FROM mfa_authenticator_revocations AS own_r
              WHERE own_r.authenticator_id = a.id
          )
          AND NOT EXISTS (
              SELECT 1
              FROM mfa_authenticator_activations AS other
              WHERE other.user_id = a.user_id
                AND NOT EXISTS (
                    SELECT 1
                    FROM mfa_authenticator_revocations AS other_r
                    WHERE other_r.authenticator_id = other.authenticator_id
                )
          )
          AND EXISTS (
              SELECT 1
              FROM users AS u
              WHERE u.id = a.user_id
                AND u.is_active
          )
        ON CONFLICT DO NOTHING
        RETURNING sequence
        """,
        (authenticator_id, user_id, now)
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return result[0]
