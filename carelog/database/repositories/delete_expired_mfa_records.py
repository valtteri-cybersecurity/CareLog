from datetime import datetime

from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def delete_expired_mfa_records(
    cursor: Cursor,
    cutoff: datetime,
    batch_size: int
) -> dict:

    # Used by the "mfa_maintenance" database capability.
    # Removes records that ended before the cutoff, at most batch_size rows
    # of each kind: challenges that expired, pending enrollments that expired
    # and were never activated, authenticators that were revoked, and recovery
    # sets that were revoked. The marker rows of a removed row go with it
    # (ON DELETE CASCADE). A record that is still needed is never matched: an
    # active authenticator, an active recovery set and an open challenge have
    # no end time before the cutoff. A removed record can never be used
    # again, and a restored backup is handled by the restore procedure (every
    # account gets a new generation before traffic is opened).
    # Returns the number of removed rows of each kind.
    counts = {}

    execute_auth_statement(
        cursor,
        """
        DELETE FROM mfa_challenges
        WHERE id IN (
            SELECT id
            FROM mfa_challenges
            WHERE expires_at < %s
            ORDER BY id
            LIMIT %s
        )
        """,
        (cutoff, batch_size)
    )
    counts["challenges"] = cursor.rowcount

    execute_auth_statement(
        cursor,
        """
        DELETE FROM mfa_authenticators
        WHERE id IN (
            SELECT a.id
            FROM mfa_authenticators AS a
            WHERE a.enrollment_expires_at < %s
              AND NOT EXISTS (
                  SELECT 1
                  FROM mfa_authenticator_activations AS act
                  WHERE act.authenticator_id = a.id
              )
            ORDER BY a.id
            LIMIT %s
        )
        """,
        (cutoff, batch_size)
    )
    counts["pending_authenticators"] = cursor.rowcount

    execute_auth_statement(
        cursor,
        """
        DELETE FROM mfa_authenticators
        WHERE id IN (
            SELECT a.id
            FROM mfa_authenticators AS a
            JOIN mfa_authenticator_revocations AS r
              ON r.authenticator_id = a.id
            WHERE r.revoked_at < %s
            ORDER BY a.id
            LIMIT %s
        )
        """,
        (cutoff, batch_size)
    )
    counts["revoked_authenticators"] = cursor.rowcount

    execute_auth_statement(
        cursor,
        """
        DELETE FROM mfa_recovery_sets
        WHERE id IN (
            SELECT s.id
            FROM mfa_recovery_sets AS s
            JOIN mfa_recovery_set_revocations AS r
              ON r.set_id = s.id
            WHERE r.revoked_at < %s
            ORDER BY s.id
            LIMIT %s
        )
        """,
        (cutoff, batch_size)
    )
    counts["revoked_recovery_sets"] = cursor.rowcount

    return counts
