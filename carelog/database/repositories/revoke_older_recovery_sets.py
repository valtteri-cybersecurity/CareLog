from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def revoke_older_recovery_sets(
    cursor: Cursor,
    user_id: int,
    keep_set_id: int
) -> int:

    # Used by the "mfa" database capability.
    # Adds a revocation marker for every recovery set of the user except the
    # new one, so a new set always revokes the earlier sets, and with them
    # all their codes. A marker can never be removed, and a set that is
    # revoked already inserts nothing.
    # Returns the number of sets that this statement revoked.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO mfa_recovery_set_revocations (set_id)
        SELECT s.id
        FROM mfa_recovery_sets AS s
        WHERE s.user_id = %s
          AND s.id <> %s
          AND NOT EXISTS (
              SELECT 1
              FROM mfa_recovery_set_revocations AS r
              WHERE r.set_id = s.id
          )
        ON CONFLICT (set_id) DO NOTHING
        """,
        (user_id, keep_set_id)
    )

    return cursor.rowcount
