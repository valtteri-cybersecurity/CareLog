from datetime import datetime

from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def delete_expired_rate_limit_counters(
    cursor: Cursor,
    cutoff: datetime,
    batch_size: int
) -> int:

    # Used by the "rate_limit_maintenance" database capability.
    # Removes at most batch_size counters whose window ended at or before
    # the cutoff, the oldest first. The size of a batch keeps the load and
    # the lock time of one cleanup call small. The limiter does not depend on
    # this cleanup for its correctness: the window is part of the bucket.
    # Returns the number of removed rows.
    execute_auth_statement(
        cursor,
        """
        DELETE FROM rate_limit_counters
        WHERE id IN (
            SELECT id
            FROM rate_limit_counters
            WHERE expires_at <= %s
            ORDER BY expires_at
            LIMIT %s
        )
        """,
        (cutoff, batch_size)
    )

    return cursor.rowcount
