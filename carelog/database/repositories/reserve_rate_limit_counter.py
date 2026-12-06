from datetime import datetime

from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def reserve_rate_limit_counter(
    cursor: Cursor,
    bucket_id: bytes,
    expires_at: datetime,
    max_attempts: int
) -> int | None:

    # Used by the "rate_limit" database capability.
    # ONE statement counts one attempt in a bucket, and only if the bucket
    # has fewer than max_attempts attempts. The unique bucket_id makes two
    # concurrent first attempts meet: one of them inserts, the other waits
    # and then counts up the new row after checking the limit again (the
    # condition is checked again on the newest version of the row). So
    # concurrent attempts can never take the count above max_attempts.
    # expires_at is the end of the window and is the same for every attempt
    # of the same bucket.
    # Returns the new count, or None if the limit was already reached.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO rate_limit_counters (bucket_id, attempt_count, expires_at)
        VALUES (%s, 1, %s)
        ON CONFLICT (bucket_id) DO UPDATE
        SET attempt_count = rate_limit_counters.attempt_count + 1
        WHERE rate_limit_counters.attempt_count < %s
        RETURNING attempt_count
        """,
        (bucket_id, expires_at, max_attempts)
    )

    row = cursor.fetchone()

    if row is None:
        return None

    return row[0]
