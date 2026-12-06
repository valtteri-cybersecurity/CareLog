from datetime import datetime

from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def acquire_capacity_slot(
    cursor: Cursor,
    pool: str,
    max_slots: int,
    lease_id: bytes,
    now: datetime,
    expires_at: datetime
) -> int | None:

    # Used by the "rate_limit" database capability.
    # ONE statement takes one free slot of the pool. A slot is free when it
    # has no lease or its lease has expired. Only the first max_slots slots
    # of the pool are used. FOR UPDATE SKIP LOCKED makes concurrent
    # statements take different slots: a slot that another statement is
    # taking is skipped, so two statements can never take the same slot.
    # If no slot is free, nothing is changed (capacity is full).
    # A lease that has expired is taken over here. The lease time must be at
    # least as long as the longest time the heavy operation can run, because
    # the database cannot know whether the operation is still running.
    # Returns the slot number, or None if the capacity is full.
    execute_auth_statement(
        cursor,
        """
        UPDATE auth_capacity_slots
        SET lease_id = %s, leased_at = %s, expires_at = %s
        WHERE id = (
            SELECT id
            FROM auth_capacity_slots
            WHERE pool = %s
              AND slot_number <= %s
              AND (lease_id IS NULL OR expires_at <= %s)
            ORDER BY slot_number
            LIMIT 1
            FOR UPDATE SKIP LOCKED
        )
        RETURNING slot_number
        """,
        (lease_id, now, expires_at, pool, max_slots, now)
    )

    row = cursor.fetchone()

    if row is None:
        return None

    return row[0]
