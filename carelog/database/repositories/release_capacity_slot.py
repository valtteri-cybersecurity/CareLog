from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def release_capacity_slot(cursor: Cursor, pool: str, lease_id: bytes) -> bool:

    # Used by the "rate_limit" database capability.
    # Gives back the slot that holds this lease. A slot whose lease has been
    # taken over by another operation does not match and is not touched, so
    # an operation can only free its own slot.
    # Returns True if a slot was freed.
    execute_auth_statement(
        cursor,
        """
        UPDATE auth_capacity_slots
        SET lease_id = NULL, leased_at = NULL, expires_at = NULL
        WHERE pool = %s
          AND lease_id = %s
        """,
        (pool, lease_id)
    )

    return cursor.rowcount == 1
