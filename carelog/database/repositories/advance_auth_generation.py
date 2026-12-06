from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def advance_auth_generation(
    cursor: Cursor,
    user_id: int,
    expected_generation: int
) -> int | None:

    # Used by the "auth" database capability.
    # Compare-and-set on an append-only ledger: a new row with the next
    # generation is added only if the current generation (the highest one)
    # still has the expected value. The unique constraint on
    # (user_id, auth_generation) makes the loser of a concurrent race
    # insert nothing. Nothing is ever updated or lowered.
    # Returns the new generation, or None if the expected value was old or
    # another request advanced the generation first.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO account_auth_state (user_id, auth_generation)
        SELECT %s, %s + 1
        WHERE (
            SELECT MAX(auth_generation)
            FROM account_auth_state
            WHERE user_id = %s
        ) = %s
        ON CONFLICT (user_id, auth_generation) DO NOTHING
        RETURNING auth_generation
        """,
        (user_id, expected_generation, user_id, expected_generation)
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return result[0]
