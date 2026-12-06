from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def advance_auth_generation(
    cursor: Cursor,
    user_id: int,
    expected_generation: int
) -> int | None:

    # Used by the "auth" and "identity" database capabilities.
    # Compare-and-set: the generation is raised only if it still has the
    # expected value, so two concurrent changes cannot both succeed.
    # Returns the new generation, or None if the expected value was old.
    execute_auth_statement(
        cursor,
        """
        UPDATE account_auth_state
        SET auth_generation = auth_generation + 1,
            updated_at = (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')
        WHERE user_id = %s
          AND auth_generation = %s
        RETURNING auth_generation
        """,
        (user_id, expected_generation)
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return result[0]
