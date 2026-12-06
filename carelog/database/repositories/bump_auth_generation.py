from psycopg import Cursor


def bump_auth_generation(cursor: Cursor, user_id: int) -> int:

    # Used by the user administration of the application account, in the
    # same transaction as the role change or deactivation. Sessions of an
    # older generation stop validating.
    # Appends the next generation to the append-only ledger. An aggregate
    # without GROUP BY always returns one row, so an account without
    # ledger rows gets generation 1. There is no ON CONFLICT: if another
    # transaction appends the same generation at the same time, the
    # unique constraint raises an error and the caller's transaction
    # fails. This is a business repository, so it uses cursor.execute
    # directly; the statement contains no secrets.
    # Returns the new generation.
    cursor.execute(
        """
        INSERT INTO account_auth_state (user_id, auth_generation)
        SELECT %s, COALESCE(MAX(auth_generation), 0) + 1
        FROM account_auth_state
        WHERE user_id = %s
        RETURNING auth_generation
        """,
        (user_id, user_id)
    )

    return cursor.fetchone()[0]
