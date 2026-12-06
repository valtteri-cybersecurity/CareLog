from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def insert_recovery_set(
    cursor: Cursor,
    user_id: int,
    code_count: int
) -> tuple[int, int] | None:

    # Used by the "mfa" database capability.
    # ONE statement adds a new recovery code set for the user (a fresh, strong
    # session of an active account has been validated by the service). The
    # set gets the next sequence number of the user. Two concurrent
    # statements compute the same number, so the unique constraint on
    # (user, sequence) lets only one of them insert: a user never gets two
    # sets from a race.
    # Returns (set id, sequence), or None if a concurrent statement was first.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO mfa_recovery_sets (user_id, sequence, code_count)
        SELECT %s, n.next_sequence, %s
        FROM (
            SELECT COALESCE(MAX(s.sequence), 0) + 1 AS next_sequence
            FROM mfa_recovery_sets AS s
            WHERE s.user_id = %s
        ) AS n
        ON CONFLICT DO NOTHING
        RETURNING id, sequence
        """,
        (user_id, code_count, user_id)
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return (result[0], result[1])
