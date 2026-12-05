from psycopg import Cursor


def deactivate_user_record(cursor: Cursor, user_id: int) -> bool:

    # The row is never deleted, so the records that refer to the user stay.
    # An account that is already inactive is not written again.
    cursor.execute(
        """
        UPDATE users
        SET is_active = FALSE
        WHERE id = %s
          AND is_active
        """,
        (user_id,)
    )

    return cursor.rowcount == 1
