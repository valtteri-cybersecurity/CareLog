from psycopg import Cursor


def count_other_active_admins(cursor: Cursor, user_id: int) -> int:

    # The active admins other than user_id.
    cursor.execute(
        """
        SELECT COUNT(*)
        FROM users
        WHERE role = 'admin'
          AND is_active
          AND id <> %s
        """,
        (user_id,)
    )

    return cursor.fetchone()[0]
