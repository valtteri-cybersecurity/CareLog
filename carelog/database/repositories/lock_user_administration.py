from psycopg import Cursor


# The key of the advisory lock of user administration. The value only has to
# stay the same everywhere.
USER_ADMINISTRATION_LOCK_KEY = 4210001


def lock_user_administration(cursor: Cursor) -> None:

    # Lets one change of the user accounts run at a time. The lock is held
    # until the transaction ends. The statements run after it see the changes
    # of the earlier holders, so a check such as "another active admin
    # exists" stays true until the commit.
    cursor.execute(
        "SELECT pg_advisory_xact_lock(%s)",
        (USER_ADMINISTRATION_LOCK_KEY,)
    )
