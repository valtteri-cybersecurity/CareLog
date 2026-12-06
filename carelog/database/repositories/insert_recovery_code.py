from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def insert_recovery_code(
    cursor: Cursor,
    set_id: int,
    user_id: int,
    code_digest: bytes
) -> None:

    # Used by the "mfa" database capability.
    # Stores the keyed digest (full HMAC-SHA256) of one recovery code. The
    # code itself is never stored. A digest that exists already is a database
    # error (unique constraint) and the whole transaction is rolled back.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO mfa_recovery_codes (set_id, user_id, code_digest)
        VALUES (%s, %s, %s)
        """,
        (set_id, user_id, code_digest)
    )
