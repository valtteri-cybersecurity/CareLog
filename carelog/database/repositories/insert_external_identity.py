from datetime import datetime

from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def insert_external_identity(
    cursor: Cursor,
    user_id: int,
    issuer: str,
    subject: str,
    verified_at: datetime
) -> int:

    # Used by the "identity" database capability.
    # The state starts from its default value 'linked'. Only the issuer
    # and the subject identify the person: no email or name is stored.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO external_identities (user_id, issuer, subject, verified_at)
        VALUES (%s, %s, %s, %s)
        RETURNING id
        """,
        (user_id, issuer, subject, verified_at)
    )

    return cursor.fetchone()[0]
