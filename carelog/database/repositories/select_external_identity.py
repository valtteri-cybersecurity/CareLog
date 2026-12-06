from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def select_external_identity(
    cursor: Cursor,
    issuer: str,
    subject: str
) -> dict | None:

    # Used by the "identity" database capability.
    # Returns None if the issuer and subject are not linked to any user.
    execute_auth_statement(
        cursor,
        """
        SELECT id, user_id, state, version, verified_at
        FROM external_identities
        WHERE issuer = %s
          AND subject = %s
        """,
        (issuer, subject)
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return {
        "id": result[0],
        "user_id": result[1],
        "state": result[2],
        "version": result[3],
        "verified_at": result[4],
    }
