from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def select_active_mfa_authenticator_state(
    cursor: Cursor,
    user_id: int
) -> dict | None:

    # Used by the "auth" database capability.
    # Reads the id and the version of the active authenticator of the user:
    # the newest activated one that has no revocation marker. No secret column
    # is read: this capability has no privilege on the seed envelope.
    # Returns None if the user has no active authenticator.
    execute_auth_statement(
        cursor,
        """
        SELECT a.id, a.version
        FROM mfa_authenticators AS a
        JOIN mfa_authenticator_activations AS act
          ON act.authenticator_id = a.id
        WHERE a.user_id = %s
          AND NOT EXISTS (
              SELECT 1
              FROM mfa_authenticator_revocations AS r
              WHERE r.authenticator_id = a.id
          )
        ORDER BY act.sequence DESC
        LIMIT 1
        """,
        (user_id,)
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return {"id": result[0], "version": result[1]}
