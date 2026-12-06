from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def insert_mfa_authenticator_revocation(
    cursor: Cursor,
    authenticator_id: int,
    user_id: int
) -> int | None:

    # Used by the "auth" database capability.
    # ONE statement revokes an ACTIVATED authenticator of the user by adding
    # a marker row. A revocation can never be undone: no runtime account can
    # update or delete the marker. The unique constraint makes a second
    # revocation insert nothing.
    # Returns the id of the marker, or None if the authenticator does not
    # belong to the user, was never activated or was revoked before.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO mfa_authenticator_revocations (authenticator_id)
        SELECT a.id
        FROM mfa_authenticators AS a
        WHERE a.id = %s
          AND a.user_id = %s
          AND EXISTS (
              SELECT 1
              FROM mfa_authenticator_activations AS act
              WHERE act.authenticator_id = a.id
          )
        ON CONFLICT (authenticator_id) DO NOTHING
        RETURNING id
        """,
        (authenticator_id, user_id)
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return result[0]
