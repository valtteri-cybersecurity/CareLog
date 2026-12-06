from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def select_session(cursor: Cursor, token_digest: bytes) -> dict | None:

    # Used by the "auth" database capability.
    # The digest is only used to find the row and is not returned. The
    # service decides whether the session is still valid.
    # revoked_at comes from the revocation marker of the session, or is
    # None if the session was not revoked.
    # Returns None if no session has this digest.
    execute_auth_statement(
        cursor,
        """
        SELECT s.id, s.user_id, s.auth_generation, s.assurance_level,
               s.created_at, s.expires_at, r.revoked_at
        FROM sessions AS s
        LEFT JOIN session_revocations AS r
          ON r.session_id = s.id
        WHERE s.token_digest = %s
        """,
        (token_digest,)
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return {
        "id": result[0],
        "user_id": result[1],
        "auth_generation": result[2],
        "assurance_level": result[3],
        "created_at": result[4],
        "expires_at": result[5],
        "revoked_at": result[6],
    }
