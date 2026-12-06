from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def select_session_state(cursor: Cursor, token_digest: bytes) -> dict | None:

    # Used by the "auth" database capability.
    # ONE statement reads the session, its revocation marker, the active
    # flag of the user and the current generation of the account (the
    # highest one in the ledger), so the service decides on one consistent
    # snapshot. The digest is only used to find the row and is not returned.
    # Returns None if no session has this digest.
    execute_auth_statement(
        cursor,
        """
        SELECT s.id, s.user_id, s.auth_generation, s.assurance_level,
               s.created_at, s.expires_at, r.revoked_at, u.is_active,
               (
                   SELECT MAX(a.auth_generation)
                   FROM account_auth_state AS a
                   WHERE a.user_id = s.user_id
               )
        FROM sessions AS s
        JOIN users AS u
          ON u.id = s.user_id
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
        "user_is_active": result[7],
        "current_generation": result[8],
    }
