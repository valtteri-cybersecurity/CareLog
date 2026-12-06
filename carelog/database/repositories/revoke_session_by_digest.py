from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def revoke_session_by_digest(cursor: Cursor, token_digest: bytes) -> bool:

    # Used by the "auth" database capability.
    # Adds a revocation marker for the session with this digest. The marker
    # is never changed or removed, and the unique constraint on session_id
    # makes a repeated revocation do nothing. Returns True only when this
    # call revoked the session, so an unknown digest, an expired session
    # (it never validates and the cleanup may remove it) and an already
    # revoked session give the same answer.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO session_revocations (session_id)
        SELECT id
        FROM sessions
        WHERE token_digest = %s
          AND expires_at > (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')
        ON CONFLICT (session_id) DO NOTHING
        RETURNING id
        """,
        (token_digest,)
    )

    return cursor.fetchone() is not None
