from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def select_active_mfa_authenticator_secret(
    cursor: Cursor,
    user_id: int
) -> dict | None:

    # Used by the "mfa" database capability.
    # Reads the seed ENVELOPE (wrapped key and ciphertext, never a plaintext
    # seed) of the active authenticator: the newest activated authenticator
    # without a revocation marker. The account is active, because the
    # challenge was issued for an active account and the session transaction
    # checks it again. The values are
    # stored values that the caller must open with the key service and the
    # trusted context. They are never put into logs.
    # Returns None if the user has no active authenticator.
    execute_auth_statement(
        cursor,
        """
        SELECT a.id, a.version, a.aad_version, a.dek_id, a.provider_id,
               a.kek_id, a.kek_version, a.wrapped_key, a.payload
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

    row = cursor.fetchone()

    if row is None:
        return None

    return _to_dict(row)


def _to_dict(row: tuple) -> dict:
    return {
        "id": row[0],
        "version": row[1],
        "aad_version": row[2],
        "dek_id": bytes(row[3]),
        "provider_id": row[4],
        "kek_id": row[5],
        "kek_version": row[6],
        "wrapped_key": bytes(row[7]),
        "payload": bytes(row[8]),
    }
