from datetime import datetime

from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def insert_mfa_authenticator(
    cursor: Cursor,
    authenticator_id: int,
    user_id: int,
    aad_version: int,
    dek_id: bytes,
    provider_id: str,
    kek_id: str,
    kek_version: int,
    wrapped_key: bytes,
    payload: bytes,
    created_at: datetime,
    enrollment_expires_at: datetime,
    max_pending: int
) -> int | None:

    # Used by the "mfa" database capability.
    # ONE statement stores a PENDING authenticator. It has no activation
    # marker, so it never authenticates anyone and it ends at
    # enrollment_expires_at. The seed exists only as the envelope columns (the
    # wrapped data key and the AES-256-GCM ciphertext). The id is chosen by the
    # service because it is part of the AAD of the envelope. The account may
    # have fewer than max_pending pending enrollments, so the number of stored
    # secrets is bounded. This capability reads no user row: the service
    # starts an enrollment only for the user of a validated session (or of a
    # trusted activation authorization), and the activation checks that the
    # account is active. An id that exists already inserts nothing.
    # Returns the id, or None if a check failed or the id was taken.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO mfa_authenticators (
            id, user_id, kind, aad_version, dek_id, provider_id, kek_id,
            kek_version, wrapped_key, payload, created_at,
            enrollment_expires_at
        )
        SELECT %s, %s, 'totp', %s, %s, %s, %s, %s, %s, %s, %s, %s
        WHERE (
                  SELECT COUNT(*)
                  FROM mfa_authenticators AS p
                  WHERE p.user_id = %s
                    AND p.enrollment_expires_at > %s
                    AND NOT EXISTS (
                        SELECT 1
                        FROM mfa_authenticator_activations AS act
                        WHERE act.authenticator_id = p.id
                    )
                    AND NOT EXISTS (
                        SELECT 1
                        FROM mfa_authenticator_revocations AS r
                        WHERE r.authenticator_id = p.id
                    )
              ) < %s
        ON CONFLICT (id) DO NOTHING
        RETURNING id
        """,
        (
            authenticator_id,
            user_id,
            aad_version,
            dek_id,
            provider_id,
            kek_id,
            kek_version,
            wrapped_key,
            payload,
            created_at,
            enrollment_expires_at,
            user_id,
            created_at,
            max_pending
        )
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return result[0]
