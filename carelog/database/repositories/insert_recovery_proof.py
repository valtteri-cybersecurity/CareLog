from datetime import datetime

from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def insert_recovery_proof(
    cursor: Cursor,
    user_id: int,
    proof_digest: bytes,
    credential_id: int,
    credential_version: int,
    expected_generation: int,
    issued_at: datetime,
    expires_at: datetime
) -> int | None:

    # Used by the "auth" database capability.
    # ONE statement stores the proof of a used recovery code. The proof is a
    # challenge row with the purpose 'recovery-proof': it is not a session
    # and it authorizes nothing by itself. A later account recovery phase
    # consumes it once (consume_recovery_proof). It is bound to the user, the
    # credential id and version and the current generation of the account,
    # and only its digest is stored.
    # Returns the id of the proof, or None if the account is not active, the
    # credential or the generation is not the expected one, or the digest
    # exists already.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO mfa_challenges (
            user_id, purpose, challenge_digest, credential_id,
            credential_version, auth_generation, issued_at, expires_at
        )
        SELECT %s, 'recovery-proof', %s, %s, %s, g.auth_generation, %s, %s
        FROM (
            SELECT MAX(auth_generation) AS auth_generation
            FROM account_auth_state
            WHERE user_id = %s
        ) AS g
        WHERE g.auth_generation = %s
          AND EXISTS (
              SELECT 1
              FROM users AS u
              WHERE u.id = %s
                AND u.is_active
          )
          AND EXISTS (
              SELECT 1
              FROM password_credentials AS c
              WHERE c.id = %s
                AND c.user_id = %s
                AND c.version = %s
          )
        ON CONFLICT (challenge_digest) DO NOTHING
        RETURNING id
        """,
        (
            user_id,
            proof_digest,
            credential_id,
            credential_version,
            issued_at,
            expires_at,
            user_id,
            expected_generation,
            user_id,
            credential_id,
            user_id,
            credential_version
        )
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return result[0]
