from datetime import datetime

from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def consume_recovery_proof(
    cursor: Cursor,
    proof_digest: bytes,
    user_id: int,
    now: datetime,
    max_age_seconds: int
) -> int | None:

    # Used by the "auth" database capability.
    # ONE statement checks a recovery proof and inserts its consumption
    # marker: the digest and the user match, the purpose is 'recovery-proof',
    # the proof is unexpired and younger than max_age_seconds counted from
    # issued_at, the account is active, and the generation of the account is
    # still the one of the proof (a security change invalidates a proof). The
    # unique constraint on the marker makes the proof single-use.
    # Returns the id of the proof, or None if any check failed.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO mfa_challenge_consumptions (challenge_id)
        SELECT c.id
        FROM mfa_challenges AS c
        WHERE c.challenge_digest = %s
          AND c.purpose = 'recovery-proof'
          AND c.user_id = %s
          AND c.issued_at <= %s
          AND c.expires_at > %s
          AND c.issued_at + (%s::integer) * INTERVAL '1 second' > %s
          AND (
              SELECT MAX(a.auth_generation)
              FROM account_auth_state AS a
              WHERE a.user_id = c.user_id
          ) = c.auth_generation
          AND EXISTS (
              SELECT 1
              FROM users AS u
              WHERE u.id = c.user_id
                AND u.is_active
          )
        ON CONFLICT (challenge_id) DO NOTHING
        RETURNING challenge_id
        """,
        (proof_digest, user_id, now, now, max_age_seconds, now)
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return result[0]
