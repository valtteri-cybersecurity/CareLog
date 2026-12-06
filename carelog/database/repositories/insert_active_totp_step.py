from psycopg import Cursor

from carelog.database.repositories.auth_statement import execute_auth_statement


def insert_active_totp_step(
    cursor: Cursor,
    authenticator_id: int,
    authenticator_version: int,
    user_id: int,
    time_step: int,
    lowest_step: int,
    highest_step: int
) -> int | None:

    # Used by the "auth" database capability.
    # ONE statement records an accepted TOTP time step of an ACTIVE
    # authenticator: the authenticator belongs to the user, has the verified
    # version, has an activation marker and no revocation marker, the step is
    # inside the allowed clock window, and the step is HIGHER than every step
    # accepted before (RFC 6238 section 5.2). The unique constraint on
    # (authenticator, step) stops two concurrent requests with the same step:
    # the second one waits for the first and then inserts nothing.
    # Returns the id of the step row, or None if the step was refused.
    execute_auth_statement(
        cursor,
        """
        INSERT INTO mfa_totp_steps (authenticator_id, time_step)
        SELECT a.id, %s
        FROM mfa_authenticators AS a
        WHERE a.id = %s
          AND a.user_id = %s
          AND a.version = %s
          AND EXISTS (
              SELECT 1
              FROM mfa_authenticator_activations AS act
              WHERE act.authenticator_id = a.id
          )
          AND NOT EXISTS (
              SELECT 1
              FROM mfa_authenticator_revocations AS r
              WHERE r.authenticator_id = a.id
          )
          AND %s >= %s
          AND %s <= %s
          AND NOT EXISTS (
              SELECT 1
              FROM mfa_totp_steps AS s
              WHERE s.authenticator_id = a.id
                AND s.time_step >= %s
          )
        ON CONFLICT (authenticator_id, time_step) DO NOTHING
        RETURNING id
        """,
        (
            time_step,
            authenticator_id,
            user_id,
            authenticator_version,
            time_step,
            lowest_step,
            time_step,
            highest_step,
            time_step
        )
    )

    result = cursor.fetchone()

    if result is None:
        return None

    return result[0]
