import psycopg
from psycopg import Cursor


class AuthStatementError(Exception):
    # A fixed message with the SQLSTATE code only. The message of a
    # psycopg error can contain a DETAIL line such as "Failing row contains
    # (...)", which would show password verifiers or token digests.

    def __init__(self, sqlstate: str | None):
        super().__init__("Authentication record operation failed")
        self.sqlstate = sqlstate


def execute_auth_statement(cursor: Cursor, query: str, params: tuple) -> None:

    # Runs one statement of an authentication repository. Only the SQLSTATE
    # is kept. The new error is raised outside the except block, so it has
    # no __context__ or __cause__ that could still hold the DETAIL text of
    # the database error, whatever tool inspects the exception chain.
    failed = False
    sqlstate = None

    try:
        cursor.execute(query, params)

    except psycopg.Error as error:
        failed = True
        sqlstate = error.sqlstate

    if failed:
        raise AuthStatementError(sqlstate)
