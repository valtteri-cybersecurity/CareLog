"""Session policy and clock (SEC-17).

The policy is immutable and is chosen by the server. A client can never set
the lifetime or the assurance level of a session. A policy that is weaker than
the system minimums below cannot be created, so an organization specific
policy of a later phase can only tighten it.

The time limits of the roadmap are only PROPOSED ceilings for design review
(12 hours absolute and 30 minutes idle for ordinary sessions, 8 hours and 15
minutes for admin sessions). They are not approved. DEVELOPMENT_POLICY uses the
lower absolute ceiling for every session and is a development profile. The
production policy stays an open decision.

There is no idle timeout in this phase. It needs a record of the last
activity of a session, and the session tables are append-only, so it needs a
schema or storage decision first. A session ends only by its absolute expiry,
by a revocation marker or by a newer generation of the account.

The clock is injected. It is a function without arguments that returns a
timezone aware datetime in UTC.
"""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from datetime import timedelta
from datetime import timezone

# Assurance levels in order of strength, as stored in sessions.
ASSURANCE_AAL1 = "aal1"
ASSURANCE_AAL2 = "aal2"
ASSURANCE_AAL3 = "aal3"
ASSURANCE_LEVELS = (ASSURANCE_AAL1, ASSURANCE_AAL2, ASSURANCE_AAL3)

# System security limits. A policy outside them is refused.
MAX_ABSOLUTE_LIFETIME = timedelta(hours=12)
MIN_ABSOLUTE_LIFETIME = timedelta(minutes=1)
MAX_ACTIVE_SESSIONS_LIMIT = 20
MAX_ISSUE_ATTEMPTS_LIMIT = 5
# A session is issued only after MFA, so at least this assurance.
MINIMUM_ISSUE_ASSURANCE = ASSURANCE_AAL2
# MFA evidence may be valid for at most this long, so a stolen copy of it
# has a short life.
MAX_EVIDENCE_LIFETIME = timedelta(minutes=5)

POLICY_ERROR = "invalid session policy"
CLOCK_ERROR = "invalid clock value"


def get_assurance_rank(level: object) -> int:
    """Return the position of an assurance level, or -1 if it is unknown."""
    index = 0
    for known in ASSURANCE_LEVELS:
        if level == known:
            return index
        index += 1
    return -1


@dataclass(frozen=True, slots=True)
class SessionPolicy:
    """Server side rules of session issuing."""

    absolute_lifetime: timedelta
    max_active_sessions: int
    minimum_issue_assurance: str
    max_issue_attempts: int

    def __post_init__(self) -> None:
        valid = True
        if type(self.absolute_lifetime) is not timedelta:
            valid = False
        elif self.absolute_lifetime > MAX_ABSOLUTE_LIFETIME:
            valid = False
        elif self.absolute_lifetime < MIN_ABSOLUTE_LIFETIME:
            valid = False
        elif type(self.max_active_sessions) is not int:
            valid = False
        elif self.max_active_sessions < 1:
            valid = False
        elif self.max_active_sessions > MAX_ACTIVE_SESSIONS_LIMIT:
            valid = False
        elif type(self.max_issue_attempts) is not int:
            valid = False
        elif self.max_issue_attempts < 1:
            valid = False
        elif self.max_issue_attempts > MAX_ISSUE_ATTEMPTS_LIMIT:
            valid = False
        elif get_assurance_rank(self.minimum_issue_assurance) < get_assurance_rank(
            MINIMUM_ISSUE_ASSURANCE
        ):
            # An unknown level has rank -1 and fails here too.
            valid = False

        # Raise here, outside of any except block.
        if not valid:
            raise ValueError(POLICY_ERROR)


# A bounded development profile. It is not the production policy.
DEVELOPMENT_POLICY = SessionPolicy(
    absolute_lifetime=timedelta(hours=8),
    max_active_sessions=5,
    minimum_issue_assurance=ASSURANCE_AAL2,
    max_issue_attempts=3,
)


def system_clock() -> datetime:
    """Return the current time as an aware datetime in UTC."""
    return datetime.now(timezone.utc)


def read_clock(clock: Callable) -> datetime:
    """Return the time of an injected clock after checking it.

    The value must be an aware datetime with a zero UTC offset. The database
    stores UTC times without a zone, so callers use to_database_time.
    """
    value = clock()
    valid = True
    if type(value) is not datetime:
        valid = False
    elif value.tzinfo is None:
        valid = False
    elif value.utcoffset() != timedelta(0):
        valid = False

    if not valid:
        raise ValueError(CLOCK_ERROR)
    return value


def to_database_time(value: datetime) -> datetime:
    """Return a UTC datetime without zone, as the session tables store it."""
    return value.astimezone(timezone.utc).replace(tzinfo=None)
