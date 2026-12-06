"""Distributed rate limiting on PostgreSQL (SEC-19, migration v019).

The tests run on isolated temporary databases with the real runtime roles
"rate_limit" and "rate_limit_maintenance". The concurrency scenarios are
plain helper functions that take a store object, so the same scenario runs
against the production store (must pass) and against deliberately unsafe
test-local stores (must be detected by the invariant checks).
"""

import dataclasses
import threading
import time
from datetime import datetime
from datetime import timedelta
from datetime import timezone
from functools import partial
from operator import attrgetter
from secrets import token_bytes

import psycopg
import pytest
from psycopg import sql

from carelog.config.errors import DatabaseConnectionError
from carelog.database import postgres_migrate
from carelog.database import postgres_permissions
from carelog.database.postgres_migrations import v019_rate_limiting
from carelog.database.repositories.acquire_capacity_slot import acquire_capacity_slot
from carelog.database.repositories.auth_statement import AuthStatementError
from carelog.database.repositories.insert_account_auth_state import insert_account_auth_state
from carelog.database.repositories.insert_password_credential import insert_password_credential
from carelog.database.repositories.release_capacity_slot import release_capacity_slot
from carelog.database.repositories.reserve_rate_limit_counter import reserve_rate_limit_counter
from carelog.security import authentication_gate as gate
from carelog.security import password_authentication as authentication
from carelog.security import rate_limit_policy as policy
from carelog.security.passwords import DEFAULT_CONFIG
from carelog.security.passwords import hash_password
from carelog.security.postgres_rate_limit_store import COMMIT_UNKNOWN_ERROR
from carelog.security.postgres_rate_limit_store import CONFLICT_ERROR
from carelog.security.postgres_rate_limit_store import MAX_PURGE_BATCH
from carelog.security.postgres_rate_limit_store import PostgresRateLimitMaintenance
from carelog.security.postgres_rate_limit_store import PostgresRateLimitStore
from carelog.security.postgres_rate_limit_store import UNAVAILABLE_ERROR
from carelog.security.rate_limit_source import trusted_source_from_ingress_address
from carelog.security.rate_limiter import CounterReservation
from carelog.security.rate_limiter import DistributedRateLimiter
from carelog.security.rate_limiter import RateLimitPseudonymizer
from carelog.security.rate_limiter import ReservationRequest
from carelog.security.rate_limiter import StoreCommitUnknownError
from carelog.security.rate_limiter import StoreConflictError
from carelog.security.rate_limiter import StoreDecision
from carelog.security.rate_limiter import StoreUnavailableError
from carelog.security.rate_limiter import STORE_ALLOWED
from carelog.security.rate_limiter import STORE_CAPACITY_FULL
from carelog.security.rate_limiter import STORE_LIMITED
from carelog.security.rate_limiter import EVENT_COMMIT_UNKNOWN
from carelog.security.rate_limiter import EVENT_LIMITED_ACCOUNT
from carelog.security.rate_limiter import EVENT_LIMITED_ACCOUNT_SOURCE
from carelog.security.rate_limiter import EVENT_LIMITED_SOURCE
from carelog.security.rate_limiter import EVENT_PROVIDER_ERROR
from carelog.security.rate_limiter import EVENT_LEASE_EXPIRED
from carelog.security.rate_limiter import KIND_ALLOWED
from carelog.security.rate_limiter import KIND_CAPACITY_EXCEEDED
from carelog.security.rate_limiter import KIND_PROVIDER_FAILURE
from carelog.security.rate_limiter import KIND_RATE_LIMITED
from carelog.security.password_authentication import PasswordAuthenticationOutcome
from carelog.security.password_authentication import REASON_UNKNOWN_ACCOUNT
from carelog.security.session_policy import to_database_time
from tests.postgres_helpers import assert_postgres_error
from tests.postgres_helpers import insert_user
from tests.security.test_authentication_gate_unit import AuthenticateSpy
from tests.security.test_rate_limiter_unit import FixedClock
from tests.security.test_rate_limiter_unit import FixedFraction
from tests.security.test_rate_limiter_unit import SleepRecorder
from tests.test_auth_runtime_roles import runtime_roles
from tests.test_postgres_migrate import EXPECTED_VERSIONS
from tests.test_postgres_migrate import build_database_until
from tests.test_postgres_migrate import migration_database
from tests.test_postgres_permissions import app_database
from tests.test_postgres_permissions import get_table_owner

NOW = datetime(2030, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
END_OF_MINUTE = NOW + timedelta(seconds=60)
END_OF_HOUR = NOW + timedelta(seconds=3600)
POOL = policy.POOL_ARGON2ID_STANDARD
STRONG_POOL = policy.POOL_ARGON2ID_STRONG
PSEUDONYM = RateLimitPseudonymizer(key=b"t" * 32)
PASSWORD = "synthetic sec19 passphrase 1"
KNOWN = "rate.known@example.com"
UNKNOWN = "rate.unknown@example.com"
RACE_PAUSE_SECONDS = 0.2
RACE_TIMEOUT_SECONDS = 60
MISSING_ROW_COUNT = 0


# SHARED HELPERS


class RateLimitEnv:
    # Owner cursor (autocommit) plus the factories of the two new roles
    def __init__(self, cursor, database, connect_to_test_postgres, connect_as_rate_limit, connect_as_maintenance):
        self.cursor = cursor
        self.database = database
        self.connect_to_test_postgres = connect_to_test_postgres
        self.connect_as_rate_limit = connect_as_rate_limit
        self.connect_as_maintenance = connect_as_maintenance


@pytest.fixture
def rl_env(migrated_cursor, runtime_roles, connect_to_test_postgres):
    owner, create_role = runtime_roles
    rate_limit_role, connect_as_rate_limit = create_role("rate_limit")
    maintenance_role, connect_as_maintenance = create_role("rate_limit_maintenance")
    database = migrated_cursor.connection.info.dbname
    return RateLimitEnv(
        migrated_cursor,
        database,
        connect_to_test_postgres,
        connect_as_rate_limit,
        connect_as_maintenance,
    )


def make_counter(label, dimension, max_attempts, window_end, window_seconds=3600, window_index=1):
    bucket = PSEUDONYM.bucket_id(policy.PURPOSE_PASSWORD_LOGIN, dimension, window_seconds, window_index, (label,))
    return CounterReservation(
        dimension=dimension,
        bucket_id=bucket,
        max_attempts=max_attempts,
        window_end=window_end,
    )


def make_request(counters, pool=POOL, slots=32, now=NOW, lease_seconds=30, lease_id=None):
    ordered = sorted(counters, key=attrgetter("bucket_id"))
    if lease_id is None:
        lease_id = token_bytes(16)
    return ReservationRequest(
        counters=tuple(ordered),
        pool=pool,
        slots=slots,
        lease_id=lease_id,
        now=now,
        lease_expires_at=now + timedelta(seconds=lease_seconds),
    )


def read_count(cursor, bucket_id):
    cursor.execute("SELECT attempt_count FROM rate_limit_counters WHERE bucket_id = %s", (bucket_id,))
    row = cursor.fetchone()
    if row is None:
        return MISSING_ROW_COUNT
    return row[0]


def read_leases(cursor, pool):
    cursor.execute(
        "SELECT lease_id FROM auth_capacity_slots WHERE pool = %s AND lease_id IS NOT NULL",
        (pool,),
    )
    leases = []
    for row in cursor.fetchall():
        leases.append(bytes(row[0]))
    return leases


def is_allowed(outcome):
    return isinstance(outcome, StoreDecision) and outcome.kind == STORE_ALLOWED


def count_allowed(outcomes):
    allowed = 0
    for outcome in outcomes:
        if is_allowed(outcome):
            allowed += 1
    return allowed


def run_concurrently(store, requests):
    # Each request runs in its own thread. All threads start at the same moment.
    barrier = threading.Barrier(len(requests))
    outcomes = [None] * len(requests)

    def worker(index):
        barrier.wait(timeout=RACE_TIMEOUT_SECONDS)
        try:
            outcomes[index] = store.reserve(requests[index])
        except Exception as error:
            outcomes[index] = error

    threads = []
    for index in range(len(requests)):
        thread = threading.Thread(target=worker, args=(index,))
        threads.append(thread)
        thread.start()

    for thread in threads:
        thread.join(timeout=RACE_TIMEOUT_SECONDS)
        assert not thread.is_alive(), "a reservation thread did not finish"

    return outcomes


def first_line(error):
    # pytest adds the evaluated expression after the first line of a message
    return str(error).split("\n")[0]


def assert_no_errors(outcomes):
    for outcome in outcomes:
        assert isinstance(outcome, StoreDecision), type(outcome).__name__


def check_counter_limits(cursor, requests, outcomes):
    # Invariant: every counter holds exactly the allowed attempts that used
    # it, and never more than its limit. Refused attempts count nothing.
    limits = {}
    for request in requests:
        for counter in request.counters:
            limits[counter.bucket_id] = counter.max_attempts

    for bucket_id, limit in limits.items():
        expected = 0
        for index, request in enumerate(requests):
            if not is_allowed(outcomes[index]):
                continue
            for counter in request.counters:
                if counter.bucket_id == bucket_id:
                    expected += 1

        assert expected <= limit, "allowed attempts exceed the counter limit"
        actual = read_count(cursor, bucket_id)
        assert actual == expected, "counter row does not match the allowed attempts"
        assert actual <= limit


def check_slot_capacity(cursor, pool, slots, requests, outcomes):
    # Invariant: the leases of the allowed attempts are exactly the leases in
    # the database, each on its own slot, and never more than the slots.
    allowed_leases = []
    for index, request in enumerate(requests):
        if is_allowed(outcomes[index]):
            allowed_leases.append(request.lease_id)

    stored = read_leases(cursor, pool)
    assert len(allowed_leases) <= slots, "more leases than slots"
    assert len(set(stored)) == len(stored), "one slot holds two leases"
    assert sorted(allowed_leases) == sorted(stored), "a lease does not match a slot"


def scenario_shared_counter_race(store, cursor, thread_count=16):
    # Every thread counts the same two counters: account limit 5, source limit 9
    account = make_counter("shared-account", policy.DIMENSION_ACCOUNT, 5, END_OF_HOUR)
    source = make_counter("shared-source", policy.DIMENSION_SOURCE, 9, END_OF_HOUR)
    requests = []
    for index in range(thread_count):
        requests.append(make_request([account, source]))

    outcomes = run_concurrently(store, requests)
    assert_no_errors(outcomes)
    check_counter_limits(cursor, requests, outcomes)
    return outcomes


def scenario_multi_dimension_race(store, cursor, thread_count=12):
    # Account limit 3 (three accounts), source limit 5 (two sources), global limit 4
    requests = []
    for index in range(thread_count):
        account = make_counter("account-%d" % (index % 3), policy.DIMENSION_ACCOUNT, 3, END_OF_HOUR)
        source = make_counter("source-%d" % (index % 2), policy.DIMENSION_SOURCE, 5, END_OF_HOUR)
        global_counter = make_counter("all", policy.DIMENSION_GLOBAL, 4, END_OF_HOUR)
        requests.append(make_request([account, source, global_counter]))

    outcomes = run_concurrently(store, requests)
    assert_no_errors(outcomes)
    check_counter_limits(cursor, requests, outcomes)
    assert count_allowed(outcomes) <= 4
    return outcomes


def scenario_capacity_race(store, cursor, slots=3, thread_count=12):
    # Every thread has its own account, so only the capacity limits the race
    requests = []
    for index in range(thread_count):
        account = make_counter("capacity-%d" % index, policy.DIMENSION_ACCOUNT, 100, END_OF_HOUR)
        requests.append(make_request([account], slots=slots))

    outcomes = run_concurrently(store, requests)
    assert_no_errors(outcomes)
    check_counter_limits(cursor, requests, outcomes)
    check_slot_capacity(cursor, POOL, slots, requests, outcomes)
    return outcomes


def scenario_commit_unknown_is_refused(store):
    # Uses the real limiter over the given store. A commit whose result is
    # unknown must never become an allowance.
    limiter = DistributedRateLimiter(
        store=store,
        policy=policy.DEVELOPMENT_PASSWORD_LOGIN_POLICY,
        pseudonymizer=PSEUDONYM,
        clock=FixedClock(NOW),
        sleep=SleepRecorder(),
        random_fraction=FixedFraction(0.5),
    )
    decision = limiter.admit(
        account_key="commit.unknown@example.com",
        source=trusted_source_from_ingress_address("192.0.2.50"),
        pool=POOL,
    )
    assert decision.kind != KIND_ALLOWED, "commit result unknown was allowed"
    assert decision.event_code == EVENT_COMMIT_UNKNOWN


def scenario_outage_is_refused(store):
    limiter = DistributedRateLimiter(
        store=store,
        policy=policy.DEVELOPMENT_PASSWORD_LOGIN_POLICY,
        pseudonymizer=PSEUDONYM,
        clock=FixedClock(NOW),
        sleep=SleepRecorder(),
        random_fraction=FixedFraction(0.5),
    )
    decision = limiter.admit(
        account_key="outage.user@example.com",
        source=trusted_source_from_ingress_address("192.0.2.60"),
        pool=POOL,
    )
    assert decision.kind != KIND_ALLOWED, "provider failure was allowed"
    assert decision.event_code == EVENT_PROVIDER_ERROR


class FaultyCursor:
    # Delegates to a real cursor and fails when a statement contains the marker
    def __init__(self, owner):
        self.owner = owner
        self.cursor = owner.connection.cursor()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, error, traceback):
        self.cursor.close()
        return False

    def execute(self, query, params=()):
        if self.owner.statement_error is not None and self.owner.statement_marker in query:
            raise self.owner.statement_error
        return self.cursor.execute(query, params)

    def fetchone(self):
        return self.cursor.fetchone()

    def fetchall(self):
        return self.cursor.fetchall()

    @property
    def rowcount(self):
        return self.cursor.rowcount


class FaultyConnection:
    # A connection that fails at a chosen statement or at the commit.
    # commit_first=True commits for real and then fails: the lost answer case.
    def __init__(self, connection, statement_marker=None, statement_error=None, commit_error=None, commit_first=False):
        self.connection = connection
        self.statement_marker = statement_marker
        self.statement_error = statement_error
        self.commit_error = commit_error
        self.commit_first = commit_first
        self.closed = False

    def cursor(self):
        return FaultyCursor(self)

    def commit(self):
        if self.commit_error is None:
            self.connection.commit()
            return
        if self.commit_first:
            self.connection.commit()
        raise self.commit_error

    def rollback(self):
        self.connection.rollback()

    def close(self):
        self.closed = True
        self.connection.close()


class ConnectionFactory:
    # Calls the real connect factory and wraps each new connection
    def __init__(self, connect, **faults):
        self.connect = connect
        self.faults = faults
        self.connections = []

    def __call__(self):
        real = self.connect()
        connection = FaultyConnection(real, **self.faults)
        self.connections.append(connection)
        return connection

    def all_closed(self):
        for connection in self.connections:
            if not connection.closed:
                return False
        return True


class CountingConnect:
    # Counts the calls of a connection factory without changing it
    def __init__(self, connect):
        self.connect = connect
        self.calls = 0

    def __call__(self, *args, **kwargs):
        self.calls += 1
        return self.connect(*args, **kwargs)


class CommitUnknownAsAllowed:
    # UNSAFE on purpose: turns a commit whose result is unknown into an allowance
    def __init__(self, store):
        self.store = store

    def reserve(self, request):
        try:
            return self.store.reserve(request)
        except StoreCommitUnknownError:
            return StoreDecision(STORE_ALLOWED)

    def release(self, pool, lease_id):
        self.store.release(pool, lease_id)


class FailureSwallowingStore:
    # UNSAFE on purpose: every provider failure becomes an allowance
    def __init__(self, store):
        self.store = store

    def reserve(self, request):
        try:
            return self.store.reserve(request)
        except Exception:
            return StoreDecision(STORE_ALLOWED)

    def release(self, pool, lease_id):
        self.store.release(pool, lease_id)


class ReadThenWriteStore:
    # UNSAFE on purpose: reads a counter, waits, then writes count + 1 in its own
    # commit. Concurrent attempts read the same value and all pass the check.
    def __init__(self, connect, pause_seconds=RACE_PAUSE_SECONDS):
        self.connect = connect
        self.pause_seconds = pause_seconds

    def reserve(self, request):
        for counter in request.counters:
            connection = self.connect()
            try:
                with connection.cursor() as cursor:
                    cursor.execute(
                        "SELECT attempt_count FROM rate_limit_counters WHERE bucket_id = %s",
                        (counter.bucket_id,),
                    )
                    row = cursor.fetchone()
                    count = MISSING_ROW_COUNT
                    if row is not None:
                        count = row[0]
                    if count >= counter.max_attempts:
                        connection.rollback()
                        return StoreDecision(STORE_LIMITED, dimension=counter.dimension, retry_after_seconds=60)
                    time.sleep(self.pause_seconds)
                    cursor.execute(
                        "INSERT INTO rate_limit_counters (bucket_id, attempt_count, expires_at) "
                        "VALUES (%s, %s, %s) ON CONFLICT (bucket_id) DO UPDATE "
                        "SET attempt_count = EXCLUDED.attempt_count",
                        (counter.bucket_id, count + 1, to_database_time(counter.window_end)),
                    )
                connection.commit()
            finally:
                connection.close()
        return StoreDecision(STORE_ALLOWED)

    def release(self, pool, lease_id):
        return None


class UnsafeSlotStore:
    # UNSAFE on purpose: the free slot is read without a lock, then written by id.
    # Two attempts that read the same free slot both take it.
    def __init__(self, connect, pause_seconds=RACE_PAUSE_SECONDS):
        self.connect = connect
        self.pause_seconds = pause_seconds

    def reserve(self, request):
        connection = self.connect()
        try:
            with connection.cursor() as cursor:
                for counter in request.counters:
                    count = reserve_rate_limit_counter(
                        cursor,
                        counter.bucket_id,
                        to_database_time(counter.window_end),
                        counter.max_attempts,
                    )
                    if count is None:
                        connection.rollback()
                        return StoreDecision(STORE_LIMITED, dimension=counter.dimension, retry_after_seconds=60)

                cursor.execute(
                    "SELECT id FROM auth_capacity_slots "
                    "WHERE pool = %s AND slot_number <= %s "
                    "AND (lease_id IS NULL OR expires_at <= %s) "
                    "ORDER BY slot_number LIMIT 1",
                    (request.pool, request.slots, to_database_time(request.now)),
                )
                row = cursor.fetchone()
                if row is None:
                    connection.rollback()
                    return StoreDecision(STORE_CAPACITY_FULL)

                time.sleep(self.pause_seconds)
                cursor.execute(
                    "UPDATE auth_capacity_slots SET lease_id = %s, leased_at = %s, expires_at = %s "
                    "WHERE id = %s",
                    (
                        request.lease_id,
                        to_database_time(request.now),
                        to_database_time(request.lease_expires_at),
                        row[0],
                    ),
                )
            connection.commit()
            return StoreDecision(STORE_ALLOWED)
        finally:
            connection.close()

    def release(self, pool, lease_id):
        return None


# MIGRATION V019


def read_table_names(cursor):
    cursor.execute(
        "SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename LIKE 'rate_limit%' "
        "OR schemaname = 'public' AND tablename = 'auth_capacity_slots' ORDER BY tablename"
    )
    names = []
    for row in cursor.fetchall():
        names.append(row[0])
    return names


def read_free_slots(cursor):
    cursor.execute(
        "SELECT pool, slot_number FROM auth_capacity_slots WHERE lease_id IS NULL ORDER BY pool, slot_number"
    )
    return cursor.fetchall()


def test_fresh_schema_passes_the_migration_validation(migrated_cursor):
    postgres_migrate.validate_schema(migrated_cursor, EXPECTED_VERSIONS)
    assert postgres_migrate.get_applied_versions(migrated_cursor) == EXPECTED_VERSIONS


def test_both_rate_limit_tables_exist(migrated_cursor):
    tables = read_table_names(migrated_cursor)
    expected = sorted(v019_rate_limiting.RATE_LIMIT_TABLES)
    assert tables == expected


def test_every_pool_has_all_its_slots_free_in_order(migrated_cursor):
    free = read_free_slots(migrated_cursor)

    expected = []
    for pool in v019_rate_limiting.CAPACITY_POOLS:
        for slot_number in range(1, v019_rate_limiting.MAX_CAPACITY_SLOTS + 1):
            expected.append((pool, slot_number))
    actual = []
    for row in free:
        actual.append((row[0], row[1]))
    assert actual == expected


def test_slot_rows_are_fixed_and_counters_start_empty(migrated_cursor):
    migrated_cursor.execute("SELECT COUNT(*) FROM auth_capacity_slots")
    assert migrated_cursor.fetchone()[0] == 2 * v019_rate_limiting.MAX_CAPACITY_SLOTS
    migrated_cursor.execute("SELECT COUNT(*) FROM rate_limit_counters")
    assert migrated_cursor.fetchone()[0] == 0


@pytest.mark.parametrize(
    "statement, values, error_class",
    [
        (
            "INSERT INTO rate_limit_counters (bucket_id, attempt_count, expires_at) VALUES (%s, 1, %s)",
            (b"x" * 31, NOW),
            psycopg.errors.CheckViolation,
        ),
        (
            "INSERT INTO rate_limit_counters (bucket_id, attempt_count, expires_at) VALUES (%s, 0, %s)",
            (b"x" * 32, NOW),
            psycopg.errors.CheckViolation,
        ),
        (
            "INSERT INTO auth_capacity_slots (pool, slot_number) VALUES ('argon2id_standard', 0)",
            (),
            psycopg.errors.CheckViolation,
        ),
        (
            "INSERT INTO auth_capacity_slots (pool, slot_number) VALUES ('argon2id_standard', 33)",
            (),
            psycopg.errors.CheckViolation,
        ),
        (
            "INSERT INTO auth_capacity_slots (pool, slot_number) VALUES ('argon2id_other', 1)",
            (),
            psycopg.errors.CheckViolation,
        ),
        (
            "UPDATE auth_capacity_slots SET lease_id = %s WHERE pool = 'argon2id_standard' AND slot_number = 1",
            (b"l" * 16,),
            psycopg.errors.CheckViolation,
        ),
        (
            "UPDATE auth_capacity_slots SET lease_id = %s, leased_at = %s, expires_at = %s "
            "WHERE pool = 'argon2id_standard' AND slot_number = 1",
            (b"l" * 15, NOW, NOW + timedelta(seconds=30)),
            psycopg.errors.CheckViolation,
        ),
        (
            "UPDATE auth_capacity_slots SET lease_id = %s, leased_at = %s, expires_at = %s "
            "WHERE pool = 'argon2id_standard' AND slot_number = 1",
            (b"l" * 16, NOW, NOW),
            psycopg.errors.CheckViolation,
        ),
        (
            "INSERT INTO rate_limit_counters (bucket_id, attempt_count, expires_at) VALUES (%s, 1, %s)",
            (b"d" * 32, NOW),
            None,
        ),
    ],
)
def test_constraint_violations_are_rejected_and_change_nothing(migrated_cursor, statement, values, error_class):
    # The last case is a valid insert and shows that the test really reaches the table
    before = (read_free_slots(migrated_cursor), read_count_rows(migrated_cursor))

    if error_class is None:
        migrated_cursor.execute(statement, values)
        assert read_count_rows(migrated_cursor) == 1
        return

    assert_postgres_error(migrated_cursor, error_class, statement, values)
    assert (read_free_slots(migrated_cursor), read_count_rows(migrated_cursor)) == before


def read_count_rows(cursor):
    cursor.execute("SELECT COUNT(*) FROM rate_limit_counters")
    return cursor.fetchone()[0]


def test_duplicate_bucket_and_duplicate_slot_are_rejected(migrated_cursor):
    migrated_cursor.execute(
        "INSERT INTO rate_limit_counters (bucket_id, attempt_count, expires_at) VALUES (%s, 1, %s)",
        (b"e" * 32, NOW),
    )
    assert_postgres_error(
        migrated_cursor,
        psycopg.errors.UniqueViolation,
        "INSERT INTO rate_limit_counters (bucket_id, attempt_count, expires_at) VALUES (%s, 1, %s)",
        (b"e" * 32, NOW),
    )
    assert_postgres_error(
        migrated_cursor,
        psycopg.errors.UniqueViolation,
        "INSERT INTO auth_capacity_slots (pool, slot_number) VALUES ('argon2id_standard', 1)",
    )


def test_upgrade_from_v018_keeps_existing_records_and_adds_the_slots(postgres_cursor, migration_database):
    with postgres_cursor.connection.transaction():
        build_database_until(postgres_cursor, 18)

    user_id = insert_user(postgres_cursor, "rate.v019.upgrade@example.com", "worker")
    insert_account_auth_state(postgres_cursor, user_id)
    insert_password_credential(postgres_cursor, user_id, "test-only-hash-v019", "legacy")

    users_before = fetch_all(postgres_cursor, "SELECT id, email, role, is_active FROM users ORDER BY id")
    credentials_before = fetch_all(postgres_cursor, "SELECT user_id, verifier, verifier_format FROM password_credentials")
    generations_before = fetch_all(postgres_cursor, "SELECT user_id, auth_generation FROM account_auth_state")

    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")

    assert postgres_migrate.get_applied_versions(postgres_cursor) == EXPECTED_VERSIONS
    postgres_migrate.validate_schema(postgres_cursor, EXPECTED_VERSIONS)

    assert fetch_all(postgres_cursor, "SELECT id, email, role, is_active FROM users ORDER BY id") == users_before
    assert fetch_all(postgres_cursor, "SELECT user_id, verifier, verifier_format FROM password_credentials") == credentials_before
    assert fetch_all(postgres_cursor, "SELECT user_id, auth_generation FROM account_auth_state") == generations_before
    assert read_count_rows(postgres_cursor) == 0
    assert len(read_free_slots(postgres_cursor)) == 2 * v019_rate_limiting.MAX_CAPACITY_SLOTS

    # A second run changes nothing
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")
    assert len(read_free_slots(postgres_cursor)) == 2 * v019_rate_limiting.MAX_CAPACITY_SLOTS


def test_interrupted_v019_migration_is_rolled_back_completely(postgres_cursor, migration_database, monkeypatch):
    with postgres_cursor.connection.transaction():
        build_database_until(postgres_cursor, 18)
    user_id = insert_user(postgres_cursor, "rate.v019.rollback@example.com", "worker")
    insert_account_auth_state(postgres_cursor, user_id)
    users_before = fetch_all(postgres_cursor, "SELECT id, email, role FROM users ORDER BY id")

    def upgrade_then_fail(cursor):
        v019_rate_limiting.upgrade(cursor)
        raise RuntimeError("Simulated migration failure")

    original_migrations = postgres_migrate.MIGRATIONS
    failing_migrations = []
    for version, table, upgrade in original_migrations:
        if version == 19:
            upgrade = upgrade_then_fail
        failing_migrations.append((version, table, upgrade))
    monkeypatch.setattr(postgres_migrate, "MIGRATIONS", failing_migrations)

    with pytest.raises(RuntimeError) as error:
        postgres_migrate.run_postgres_migrations(migration_database, password="test-only")
    assert str(error.value) == "Simulated migration failure"

    assert postgres_migrate.get_applied_versions(postgres_cursor) == set(range(1, 19))
    for table in v019_rate_limiting.RATE_LIMIT_TABLES:
        postgres_cursor.execute("SELECT to_regclass(%s)", ("public." + table,))
        assert postgres_cursor.fetchone()[0] is None
    assert fetch_all(postgres_cursor, "SELECT id, email, role FROM users ORDER BY id") == users_before

    monkeypatch.setattr(postgres_migrate, "MIGRATIONS", original_migrations)
    postgres_migrate.run_postgres_migrations(migration_database, password="test-only")
    assert postgres_migrate.get_applied_versions(postgres_cursor) == EXPECTED_VERSIONS
    assert len(read_free_slots(postgres_cursor)) == 2 * v019_rate_limiting.MAX_CAPACITY_SLOTS


def fetch_all(cursor, query, values=()):
    cursor.execute(query, values)
    return cursor.fetchall()


# PRIVILEGES


def test_rate_limit_role_can_run_its_statements(rl_env):
    connection = rl_env.connect_as_rate_limit()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        assert reserve_rate_limit_counter(cursor, b"p" * 32, END_OF_MINUTE, 2) == 1
        assert acquire_capacity_slot(cursor, POOL, 4, b"q" * 16, NOW, NOW + timedelta(seconds=30)) == 1
        assert release_capacity_slot(cursor, POOL, b"q" * 16) is True


@pytest.mark.parametrize(
    "statement",
    [
        "SELECT * FROM users",
        "SELECT verifier FROM password_credentials",
        "SELECT token_digest FROM sessions",
        "SELECT token_digest FROM one_time_tokens",
        "SELECT user_id FROM account_auth_state",
        "SELECT id FROM visits",
        "SELECT id FROM trips",
        "SELECT id FROM clients",
        "DELETE FROM rate_limit_counters",
        "INSERT INTO auth_capacity_slots (pool, slot_number) VALUES ('argon2id_standard', 5)",
        "DELETE FROM auth_capacity_slots",
        "UPDATE rate_limit_counters SET bucket_id = bucket_id",
        "UPDATE rate_limit_counters SET expires_at = CURRENT_TIMESTAMP",
        "UPDATE auth_capacity_slots SET pool = 'argon2id_strong'",
        "UPDATE auth_capacity_slots SET slot_number = 9",
    ],
)
def test_rate_limit_role_is_denied_everything_else(rl_env, statement):
    connection = rl_env.connect_as_rate_limit()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        assert_postgres_error(cursor, psycopg.errors.InsufficientPrivilege, statement)


def test_rate_limit_role_reads_only_its_own_tables_and_nothing_else(rl_env):
    connection = rl_env.connect_as_rate_limit()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        cursor.execute("SELECT COUNT(*) FROM rate_limit_counters")
        assert cursor.fetchone()[0] == 0
        cursor.execute("SELECT COUNT(*) FROM auth_capacity_slots")
        assert cursor.fetchone()[0] == 2 * v019_rate_limiting.MAX_CAPACITY_SLOTS


@pytest.mark.parametrize(
    "statement",
    [
        "SELECT bucket_id FROM rate_limit_counters",
        "SELECT * FROM rate_limit_counters",
        "UPDATE rate_limit_counters SET attempt_count = 1",
        "INSERT INTO rate_limit_counters (bucket_id, attempt_count, expires_at) VALUES ('\\x00', 1, CURRENT_TIMESTAMP)",
        "SELECT * FROM auth_capacity_slots",
        "UPDATE auth_capacity_slots SET lease_id = NULL",
        "SELECT * FROM users",
        "SELECT verifier FROM password_credentials",
        "SELECT token_digest FROM sessions",
    ],
)
def test_maintenance_role_is_denied_everything_but_expiry_and_delete(rl_env, statement):
    connection = rl_env.connect_as_maintenance()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        assert_postgres_error(cursor, psycopg.errors.InsufficientPrivilege, statement)


def test_maintenance_role_reads_expiry_and_deletes_counters_only(rl_env):
    connection = rl_env.connect_as_maintenance()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        cursor.execute("SELECT id, expires_at FROM rate_limit_counters")
        assert cursor.fetchall() == []
        cursor.execute("DELETE FROM rate_limit_counters WHERE expires_at < CURRENT_TIMESTAMP")
        assert cursor.rowcount == 0


@pytest.mark.parametrize("capability", ["auth", "identity", "auth_maintenance", "mfa"])
def test_other_runtime_roles_have_no_privilege_on_the_new_tables(runtime_roles, rl_env, capability):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role(capability)
    connection = connect_as_role()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        assert_postgres_error(cursor, psycopg.errors.InsufficientPrivilege, "SELECT * FROM rate_limit_counters")
        assert_postgres_error(cursor, psycopg.errors.InsufficientPrivilege, "SELECT * FROM auth_capacity_slots")
        assert_postgres_error(
            cursor,
            psycopg.errors.InsufficientPrivilege,
            "DELETE FROM rate_limit_counters",
        )


def test_application_account_has_no_privilege_on_the_new_tables(app_database):
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))
    postgres_permissions.check_app_permissions(cursor, app_user)

    cursor.execute(
        "SELECT has_table_privilege(%s, 'rate_limit_counters', 'SELECT'), "
        "has_table_privilege(%s, 'auth_capacity_slots', 'SELECT')",
        (app_user, app_user),
    )
    assert cursor.fetchone() == (False, False)

    connection = connect_as_app()
    connection.autocommit = True
    with connection, connection.cursor() as app_cursor:
        assert_postgres_error(app_cursor, psycopg.errors.InsufficientPrivilege, "SELECT * FROM rate_limit_counters")
        assert_postgres_error(app_cursor, psycopg.errors.InsufficientPrivilege, "SELECT * FROM auth_capacity_slots")


@pytest.mark.parametrize("capability", ["rate_limit", "rate_limit_maintenance"])
def test_runtime_check_passes_for_the_new_capabilities(runtime_roles, migrated_cursor, capability):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role(capability)
    postgres_permissions.check_runtime_permissions(migrated_cursor, role, capability)


def test_grant_removes_excess_privileges_left_on_the_new_tables(migrated_cursor, runtime_roles):
    owner, create_role = runtime_roles
    role, connect_as_role = create_role("rate_limit")
    user = sql.Identifier(role)

    migrated_cursor.execute(sql.SQL("GRANT DELETE ON TABLE rate_limit_counters TO {}").format(user))
    migrated_cursor.execute(sql.SQL("GRANT UPDATE (bucket_id) ON TABLE rate_limit_counters TO {}").format(user))

    with pytest.raises(RuntimeError) as error:
        postgres_permissions.check_runtime_permissions(migrated_cursor, role, "rate_limit")
    assert "excessive privilege" in str(error.value)

    postgres_permissions.grant_runtime_permissions(migrated_cursor, role, owner, "rate_limit")
    postgres_permissions.check_runtime_permissions(migrated_cursor, role, "rate_limit")

    migrated_cursor.execute(
        "SELECT has_table_privilege(%s, 'rate_limit_counters', 'DELETE'), "
        "has_column_privilege(%s, 'rate_limit_counters', 'bucket_id', 'UPDATE')",
        (role, role),
    )
    assert migrated_cursor.fetchone() == (False, False)


# REPOSITORY ATOMICITY


def test_reserve_counts_up_to_the_limit_and_then_changes_nothing(rl_env):
    bucket = b"r" * 32
    connection = rl_env.connect_as_rate_limit()
    connection.autocommit = True
    with connection, connection.cursor() as cursor:
        assert reserve_rate_limit_counter(cursor, bucket, END_OF_MINUTE, 3) == 1
        assert reserve_rate_limit_counter(cursor, bucket, END_OF_MINUTE, 3) == 2
        assert reserve_rate_limit_counter(cursor, bucket, END_OF_MINUTE, 3) == 3
        assert reserve_rate_limit_counter(cursor, bucket, END_OF_MINUTE, 3) is None
        assert reserve_rate_limit_counter(cursor, bucket, END_OF_MINUTE, 3) is None

    assert read_count(rl_env.cursor, bucket) == 3


def test_two_connections_on_one_bucket_cannot_exceed_the_limit(rl_env):
    bucket = b"s" * 32
    first = rl_env.connect_as_rate_limit()
    second = rl_env.connect_as_rate_limit()
    first.autocommit = True
    second.autocommit = True
    try:
        with first.cursor() as first_cursor, second.cursor() as second_cursor:
            assert reserve_rate_limit_counter(first_cursor, bucket, END_OF_MINUTE, 2) == 1
            assert reserve_rate_limit_counter(second_cursor, bucket, END_OF_MINUTE, 2) == 2
            assert reserve_rate_limit_counter(first_cursor, bucket, END_OF_MINUTE, 2) is None
            assert reserve_rate_limit_counter(second_cursor, bucket, END_OF_MINUTE, 2) is None
    finally:
        first.close()
        second.close()

    assert read_count(rl_env.cursor, bucket) == 2


# CONCURRENCY WITH THE PRODUCTION STORE


def make_store(rl_env, **settings):
    return PostgresRateLimitStore(rl_env.connect_as_rate_limit, **settings)


def test_shared_counter_race_allows_exactly_the_limit(rl_env):
    store = make_store(rl_env)
    outcomes = scenario_shared_counter_race(store, rl_env.cursor, thread_count=16)

    assert count_allowed(outcomes) == 5
    assert read_count(rl_env.cursor, make_counter("shared-account", policy.DIMENSION_ACCOUNT, 5, END_OF_HOUR).bucket_id) == 5


def test_shared_counter_race_with_refused_attempts_leaves_no_slot_behind(rl_env):
    store = make_store(rl_env)
    requests = []
    account = make_counter("slot-account", policy.DIMENSION_ACCOUNT, 2, END_OF_HOUR)
    for index in range(8):
        requests.append(make_request([account]))

    outcomes = run_concurrently(store, requests)
    assert_no_errors(outcomes)
    check_counter_limits(rl_env.cursor, requests, outcomes)
    check_slot_capacity(rl_env.cursor, POOL, 32, requests, outcomes)
    assert count_allowed(outcomes) == 2


def test_multi_dimension_race_never_exceeds_any_counter(rl_env):
    store = make_store(rl_env)
    outcomes = scenario_multi_dimension_race(store, rl_env.cursor, thread_count=12)
    assert count_allowed(outcomes) >= 1


def test_capacity_race_allows_exactly_the_slots(rl_env):
    store = make_store(rl_env)
    outcomes = scenario_capacity_race(store, rl_env.cursor, slots=3, thread_count=12)

    assert count_allowed(outcomes) == 3
    capacity_full = 0
    for outcome in outcomes:
        if outcome.kind == STORE_CAPACITY_FULL:
            capacity_full += 1
    assert capacity_full == 9
    assert len(read_leases(rl_env.cursor, POOL)) == 3


def test_slots_are_reusable_after_release(rl_env):
    store = make_store(rl_env)
    outcomes = scenario_capacity_race(store, rl_env.cursor, slots=3, thread_count=12)

    assert count_allowed(outcomes) == 3

    for lease in read_leases(rl_env.cursor, POOL):
        store.release(POOL, lease)
    assert read_leases(rl_env.cursor, POOL) == []

    for index in range(3):
        request = make_request([make_counter("after-release-%d" % index, policy.DIMENSION_ACCOUNT, 100, END_OF_HOUR)], slots=3)
        assert store.reserve(request).kind == STORE_ALLOWED
    fourth = make_request([make_counter("after-release-x", policy.DIMENSION_ACCOUNT, 100, END_OF_HOUR)], slots=3)
    assert store.reserve(fourth).kind == STORE_CAPACITY_FULL


def test_capacity_full_writes_no_counter(rl_env):
    store = make_store(rl_env)
    account = make_counter("no-count-account", policy.DIMENSION_ACCOUNT, 10, END_OF_HOUR)
    holder = make_request([make_counter("holder", policy.DIMENSION_ACCOUNT, 10, END_OF_HOUR)], slots=1)
    assert store.reserve(holder).kind == STORE_ALLOWED

    refused = make_request([account], slots=1)
    assert store.reserve(refused).kind == STORE_CAPACITY_FULL
    assert read_count(rl_env.cursor, account.bucket_id) == 0


def test_limited_counter_takes_no_slot(rl_env):
    store = make_store(rl_env)
    account = make_counter("no-slot-account", policy.DIMENSION_ACCOUNT, 1, END_OF_HOUR)
    assert store.reserve(make_request([account], slots=4)).kind == STORE_ALLOWED

    second = make_request([account], slots=4)
    decision = store.reserve(second)
    assert decision.kind == STORE_LIMITED
    assert decision.dimension == policy.DIMENSION_ACCOUNT
    assert decision.retry_after_seconds == 3600
    assert len(read_leases(rl_env.cursor, POOL)) == 1


def test_unexpired_lease_is_not_taken_over_and_expired_lease_is_(rl_env):
    store = make_store(rl_env)
    first = make_request([make_counter("lease-a", policy.DIMENSION_ACCOUNT, 100, END_OF_HOUR)], slots=1, lease_seconds=30)
    assert store.reserve(first).kind == STORE_ALLOWED

    early = make_request(
        [make_counter("lease-b", policy.DIMENSION_ACCOUNT, 100, END_OF_HOUR)],
        slots=1,
        now=NOW + timedelta(seconds=10),
    )
    assert store.reserve(early).kind == STORE_CAPACITY_FULL

    late = make_request(
        [make_counter("lease-c", policy.DIMENSION_ACCOUNT, 100, END_OF_HOUR)],
        slots=1,
        now=NOW + timedelta(seconds=31),
    )
    assert store.reserve(late).kind == STORE_ALLOWED
    assert read_leases(rl_env.cursor, POOL) == [late.lease_id]


def test_release_of_a_taken_over_lease_frees_nothing(rl_env):
    store = make_store(rl_env)
    old = make_request([make_counter("take-a", policy.DIMENSION_ACCOUNT, 100, END_OF_HOUR)], slots=1, lease_seconds=30)
    assert store.reserve(old).kind == STORE_ALLOWED

    new = make_request(
        [make_counter("take-b", policy.DIMENSION_ACCOUNT, 100, END_OF_HOUR)],
        slots=1,
        now=NOW + timedelta(seconds=31),
    )
    assert store.reserve(new).kind == STORE_ALLOWED

    store.release(POOL, old.lease_id)
    assert read_leases(rl_env.cursor, POOL) == [new.lease_id]


def test_twenty_five_cycles_keep_slot_and_counter_rows_bounded(rl_env):
    store = make_store(rl_env)
    account = make_counter("cycle-account", policy.DIMENSION_ACCOUNT, 1000, END_OF_HOUR)
    source = make_counter("cycle-source", policy.DIMENSION_SOURCE, 1000, END_OF_HOUR)

    for cycle in range(25):
        request = make_request([account, source], slots=2, lease_id=token_bytes(16))
        assert store.reserve(request).kind == STORE_ALLOWED
        store.release(POOL, request.lease_id)

    assert read_leases(rl_env.cursor, POOL) == []
    assert len(read_free_slots(rl_env.cursor)) == 2 * v019_rate_limiting.MAX_CAPACITY_SLOTS
    assert read_count_rows(rl_env.cursor) == 2
    assert read_count(rl_env.cursor, account.bucket_id) == 25


# FAILURE HANDLING


def failing_store(rl_env, **faults):
    factory = ConnectionFactory(rl_env.connect_as_rate_limit, **faults)
    return PostgresRateLimitStore(factory), factory


def assert_clean_error(error, message):
    assert str(error) == message
    assert error.__cause__ is None
    assert error.__context__ is None


def reserve_with_error(store, request=None):
    if request is None:
        request = make_request([make_counter("fault-account", policy.DIMENSION_ACCOUNT, 5, END_OF_HOUR)])
    try:
        store.reserve(request)
    except Exception as error:
        return error
    raise AssertionError("no error was raised")


def test_serialization_failure_in_a_statement_is_a_conflict(rl_env):
    error_value = psycopg.errors.SerializationFailure("synthetic")
    store, factory = failing_store(
        rl_env,
        statement_marker="rate_limit_counters",
        statement_error=error_value,
    )
    error = reserve_with_error(store)

    assert isinstance(error, StoreConflictError)
    assert_clean_error(error, CONFLICT_ERROR)
    assert factory.all_closed()


def test_deadlock_in_a_statement_is_a_conflict(rl_env):
    store, factory = failing_store(
        rl_env,
        statement_marker="auth_capacity_slots",
        statement_error=psycopg.errors.DeadlockDetected("synthetic"),
    )
    error = reserve_with_error(store, make_request([make_counter("dl", policy.DIMENSION_ACCOUNT, 5, END_OF_HOUR)]))
    assert isinstance(error, StoreConflictError)
    assert factory.all_closed()


def test_serialization_failure_at_commit_is_a_conflict(rl_env):
    store, factory = failing_store(rl_env, commit_error=psycopg.errors.SerializationFailure("synthetic"))
    error = reserve_with_error(store)

    assert isinstance(error, StoreConflictError)
    assert factory.all_closed()
    assert read_count(rl_env.cursor, make_counter("fault-account", policy.DIMENSION_ACCOUNT, 5, END_OF_HOUR).bucket_id) == 0


def test_operational_error_at_commit_is_unknown_and_may_have_committed(rl_env):
    account = make_counter("lost-answer", policy.DIMENSION_ACCOUNT, 5, END_OF_HOUR)
    factory = ConnectionFactory(
        rl_env.connect_as_rate_limit,
        commit_error=psycopg.OperationalError("synthetic answer lost"),
        commit_first=True,
    )
    store = PostgresRateLimitStore(factory)

    error = reserve_with_error(store, make_request([account]))

    assert isinstance(error, StoreCommitUnknownError)
    assert_clean_error(error, COMMIT_UNKNOWN_ERROR)
    assert factory.all_closed()
    # The commit really happened, so the counter shows the attempt
    assert read_count(rl_env.cursor, account.bucket_id) == 1


def test_operational_error_before_commit_is_unavailable_and_writes_nothing(rl_env):
    account = make_counter("before-commit", policy.DIMENSION_ACCOUNT, 5, END_OF_HOUR)
    store, factory = failing_store(
        rl_env,
        statement_marker="auth_capacity_slots",
        statement_error=psycopg.OperationalError("synthetic connection drop"),
    )

    error = reserve_with_error(store, make_request([account]))

    assert isinstance(error, StoreUnavailableError)
    assert_clean_error(error, UNAVAILABLE_ERROR)
    assert factory.all_closed()
    assert read_count(rl_env.cursor, account.bucket_id) == 0


@pytest.mark.parametrize(
    "failure",
    [
        DatabaseConnectionError("synthetic connection failure"),
        OSError("synthetic network failure"),
    ],
)
def test_connect_failure_is_unavailable(rl_env, failure):
    def connect():
        raise failure

    store = PostgresRateLimitStore(connect)
    error = reserve_with_error(store)

    assert isinstance(error, StoreUnavailableError)
    assert_clean_error(error, UNAVAILABLE_ERROR)


def test_lock_held_by_another_transaction_is_unavailable_and_allows_nothing(rl_env):
    account = make_counter("locked-account", policy.DIMENSION_ACCOUNT, 5, END_OF_HOUR)
    store = make_store(rl_env)
    assert store.reserve(make_request([account], slots=32)).kind == STORE_ALLOWED

    holder = rl_env.connect_to_test_postgres(database=rl_env.database, autocommit=False)
    try:
        with holder.cursor() as holder_cursor:
            holder_cursor.execute(
                "SELECT attempt_count FROM rate_limit_counters WHERE bucket_id = %s FOR UPDATE",
                (account.bucket_id,),
            )
            fast_store = make_store(rl_env, lock_timeout_ms=100)
            error = reserve_with_error(fast_store, make_request([account], slots=32))
            holder.rollback()
    finally:
        holder.close()

    assert isinstance(error, StoreUnavailableError)
    assert read_count(rl_env.cursor, account.bucket_id) == 1
    assert len(read_leases(rl_env.cursor, POOL)) == 1


@pytest.mark.parametrize(
    "value",
    [
        {"lock_timeout_ms": 0},
        {"lock_timeout_ms": 30001},
        {"lock_timeout_ms": True},
        {"lock_timeout_ms": "100"},
        {"statement_timeout_ms": 0},
        {"statement_timeout_ms": 1.5},
    ],
)
def test_store_settings_are_validated(rl_env, value):
    with pytest.raises(ValueError) as error:
        PostgresRateLimitStore(rl_env.connect_as_rate_limit, **value)
    assert str(error.value) == "invalid rate limit store settings"


def test_store_rejects_a_missing_connect_factory():
    with pytest.raises(ValueError):
        PostgresRateLimitStore("not callable")


def test_store_rejects_a_request_of_another_type(rl_env):
    store = make_store(rl_env)
    with pytest.raises(TypeError):
        store.reserve("not a request")


# MAINTENANCE


def insert_counter(cursor, label, expires_at, attempt_count=1):
    bucket = PSEUDONYM.bucket_id(policy.PURPOSE_PASSWORD_LOGIN, policy.DIMENSION_ACCOUNT, 3600, 1, (label,))
    cursor.execute(
        "INSERT INTO rate_limit_counters (bucket_id, attempt_count, expires_at) VALUES (%s, %s, %s)",
        (bucket, attempt_count, to_database_time(expires_at)),
    )
    return bucket


def remaining_buckets(cursor):
    cursor.execute("SELECT bucket_id FROM rate_limit_counters ORDER BY bucket_id")
    buckets = []
    for row in cursor.fetchall():
        buckets.append(bytes(row[0]))
    return buckets


def test_purge_removes_only_counters_past_the_grace_time(rl_env):
    far = insert_counter(rl_env.cursor, "far", NOW - timedelta(seconds=301))
    edge = insert_counter(rl_env.cursor, "edge", NOW - timedelta(seconds=300))
    in_grace = insert_counter(rl_env.cursor, "grace", NOW - timedelta(seconds=299))
    live = insert_counter(rl_env.cursor, "live", NOW + timedelta(seconds=60))

    maintenance = PostgresRateLimitMaintenance(rl_env.connect_as_maintenance, grace_seconds=300, clock=FixedClock(NOW))
    removed = maintenance.purge_expired(10)

    assert removed == 2
    assert far not in remaining_buckets(rl_env.cursor)
    assert edge not in remaining_buckets(rl_env.cursor)
    assert in_grace in remaining_buckets(rl_env.cursor)
    assert live in remaining_buckets(rl_env.cursor)


def test_purge_respects_the_batch_size(rl_env):
    for index in range(5):
        insert_counter(rl_env.cursor, "old-%d" % index, NOW - timedelta(seconds=1000))

    maintenance = PostgresRateLimitMaintenance(rl_env.connect_as_maintenance, grace_seconds=300, clock=FixedClock(NOW))
    counts = []
    for attempt in range(4):
        counts.append(maintenance.purge_expired(2))

    assert counts == [2, 2, 1, 0]
    assert read_count_rows(rl_env.cursor) == 0


@pytest.mark.parametrize("batch_size", [0, MAX_PURGE_BATCH + 1, True, "5", 1.0])
def test_purge_refuses_a_bad_batch_size(rl_env, batch_size):
    insert_counter(rl_env.cursor, "guarded", NOW - timedelta(seconds=1000))
    maintenance = PostgresRateLimitMaintenance(rl_env.connect_as_maintenance, grace_seconds=300, clock=FixedClock(NOW))

    with pytest.raises(ValueError):
        maintenance.purge_expired(batch_size)
    assert read_count_rows(rl_env.cursor) == 1


@pytest.mark.parametrize("grace", [59, 3601, "300", 300.0])
def test_maintenance_settings_are_validated(rl_env, grace):
    with pytest.raises(ValueError):
        PostgresRateLimitMaintenance(rl_env.connect_as_maintenance, grace_seconds=grace)


def test_limit_does_not_depend_on_the_cleanup(rl_env):
    # The window is part of the bucket. A full row of an old window stays in
    # the table (no purge), and the new window starts at zero anyway.
    store = make_store(rl_env)
    old_window_end = NOW + timedelta(seconds=60)
    new_window_end = NOW + timedelta(seconds=120)
    old = make_counter("window-account", policy.DIMENSION_ACCOUNT, 1, old_window_end, window_seconds=60, window_index=1)
    new = make_counter("window-account", policy.DIMENSION_ACCOUNT, 1, new_window_end, window_seconds=60, window_index=2)

    assert store.reserve(make_request([old], slots=32)).kind == STORE_ALLOWED
    assert store.reserve(make_request([old], slots=32)).kind == STORE_LIMITED

    assert store.reserve(make_request([new], slots=32)).kind == STORE_ALLOWED
    assert read_count(rl_env.cursor, old.bucket_id) == 1
    assert read_count(rl_env.cursor, new.bucket_id) == 1


# END TO END WITH THE REAL SEC-16 FLOW


class LoginEnv:
    def __init__(self, cursor, connect_app, connect_auth, connect_rate_limit):
        self.cursor = cursor
        self.connect_app = connect_app
        self.connect_auth = connect_auth
        self.connect_rate_limit = connect_rate_limit


@pytest.fixture
def login_env(migrated_cursor, app_database, runtime_roles):
    cursor, app_user, connect_as_app = app_database
    postgres_permissions.grant_app_permissions(cursor, app_user, get_table_owner(cursor))

    owner, create_role = runtime_roles
    auth_role, connect_as_auth = create_role("auth")
    rate_role, connect_as_rate_limit = create_role("rate_limit")

    user_id = insert_user(migrated_cursor, KNOWN, "worker", True)
    insert_account_auth_state(migrated_cursor, user_id)
    insert_password_credential(migrated_cursor, user_id, hash_password(PASSWORD), "argon2id")

    return LoginEnv(migrated_cursor, CountingConnect(connect_as_app), CountingConnect(connect_as_auth), connect_as_rate_limit)


def make_limiter(login_env, clock, policy_value=policy.DEVELOPMENT_PASSWORD_LOGIN_POLICY):
    store = PostgresRateLimitStore(login_env.connect_rate_limit)
    return DistributedRateLimiter(
        store=store,
        policy=policy_value,
        pseudonymizer=PSEUDONYM,
        clock=clock,
        sleep=SleepRecorder(),
        random_fraction=FixedFraction(0.5),
    )


def attempt(login_env, limiter, identifier, address, password=PASSWORD):
    return gate.authenticate_with_rate_limit(
        identifier,
        password,
        trusted_source_from_ingress_address(address),
        limiter,
        login_env.connect_app,
        login_env.connect_auth,
        DEFAULT_CONFIG,
    )


def make_policy_with(standard_slots=4, limits=None):
    if limits is None:
        limits = {}
    rules = []
    for rule in policy.DEVELOPMENT_PASSWORD_LOGIN_POLICY.rules:
        key = (rule.dimension, rule.window_seconds)
        attempts = rule.max_attempts
        if key in limits:
            attempts = limits[key]
        rules.append(policy.LimitRule(rule.dimension, rule.window_seconds, attempts))
    capacity = (
        policy.CapacityRule(POOL, standard_slots),
        policy.CapacityRule(STRONG_POOL, 2),
    )
    return dataclasses.replace(policy.DEVELOPMENT_PASSWORD_LOGIN_POLICY, rules=tuple(rules), capacity=capacity)


def test_requests_beyond_the_limit_open_no_connection(login_env):
    clock = FixedClock(NOW)
    limiter = make_limiter(login_env, clock)
    for index in range(3):
        outcome = attempt(login_env, limiter, KNOWN, "192.0.2.10", password="wrong passphrase %d" % index)
        assert outcome.authenticated is False

    before_app = login_env.connect_app.calls
    before_auth = login_env.connect_auth.calls

    with pytest.raises(gate.AuthenticationRateLimitedError) as error:
        attempt(login_env, limiter, KNOWN, "192.0.2.10")

    assert error.value.event_code == EVENT_LIMITED_ACCOUNT_SOURCE
    assert error.value.external_code == "too_many_attempts"
    assert login_env.connect_app.calls == before_app
    assert login_env.connect_auth.calls == before_auth


def test_known_and_unknown_identifiers_are_limited_identically(login_env):
    clock = FixedClock(NOW)
    limiter = make_limiter(login_env, clock)
    first_refusals = {}
    for identifier, address in ((KNOWN, "192.0.2.10"), (UNKNOWN, "192.0.2.20")):
        number = 0
        while True:
            number += 1
            try:
                attempt(login_env, limiter, identifier, address, password="wrong passphrase")
            except gate.AuthenticationRateLimitedError as error:
                first_refusals[identifier] = (number, error.event_code, error.retry_after_seconds)
                break
            if number > 10:
                raise AssertionError("no refusal")

    assert first_refusals[KNOWN] == first_refusals[UNKNOWN]
    assert first_refusals[KNOWN] == (4, EVENT_LIMITED_ACCOUNT_SOURCE, 60)


def test_letter_case_variants_share_one_account_limit(login_env):
    clock = FixedClock(NOW)
    limiter = make_limiter(login_env, clock)
    variants = (KNOWN, KNOWN.upper(), "Rate.Known@Example.com", "RATE.known@EXAMPLE.com", KNOWN.title())
    addresses = ("192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5")

    for index in range(5):
        attempt(login_env, limiter, variants[index], addresses[index], password="wrong passphrase")

    with pytest.raises(gate.AuthenticationRateLimitedError) as error:
        attempt(login_env, limiter, KNOWN, "192.0.2.6", password="wrong passphrase")
    assert error.value.event_code == EVENT_LIMITED_ACCOUNT


def test_source_change_does_not_bypass_the_account_limit(login_env):
    clock = FixedClock(NOW)
    limiter = make_limiter(login_env, clock)
    addresses = ("192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6")
    for index in range(5):
        attempt(login_env, limiter, UNKNOWN, addresses[index], password="wrong passphrase")

    with pytest.raises(gate.AuthenticationRateLimitedError) as error:
        attempt(login_env, limiter, UNKNOWN, addresses[5], password="wrong passphrase")
    assert error.value.event_code == EVENT_LIMITED_ACCOUNT


def test_account_change_does_not_bypass_the_source_limit(login_env):
    clock = FixedClock(NOW)
    limiter = make_limiter(login_env, clock, make_policy_with(limits={(policy.DIMENSION_SOURCE, 60): 3}))
    accounts = ("a1.user@example.com", "a2.user@example.com", "a3.user@example.com", "a4.user@example.com")
    for index in range(3):
        attempt(login_env, limiter, accounts[index], "192.0.2.77", password="wrong passphrase")

    with pytest.raises(gate.AuthenticationRateLimitedError) as error:
        attempt(login_env, limiter, accounts[3], "192.0.2.77", password="wrong passphrase")
    assert error.value.event_code == EVENT_LIMITED_SOURCE


def test_successful_login_does_not_reset_any_counter(login_env):
    clock = FixedClock(NOW)
    limiter = make_limiter(login_env, clock)
    attempt(login_env, limiter, KNOWN, "192.0.2.10", password="wrong passphrase")
    attempt(login_env, limiter, KNOWN, "192.0.2.10", password="wrong passphrase")
    outcome = attempt(login_env, limiter, KNOWN, "192.0.2.10", password=PASSWORD)
    assert outcome.authenticated is True

    with pytest.raises(gate.AuthenticationRateLimitedError) as error:
        attempt(login_env, limiter, KNOWN, "192.0.2.10", password=PASSWORD)
    assert error.value.event_code == EVENT_LIMITED_ACCOUNT_SOURCE


def test_limits_recover_after_the_window_passes(login_env):
    clock = FixedClock(NOW)
    limiter = make_limiter(login_env, clock)
    for index in range(3):
        attempt(login_env, limiter, KNOWN, "192.0.2.10", password="wrong passphrase")
    with pytest.raises(gate.AuthenticationRateLimitedError):
        attempt(login_env, limiter, KNOWN, "192.0.2.10", password="wrong passphrase")

    clock.value = NOW + timedelta(seconds=60)
    outcome = attempt(login_env, limiter, KNOWN, "192.0.2.10", password="wrong passphrase")
    assert outcome.authenticated is False


def test_store_outage_refuses_and_runs_no_authentication(login_env, monkeypatch):
    spy_calls = []

    def verify_spy(*args):
        spy_calls.append(args)
        raise AssertionError("verification must not run")

    monkeypatch.setattr(authentication, "_verify", verify_spy)

    def broken_connect():
        raise DatabaseConnectionError("synthetic outage")

    store = PostgresRateLimitStore(broken_connect)
    limiter = DistributedRateLimiter(
        store=store,
        policy=policy.DEVELOPMENT_PASSWORD_LOGIN_POLICY,
        pseudonymizer=PSEUDONYM,
        clock=FixedClock(NOW),
        sleep=SleepRecorder(),
        random_fraction=FixedFraction(0.5),
    )

    with pytest.raises(gate.AuthenticationRefusedError) as error:
        attempt(login_env, limiter, KNOWN, "192.0.2.10")

    assert error.value.code == gate.UNAVAILABLE_RATE_LIMITER
    assert login_env.connect_app.calls == 0
    assert login_env.connect_auth.calls == 0
    assert spy_calls == []


def test_full_capacity_refuses_without_argon2(login_env, monkeypatch):
    spy_calls = []

    def verify_spy(*args):
        spy_calls.append(args)
        raise AssertionError("verification must not run")

    monkeypatch.setattr(authentication, "_verify", verify_spy)
    clock = FixedClock(NOW)
    limiter = make_limiter(login_env, clock)
    store = PostgresRateLimitStore(login_env.connect_rate_limit)
    for index in range(4):
        holder = make_request([make_counter("holder-%d" % index, policy.DIMENSION_ACCOUNT, 100, END_OF_HOUR)], slots=4)
        assert store.reserve(holder).kind == STORE_ALLOWED

    with pytest.raises(gate.AuthenticationRefusedError) as error:
        attempt(login_env, limiter, KNOWN, "192.0.2.10")

    assert error.value.code == gate.UNAVAILABLE_CAPACITY
    assert login_env.connect_app.calls == 0
    assert login_env.connect_auth.calls == 0
    assert spy_calls == []


def test_at_most_k_authentications_run_at_once(login_env, monkeypatch):
    slots = 2
    thread_count = 6
    gate_open = threading.Event()
    both_inside = threading.Event()
    state = {"inside": 0, "maximum": 0}
    state_lock = threading.Lock()
    original_verify = authentication._verify

    def blocking_verify(*args):
        with state_lock:
            state["inside"] += 1
            if state["inside"] > state["maximum"]:
                state["maximum"] = state["inside"]
            if state["inside"] == slots:
                both_inside.set()
        gate_open.wait(timeout=RACE_TIMEOUT_SECONDS)
        with state_lock:
            state["inside"] -= 1
        return original_verify(*args)

    monkeypatch.setattr(authentication, "_verify", blocking_verify)
    clock = FixedClock(NOW)
    limiter = make_limiter(login_env, clock, make_policy_with(standard_slots=slots))

    results = {}

    def run(index):
        try:
            outcome = attempt(login_env, limiter, "slot-user-%d@example.com" % index, "192.0.2.%d" % (100 + index), password="wrong passphrase")
            results[index] = outcome
        except gate.AuthenticationRefusedError as error:
            results[index] = error

    first_threads = []
    for index in range(slots):
        thread = threading.Thread(target=run, args=(index,))
        first_threads.append(thread)
        thread.start()
    assert both_inside.wait(timeout=RACE_TIMEOUT_SECONDS)

    late_threads = []
    for index in range(slots, thread_count):
        thread = threading.Thread(target=run, args=(index,))
        late_threads.append(thread)
        thread.start()
    for thread in late_threads:
        thread.join(timeout=RACE_TIMEOUT_SECONDS)
        assert not thread.is_alive()

    gate_open.set()
    for thread in first_threads:
        thread.join(timeout=RACE_TIMEOUT_SECONDS)
        assert not thread.is_alive()

    assert state["maximum"] == slots
    for index in range(slots, thread_count):
        assert isinstance(results[index], gate.AuthenticationRefusedError)
        assert results[index].code == gate.UNAVAILABLE_CAPACITY
    for index in range(slots):
        assert results[index].authenticated is False
    assert read_leases(login_env.cursor, POOL) == []


def test_crashed_holder_frees_its_slot_only_after_the_lease_ends(login_env):
    clock = FixedClock(NOW)
    limiter = make_limiter(login_env, clock, make_policy_with(standard_slots=1))

    crashed = limiter.admit(
        account_key="crashed@example.com",
        source=trusted_source_from_ingress_address("192.0.2.30"),
        pool=POOL,
    )
    assert crashed.allowed

    clock.value = NOW + timedelta(seconds=29)
    blocked = limiter.admit(
        account_key="next@example.com",
        source=trusted_source_from_ingress_address("192.0.2.31"),
        pool=POOL,
    )
    assert blocked.kind == KIND_CAPACITY_EXCEEDED

    clock.value = NOW + timedelta(seconds=30)
    taken = limiter.admit(
        account_key="next@example.com",
        source=trusted_source_from_ingress_address("192.0.2.31"),
        pool=POOL,
    )
    assert taken.allowed
    assert read_leases(login_env.cursor, POOL) == [taken.lease.lease_id]


def test_late_finisher_is_refused_and_does_not_free_the_new_holder(login_env, monkeypatch):
    clock = FixedClock(NOW)
    limiter = make_limiter(login_env, clock, make_policy_with(standard_slots=1))
    new_holder = {}

    def take_over_while_the_late_operation_runs():
        # The first lease has ended. Another attempt takes the only slot
        # before the late operation gives its slot back.
        clock.value = NOW + timedelta(seconds=31)
        new_holder["decision"] = limiter.admit(
            account_key="takeover@example.com",
            source=trusted_source_from_ingress_address("192.0.2.41"),
            pool=POOL,
        )

    spy = AuthenticateSpy(
        result=PasswordAuthenticationOutcome(REASON_UNKNOWN_ACCOUNT, None),
        action=take_over_while_the_late_operation_runs,
    )
    monkeypatch.setattr(gate, "authenticate_password", spy)

    with pytest.raises(gate.AuthenticationRefusedError) as error:
        attempt(login_env, limiter, UNKNOWN, "192.0.2.40", password="wrong passphrase")

    assert error.value.code == gate.UNAVAILABLE_LEASE_EXPIRED
    assert error.value.event_code == EVENT_LEASE_EXPIRED
    assert len(spy.calls) == 1
    assert new_holder["decision"].allowed
    assert read_leases(login_env.cursor, POOL) == [new_holder["decision"].lease.lease_id]


# MUTATION PROOF: THE SAME SCENARIOS MUST DETECT THE UNSAFE VARIANTS


def test_read_then_write_counter_is_detected(rl_env):
    store = ReadThenWriteStore(rl_env.connect_as_rate_limit)
    with pytest.raises(AssertionError) as error:
        scenario_shared_counter_race(store, rl_env.cursor, thread_count=16)
    assert first_line(error.value) == "allowed attempts exceed the counter limit"


def test_slot_without_lock_is_detected(rl_env):
    store = UnsafeSlotStore(rl_env.connect_as_rate_limit)
    with pytest.raises(AssertionError) as error:
        scenario_capacity_race(store, rl_env.cursor, slots=3, thread_count=12)
    assert first_line(error.value) in ("more leases than slots", "a lease does not match a slot")


def test_commit_unknown_treated_as_allowed_is_detected(rl_env):
    unsafe = CommitUnknownAsAllowed(
        PostgresRateLimitStore(
            ConnectionFactory(rl_env.connect_as_rate_limit, commit_error=psycopg.OperationalError("lost"), commit_first=True)
        )
    )
    with pytest.raises(AssertionError) as error:
        scenario_commit_unknown_is_refused(unsafe)
    assert first_line(error.value) == "commit result unknown was allowed"


def test_failure_swallowed_as_allowed_is_detected(rl_env):
    def broken_connect():
        raise DatabaseConnectionError("synthetic outage")

    unsafe = FailureSwallowingStore(PostgresRateLimitStore(broken_connect))
    with pytest.raises(AssertionError) as error:
        scenario_outage_is_refused(unsafe)
    assert first_line(error.value) == "provider failure was allowed"


def test_production_store_passes_the_commit_unknown_scenario(rl_env):
    store = PostgresRateLimitStore(
        ConnectionFactory(rl_env.connect_as_rate_limit, commit_error=psycopg.OperationalError("lost"), commit_first=True)
    )
    scenario_commit_unknown_is_refused(store)


def test_production_store_passes_the_outage_scenario(rl_env):
    def broken_connect():
        raise DatabaseConnectionError("synthetic outage")

    scenario_outage_is_refused(PostgresRateLimitStore(broken_connect))


def test_production_store_passes_the_shared_and_multi_dimension_scenarios(rl_env):
    store = make_store(rl_env)
    scenario_shared_counter_race(store, rl_env.cursor, thread_count=16)
    scenario_multi_dimension_race(store, rl_env.cursor, thread_count=12)


def test_production_store_passes_the_capacity_scenario(rl_env):
    store = make_store(rl_env)
    scenario_capacity_race(store, rl_env.cursor, slots=3, thread_count=12)


# CONTENTION, TAKEOVERS AND TIMEOUTS OF RELEASE AND CLEANUP


def run_actions(actions):
    # Each zero-argument action runs in its own thread. All start at the same moment.
    barrier = threading.Barrier(len(actions))
    results = [None] * len(actions)

    def worker(index):
        barrier.wait(timeout=RACE_TIMEOUT_SECONDS)
        try:
            results[index] = actions[index]()
        except Exception as error:
            results[index] = error

    threads = []
    for index in range(len(actions)):
        thread = threading.Thread(target=worker, args=(index,))
        threads.append(thread)
        thread.start()

    for thread in threads:
        thread.join(timeout=RACE_TIMEOUT_SECONDS)
        assert not thread.is_alive(), "an action thread did not finish"

    return results


def start_worker(action, results, index):
    # Runs one action in a thread and stores its result or error at results[index].
    def worker():
        try:
            results[index] = action()
        except Exception as error:
            results[index] = error

    thread = threading.Thread(target=worker)
    thread.start()
    return thread


def error_of(function, *args):
    try:
        function(*args)
    except Exception as error:
        return error
    raise AssertionError("no error was raised")


class SlowCommitConnection:
    # Delegates to a real connection. commit() announces that the transaction
    # has counted, then waits, so the transaction stays open for a while.
    def __init__(self, connection, counted, pause_seconds):
        self.connection = connection
        self.counted = counted
        self.pause_seconds = pause_seconds

    def cursor(self):
        return self.connection.cursor()

    def commit(self):
        self.counted.set()
        time.sleep(self.pause_seconds)
        self.connection.commit()

    def rollback(self):
        self.connection.rollback()

    def close(self):
        self.connection.close()


class SlowCommitFactory:
    def __init__(self, connect, counted, pause_seconds=RACE_PAUSE_SECONDS):
        self.connect = connect
        self.counted = counted
        self.pause_seconds = pause_seconds

    def __call__(self):
        return SlowCommitConnection(self.connect(), self.counted, self.pause_seconds)


def test_second_attempt_waits_for_an_open_first_attempt_on_one_bucket(rl_env):
    # The first transaction counts the new row and is still open when the second
    # one starts. The second one waits on the unique row (ON CONFLICT) and then
    # checks the limit again on the committed row, so exactly one is allowed.
    counted = threading.Event()
    slow_store = PostgresRateLimitStore(SlowCommitFactory(rl_env.connect_as_rate_limit, counted))
    fast_store = make_store(rl_env)
    account = make_counter("contention-account", policy.DIMENSION_ACCOUNT, 1, END_OF_HOUR)
    first = make_request([account], slots=32)
    second = make_request([account], slots=32)
    outcomes = [None, None]

    first_thread = start_worker(partial(slow_store.reserve, first), outcomes, 0)
    assert counted.wait(timeout=RACE_TIMEOUT_SECONDS)
    second_thread = start_worker(partial(fast_store.reserve, second), outcomes, 1)

    for thread in (first_thread, second_thread):
        thread.join(timeout=RACE_TIMEOUT_SECONDS)
        assert not thread.is_alive(), "a reservation thread did not finish"

    assert_no_errors(outcomes)
    assert count_allowed(outcomes) == 1
    assert outcomes[1].kind == STORE_LIMITED
    assert outcomes[1].dimension == policy.DIMENSION_ACCOUNT
    assert read_count(rl_env.cursor, account.bucket_id) == 1
    assert len(read_leases(rl_env.cursor, POOL)) == 1


def test_concurrent_takeovers_of_one_expired_lease_leave_one_winner(rl_env):
    store = make_store(rl_env)
    old = make_request(
        [make_counter("expired-holder", policy.DIMENSION_ACCOUNT, 100, END_OF_HOUR)],
        slots=1,
        lease_seconds=30,
    )
    assert store.reserve(old).kind == STORE_ALLOWED

    late = NOW + timedelta(seconds=31)
    requests = []
    for index in range(6):
        account = make_counter("takeover-%d" % index, policy.DIMENSION_ACCOUNT, 100, END_OF_HOUR)
        requests.append(make_request([account], slots=1, now=late))

    outcomes = run_concurrently(store, requests)

    assert_no_errors(outcomes)
    assert count_allowed(outcomes) == 1
    capacity_full = 0
    for outcome in outcomes:
        if outcome.kind == STORE_CAPACITY_FULL:
            capacity_full += 1
    assert capacity_full == 5
    check_slot_capacity(rl_env.cursor, POOL, 1, requests, outcomes)


def test_release_after_a_takeover_never_frees_the_new_holder(rl_env):
    # Order 1: the new reservation takes over the expired lease first. The late
    # release of the old lease_id must not touch the slot of the new holder.
    store = make_store(rl_env)
    late = NOW + timedelta(seconds=31)
    old_account = make_counter("order1-old", policy.DIMENSION_ACCOUNT, 100, END_OF_HOUR)
    new_account = make_counter("order1-new", policy.DIMENSION_ACCOUNT, 100, END_OF_HOUR)
    old = make_request([old_account], slots=1, lease_seconds=30)
    new = make_request([new_account], slots=1, now=late)
    assert store.reserve(old).kind == STORE_ALLOWED

    assert store.reserve(new).kind == STORE_ALLOWED
    assert store.release(POOL, old.lease_id) is None

    assert read_leases(rl_env.cursor, POOL) == [new.lease_id]
    assert read_count(rl_env.cursor, old_account.bucket_id) == 1
    assert read_count(rl_env.cursor, new_account.bucket_id) == 1
    other = make_request([make_counter("order1-other", policy.DIMENSION_ACCOUNT, 100, END_OF_HOUR)], slots=1, now=late)
    assert store.reserve(other).kind == STORE_CAPACITY_FULL
    assert read_leases(rl_env.cursor, POOL) == [new.lease_id]
    store.release(POOL, new.lease_id)
    assert read_leases(rl_env.cursor, POOL) == []


def test_reservation_during_an_open_release_is_refused_and_succeeds_after_it(rl_env):
    # Order 2: the release of the old lease locks the slot row first and its
    # transaction stays open. SKIP LOCKED makes the concurrent reservation
    # skip that row, so it is refused as capacity_full and writes nothing.
    # After the release is committed the same reservation must succeed.
    store = make_store(rl_env)
    late = NOW + timedelta(seconds=31)
    old_account = make_counter("order2-old", policy.DIMENSION_ACCOUNT, 100, END_OF_HOUR)
    new_account = make_counter("order2-new", policy.DIMENSION_ACCOUNT, 100, END_OF_HOUR)
    old = make_request([old_account], slots=1, lease_seconds=30)
    new = make_request([new_account], slots=1, now=late)
    assert store.reserve(old).kind == STORE_ALLOWED

    releaser = rl_env.connect_as_rate_limit()
    try:
        with releaser.cursor() as releaser_cursor:
            assert release_capacity_slot(releaser_cursor, POOL, old.lease_id) is True

            refused = store.reserve(new)
            assert refused.kind == STORE_CAPACITY_FULL
            assert read_count(rl_env.cursor, new_account.bucket_id) == 0
            assert read_leases(rl_env.cursor, POOL) == [old.lease_id]

            releaser.commit()
    finally:
        releaser.close()

    assert read_leases(rl_env.cursor, POOL) == []
    assert store.reserve(new).kind == STORE_ALLOWED
    assert read_leases(rl_env.cursor, POOL) == [new.lease_id]
    assert read_count(rl_env.cursor, old_account.bucket_id) == 1
    assert read_count(rl_env.cursor, new_account.bucket_id) == 1
    other = make_request([make_counter("order2-other", policy.DIMENSION_ACCOUNT, 100, END_OF_HOUR)], slots=1, now=late)
    assert store.reserve(other).kind == STORE_CAPACITY_FULL
    assert read_leases(rl_env.cursor, POOL) == [new.lease_id]
    store.release(POOL, new.lease_id)
    assert read_leases(rl_env.cursor, POOL) == []


def test_release_waits_at_most_the_lock_timeout_for_a_locked_slot(rl_env):
    store = make_store(rl_env)
    granted = make_request([make_counter("release-locked", policy.DIMENSION_ACCOUNT, 100, END_OF_HOUR)], slots=32)
    assert store.reserve(granted).kind == STORE_ALLOWED

    fast_store = make_store(rl_env, lock_timeout_ms=100)
    holder = rl_env.connect_to_test_postgres(database=rl_env.database, autocommit=False)
    started = time.monotonic()
    try:
        with holder.cursor() as holder_cursor:
            holder_cursor.execute(
                "SELECT id FROM auth_capacity_slots WHERE pool = %s AND lease_id = %s FOR UPDATE",
                (POOL, granted.lease_id),
            )
            error = error_of(fast_store.release, POOL, granted.lease_id)
            holder.rollback()
    finally:
        holder.close()
    elapsed = time.monotonic() - started

    assert isinstance(error, StoreUnavailableError)
    assert elapsed < RACE_TIMEOUT_SECONDS
    assert read_leases(rl_env.cursor, POOL) == [granted.lease_id]


def test_purge_waits_at_most_the_lock_timeout_for_a_locked_counter(rl_env):
    bucket = insert_counter(rl_env.cursor, "purge-locked", NOW - timedelta(seconds=1000))
    maintenance = PostgresRateLimitMaintenance(rl_env.connect_as_maintenance, grace_seconds=300, clock=FixedClock(NOW))
    holder = rl_env.connect_to_test_postgres(database=rl_env.database, autocommit=False)
    started = time.monotonic()
    try:
        with holder.cursor() as holder_cursor:
            holder_cursor.execute(
                "SELECT attempt_count FROM rate_limit_counters WHERE bucket_id = %s FOR UPDATE",
                (bucket,),
            )
            error = error_of(maintenance.purge_expired, 10)
            holder.rollback()
    finally:
        holder.close()
    elapsed = time.monotonic() - started

    assert isinstance(error, StoreUnavailableError)
    assert elapsed < RACE_TIMEOUT_SECONDS
    assert bucket in remaining_buckets(rl_env.cursor)
