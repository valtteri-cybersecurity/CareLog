"""Tests for the disaster recovery protocol (SEC-12).

They cover carelog.security.disaster_recovery, recovery_ledger,
recovery_bundle, recovery_checkpoint and the retirement check that uses the
retained backups. All stores are in memory and all keys are synthetic
development keys. The attestations are signed with development HMAC keys.
The tests do not use the database, the network or a cloud service. Every time
is an explicit UTC datetime, so the results are deterministic.
"""

import dataclasses
import time
from datetime import datetime
from datetime import timedelta
from datetime import timezone

import pytest

from carelog.security import aad
from carelog.security import disaster_recovery as dr
from carelog.security import key_management as km
from carelog.security import key_retirement as ret
from carelog.security import recovery_bundle as rb
from carelog.security import recovery_checkpoint as rc
from carelog.security import recovery_ledger as rl
from carelog.security.dev_key_maintenance import DevMaintenanceKeyProvider
from carelog.security.dev_key_provider import DevKeyProvider
from carelog.security.dev_keyring import DEV_PROVIDER_ID
from carelog.security.dev_keyring import DevKey
from carelog.security.dev_keyring import DevKeyring
from carelog.security.envelope import EncryptedEnvelope
from carelog.security.envelope import open_field
from carelog.security.envelope import seal_field
from carelog.security.errors import RecoveryRejectedError
from carelog.security.key_management import WrappedDataKey
from carelog.security.key_registry import CONTEXT_PROFILE_KMS_V1
from carelog.security.key_registry import ENVIRONMENT_PRODUCTION
from carelog.security.key_registry import KeyEntry
from carelog.security.key_registry import KeyRegistry

UTC = timezone.utc
ENVIRONMENT = "test"
RESTORE_ID = "restore-1"
BACKUP_ID = "backup-1"
ENDPOINT_ID = "dsql-restore-1"
OTHER_ENDPOINT_ID = "dsql-other-1"
BUSINESS = km.KEY_PURPOSE_BUSINESS_FIELD
AUTHENTICATOR = km.KEY_PURPOSE_AUTHENTICATOR_SEED
BIZ_KEK = "biz-kek"
AUTH_KEK = "auth-kek"
KEY_OLD = bytes(range(1, 33))
KEY_NEW = bytes(range(33, 65))
AUTH_KEY = bytes(range(97, 129))
LEDGER_KEY = bytes(range(200, 232))
BACKUP_KEY = bytes(range(160, 192))
WRONG_KEY = bytes(range(40, 72))
SCOPE_ONE = bytes(range(1, 17))
SCOPE_TWO = bytes(range(17, 33))
OWNER_ROLE = "security-operations"
RESTORE_OPERATOR = "restore-operator"
BACKUP_CUSTODIAN = "backup-custodian"
BACKUP_DEPENDENCY = "database-backups"
FAKE_KMS_PROVIDER_ID = "fake-kms"

RESTORE_POINT = datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
# The custodian attests after the isolate step, which runs at NOW.
LEDGER_COVERS_UNTIL = NOW
ATTESTED_AT = NOW
LATE = NOW + timedelta(hours=2)
MAX_LEDGER_AGE = timedelta(hours=1)

STEP_COUNT = len(rc.STEP_ORDER)
PLAINTEXT_SAMPLE = b"synthetic-1-rev-1"


# Keys, keyrings and registries


def sealing_keyring():
    """The keys before the incident: business v1 is the active key."""
    keys = (
        DevKey(
            key_purpose=BUSINESS,
            kek_id=BIZ_KEK,
            kek_version=1,
            key_bytes=KEY_OLD,
            key_state="active",
        ),
        DevKey(
            key_purpose=AUTHENTICATOR,
            kek_id=AUTH_KEK,
            kek_version=1,
            key_bytes=AUTH_KEY,
            key_state="active",
        ),
    )
    return DevKeyring(environment=ENVIRONMENT, keys=keys)


def recovery_keys():
    """The keys of the restored system: business v1 decrypt-only, v2 active."""
    return (
        DevKey(
            key_purpose=BUSINESS,
            kek_id=BIZ_KEK,
            kek_version=1,
            key_bytes=KEY_OLD,
            key_state="decrypt-only",
        ),
        DevKey(
            key_purpose=BUSINESS,
            kek_id=BIZ_KEK,
            kek_version=2,
            key_bytes=KEY_NEW,
            key_state="active",
        ),
        DevKey(
            key_purpose=AUTHENTICATOR,
            kek_id=AUTH_KEK,
            kek_version=1,
            key_bytes=AUTH_KEY,
            key_state="active",
        ),
    )


def recovery_keyring():
    return DevKeyring(environment=ENVIRONMENT, keys=recovery_keys())


def make_entry(
    *,
    kek_id,
    kek_version,
    key_purpose,
    key_state,
    provider_id=DEV_PROVIDER_ID,
):
    return KeyEntry(
        provider_id=provider_id,
        kek_id=kek_id,
        kek_version=kek_version,
        key_purpose=key_purpose,
        backend_reference="dev-ref-" + kek_id + "-" + str(kek_version),
        context_profile=CONTEXT_PROFILE_KMS_V1,
        key_state=key_state,
        owner_role=OWNER_ROLE,
        backup_dependency=BACKUP_DEPENDENCY,
    )


def default_entries(provider_id=DEV_PROVIDER_ID):
    return (
        make_entry(
            kek_id=BIZ_KEK,
            kek_version=1,
            key_purpose=BUSINESS,
            key_state="decrypt-only",
            provider_id=provider_id,
        ),
        make_entry(
            kek_id=BIZ_KEK,
            kek_version=2,
            key_purpose=BUSINESS,
            key_state="active",
            provider_id=provider_id,
        ),
        make_entry(
            kek_id=AUTH_KEK,
            kek_version=1,
            key_purpose=AUTHENTICATOR,
            key_state="active",
            provider_id=provider_id,
        ),
    )


def make_registry(entries=None):
    if entries is None:
        entries = default_entries()
    return KeyRegistry(environment=ENVIRONMENT, entries=entries)


def find_entry(registry, kek_id, kek_version):
    for entry in registry.entries:
        if entry.kek_id == kek_id and entry.kek_version == kek_version:
            return entry
    raise AssertionError("entry is missing in the test registry")


def disabled_v1_registry():
    entries = []
    for entry in default_entries():
        if entry.kek_version == 1 and entry.kek_id == BIZ_KEK:
            entry = make_entry(
                kek_id=BIZ_KEK,
                kek_version=1,
                key_purpose=BUSINESS,
                key_state="disabled",
            )
        entries.append(entry)
    return make_registry(tuple(entries))


def make_target(*, endpoint_id=ENDPOINT_ID, bindings=None, environment=None):
    if bindings is None:
        bindings = (rb.ScopeBinding(organization_id=1, scope_id=SCOPE_ONE),)
    if environment is None:
        environment = ENVIRONMENT
    return dr.RecoveryTarget(
        environment=environment,
        endpoint_id=endpoint_id,
        scope_bindings=bindings,
    )


def make_authority(
    *,
    restore_operator=RESTORE_OPERATOR,
    backup_custodian=BACKUP_CUSTODIAN,
    key_custodian=OWNER_ROLE,
):
    return dr.RecoveryAuthority(
        restore_operator=restore_operator,
        backup_custodian=backup_custodian,
        key_custodian=key_custodian,
    )


def make_evidence(*, endpoint_id=ENDPOINT_ID, iam_verified=True):
    return dr.ControlPlaneEvidence(
        endpoint_id=endpoint_id,
        iam_mapping_verified=iam_verified,
        key_registry_verified=True,
        key_policies_verified=True,
        audit_settings_verified=True,
    )


# Signed attestations


def sign_ledger_attestation(
    signer, *, environment, version, head_digest, attested_at, covers_until
):
    """Return a ledger attestation whose tag was made by the given signer."""
    unsigned = rl.LedgerAttestation(
        environment=environment,
        version=version,
        head_digest=head_digest,
        attested_at=attested_at,
        covers_until=covers_until,
        tag=b"",
    )
    tag = signer.sign(rl.encode_attestation(unsigned))
    return dataclasses.replace(unsigned, tag=tag)


def sign_backup_attestation(
    signer, *, environment, backup_id, restore_point, bundle_digest
):
    """Return a backup attestation whose tag was made by the given signer."""
    unsigned = rb.BackupAttestation(
        environment=environment,
        backup_id=backup_id,
        restore_point=restore_point,
        bundle_digest=bundle_digest,
        tag=b"",
    )
    tag = signer.sign(rb.encode_backup_attestation(unsigned))
    return dataclasses.replace(unsigned, tag=tag)


# Ledger


def make_event(sequence, minutes, **fields):
    """Return a ledger event recorded the given minutes after the restore point."""
    return rl.LedgerEvent(
        sequence=sequence,
        recorded_at=RESTORE_POINT + timedelta(minutes=minutes),
        **fields,
    )


class FakeLedgerSource:
    """A ledger store and its custodian in memory. Only for tests.

    The store keeps the version and the head next to the events, as a real
    store would. The custodian signs the attestation with its own signer.
    Tests change the fields directly to simulate tampering.
    """

    def __init__(self, *, signer):
        self._signer = signer
        self.environment = ENVIRONMENT
        self.as_of = LEDGER_COVERS_UNTIL
        self.events = []
        self.stored_version = 0
        self.stored_head = rl.GENESIS_DIGEST
        self.covers_until = LEDGER_COVERS_UNTIL
        self.attested_at = ATTESTED_AT
        self.fail_reads = False
        self.malformed = False
        self.attestation = None
        self.reattest()

    def reattest(self):
        """Sign the attestation of the current stored state."""
        self.attestation = sign_ledger_attestation(
            self._signer,
            environment=self.environment,
            version=self.stored_version,
            head_digest=self.stored_head,
            attested_at=self.attested_at,
            covers_until=self.covers_until,
        )

    def append(self, event):
        """Add an event like a legitimate writer and its custodian would."""
        self.events.append(event)
        self.stored_version = len(self.events)
        self.stored_head = rl.compute_head_digest(tuple(self.events))
        self.reattest()

    def set_coverage(self, *, covers_until, attested_at=ATTESTED_AT):
        """Sign the attestation with other times, as the custodian would."""
        self.covers_until = covers_until
        self.attested_at = attested_at
        self.reattest()

    def read_ledger(self):
        if self.fail_reads:
            raise OSError("ledger store is not reachable")
        version = self.stored_version
        if self.malformed:
            version = "one"
        return rl.LedgerSnapshot(
            environment=self.environment,
            events=tuple(self.events),
            version=version,
            head_digest=self.stored_head,
            as_of=self.as_of,
        )

    def read_attestation(self):
        if self.fail_reads:
            raise OSError("ledger custodian is not reachable")
        return self.attestation


# Envelopes and bundles


def seal(provider, *, field, record_id, revision, plaintext):
    return seal_field(
        provider,
        scope_id=SCOPE_ONE,
        field=field,
        record_id=record_id,
        revision=revision,
        plaintext=plaintext,
    )


def rewrap(maintenance, envelope, *, purpose):
    """Rewrap the data key of an envelope with the active key version."""
    context = km.KeyContext(scope_id=SCOPE_ONE, key_purpose=purpose)
    wrapped = maintenance.rewrap_data_key(envelope.wrapped, context=context)
    return dataclasses.replace(envelope, wrapped=wrapped)


def count_by_resource(versions):
    counts = {}
    for version in versions:
        resource_id = version.location.field[1]
        counts[resource_id] = counts.get(resource_id, 0) + 1
    result = []
    for resource_id in sorted(counts.keys()):
        result.append(
            rb.ResourceCount(resource_id=resource_id, count=counts[resource_id])
        )
    return tuple(result)


def build_bundle(
    *,
    records,
    history,
    accounts,
    sessions,
    bindings,
    restore_point=RESTORE_POINT,
    source_environment=ENVIRONMENT,
):
    """Return a bundle whose manifest counts follow its content."""
    manifest = rb.RecoveryManifest(
        record_counts=count_by_resource(records),
        history_counts=count_by_resource(history),
        account_count=len(accounts),
        session_count=len(sessions),
    )
    return rb.RecoveryBundle(
        source_environment=source_environment,
        backup_id=BACKUP_ID,
        restore_point=restore_point,
        scope_bindings=tuple(bindings),
        records=tuple(records),
        history=tuple(history),
        accounts=tuple(accounts),
        sessions=tuple(sessions),
        manifest=manifest,
    )


def index_of(versions, field, record_id, revision):
    for position in range(len(versions)):
        location = versions[position].location
        if location.field != field:
            continue
        if location.record_id != record_id:
            continue
        if versions[position].revision != revision:
            continue
        return position
    raise AssertionError("version is missing in the test bundle")


# The world of one restore


class CountingGate(dr.InMemoryTrafficGate):
    """A traffic gate that counts every call."""

    def __init__(self, endpoint_id=ENDPOINT_ID):
        super().__init__(endpoint_id=endpoint_id)
        self.isolate_calls = 0
        self.check_calls = 0
        self.allow_calls = 0

    def isolate(self):
        self.isolate_calls = self.isolate_calls + 1
        super().isolate()

    def is_isolated(self):
        self.check_calls = self.check_calls + 1
        return super().is_isolated()

    def allow_traffic(self):
        self.allow_calls = self.allow_calls + 1
        super().allow_traffic()

    def total_calls(self):
        return self.isolate_calls + self.check_calls + self.allow_calls

    def open_for_test(self):
        """Open the gate without the protocol, as an operator might by mistake."""
        self._is_isolated = False


class FailingGate(CountingGate):
    """A gate whose traffic switch fails with an OS error when opened."""

    def allow_traffic(self):
        self.allow_calls = self.allow_calls + 1
        raise OSError("traffic switch did not answer")


class ConflictingStore(rc.InMemoryCheckpointStore):
    """A checkpoint store whose conditional write always loses the race.

    Reads are answered by the source store, so the run continues where the
    real checkpoint is.
    """

    def __init__(self, source):
        super().__init__()
        self._source = source

    def read_checkpoint(self, restore_id):
        return self._source.read_checkpoint(restore_id)

    def compare_and_set(self, restore_id, *, expected_generation, checkpoint):
        return False


class BrokenStore(ConflictingStore):
    """A checkpoint store whose write never gets an answer."""

    def compare_and_set(self, restore_id, *, expected_generation, checkpoint):
        raise RuntimeError("checkpoint store did not answer")


class World:
    """All inputs and stores of one restore, in memory.

    The bundle and the backup attestation are built from the lists on every
    access, so a test changes a list and the custodian is assumed to have
    re-attested it. A test that needs the old attestation sets
    frozen_attestation to the value it captured before the change.
    """

    def __init__(self):
        self.source_environment = ENVIRONMENT
        self.ledger_signer = rl.DevHmacVerifier(key=LEDGER_KEY)
        self.backup_signer = rl.DevHmacVerifier(key=BACKUP_KEY)
        self.ledger_verifier = self.ledger_signer
        self.backup_verifier = self.backup_signer
        self.recovery_keyring = recovery_keyring()
        self.sealing_provider = DevKeyProvider(keyring=sealing_keyring())
        self.key_provider = DevKeyProvider(keyring=self.recovery_keyring)
        self.maintenance = DevMaintenanceKeyProvider(
            keyring=self.recovery_keyring
        )
        self.registry = make_registry()
        self.target = make_target()
        self.authority = make_authority()
        self.evidence = make_evidence()
        self.ledger = FakeLedgerSource(signer=self.ledger_signer)
        self.gate = CountingGate()
        self.store = rc.InMemoryCheckpointStore()
        self.data_target = None
        self.bundle_bindings = [rb.ScopeBinding(organization_id=1, scope_id=SCOPE_ONE)]
        self.records = []
        self.history = []
        self.accounts = []
        self.sessions = []
        self.restore_point = RESTORE_POINT
        self.frozen_attestation = None
        self.plaintexts = {}

    def add_record(self, field, record_id, current_revision, *, rewrapped):
        """Add one field value with its older revisions.

        The current revision goes to records, the older ones to history. If
        rewrapped is True, the data keys are wrapped with the active version.
        """
        purpose = km.key_purpose_for_id(field[0])
        revision = 1
        while revision <= current_revision:
            plaintext = "synthetic-" + str(record_id) + "-rev-" + str(revision)
            plaintext = plaintext.encode("ascii")
            self.plaintexts[(field, record_id, revision)] = plaintext
            envelope = seal(
                self.sealing_provider,
                field=field,
                record_id=record_id,
                revision=revision,
                plaintext=plaintext,
            )
            if rewrapped:
                envelope = rewrap(self.maintenance, envelope, purpose=purpose)
            version = rb.StoredVersion(
                location=rb.StoredLocation(
                    scope_id=SCOPE_ONE, field=field, record_id=record_id
                ),
                revision=revision,
                envelope=envelope,
            )
            if revision == current_revision:
                self.records.append(version)
            else:
                self.history.append(version)
            revision = revision + 1

    def add_account(self, user_id, role="caregiver", is_active=True):
        self.accounts.append(
            rb.RestoredAccount(user_id=user_id, is_active=is_active, role=role)
        )

    def add_session(self, session_id, user_id):
        self.sessions.append(
            rb.RestoredSession(
                session_id=session_id, user_id=user_id, is_active=True
            )
        )

    def append_event(self, minutes, **fields):
        """Append a ledger event recorded the given minutes after the restore point."""
        event = make_event(len(self.ledger.events) + 1, minutes, **fields)
        self.ledger.append(event)
        return event

    def delete_client(self, record_id, minutes):
        return self.append_event(
            minutes,
            event_type=rl.EVENT_PERSONAL_DATA_DELETED,
            resource_id=aad.RESOURCE_CLIENT,
            record_id=record_id,
            scope_id=SCOPE_ONE,
        )

    def revoke_account(self, user_id, minutes):
        return self.append_event(
            minutes,
            event_type=rl.EVENT_ACCOUNT_ACCESS_REVOKED,
            user_id=user_id,
        )

    def revoke_session(self, session_id, minutes):
        return self.append_event(
            minutes,
            event_type=rl.EVENT_SESSION_REVOKED,
            session_id=session_id,
        )

    def set_restore_point(self, restore_point):
        self.restore_point = restore_point

    @property
    def bundle(self):
        return build_bundle(
            records=self.records,
            history=self.history,
            accounts=self.accounts,
            sessions=self.sessions,
            bindings=self.bundle_bindings,
            restore_point=self.restore_point,
            source_environment=self.source_environment,
        )

    def backup_attestation(self):
        """Return the attestation of the custodian, for the current bundle."""
        if self.frozen_attestation is not None:
            return self.frozen_attestation
        return sign_backup_attestation(
            self.backup_signer,
            environment=self.source_environment,
            backup_id=BACKUP_ID,
            restore_point=self.restore_point,
            bundle_digest=rb.compute_bundle_digest(self.bundle),
        )

    def inputs(self):
        """Return the inputs of one step. The data target is created once."""
        if self.data_target is None:
            self.data_target = dr.InMemoryRestoredDataTarget(
                endpoint_id=ENDPOINT_ID, bundle=self.bundle
            )
        return dr.RecoveryInputs(
            bundle=self.bundle,
            backup_attestation=self.backup_attestation(),
            backup_verifier=self.backup_verifier,
            registry=self.registry,
            target=self.target,
            authority=self.authority,
            evidence=self.evidence,
            ledger_source=self.ledger,
            ledger_verifier=self.ledger_verifier,
            key_provider=self.key_provider,
            data_target=self.data_target,
            gate=self.gate,
            max_ledger_age=MAX_LEDGER_AGE,
        )

    def restart(self):
        """Rebuild every object as a new process would, keeping the same data.

        The restored data target and the gate are external and keep their state.
        """
        self.key_provider = DevKeyProvider(keyring=recovery_keyring())
        self.maintenance = DevMaintenanceKeyProvider(
            keyring=self.recovery_keyring
        )
        self.registry = make_registry()
        self.target = make_target()
        self.authority = make_authority()
        self.evidence = make_evidence()
        new_ledger = FakeLedgerSource(signer=self.ledger_signer)
        for event in self.ledger.events:
            new_ledger.append(event)
        self.ledger = new_ledger


def populate_standard(world):
    """Fill a world with a small, realistic backup and its ledger."""
    world.add_record(aad.CLIENT_FIRST_NAME, 1, 3, rewrapped=False)
    world.add_record(aad.CLIENT_FIRST_NAME, 2, 3, rewrapped=False)
    world.add_record(aad.CLIENT_FIRST_NAME, 3, 3, rewrapped=True)
    world.add_record(aad.VISIT_NOTE_CONTENT, 1, 2, rewrapped=True)
    world.add_record(aad.AUTHENTICATOR_TOTP_SEED, 1, 1, rewrapped=False)
    world.add_account(1)
    world.add_account(2)
    world.add_account(3, role="administrator")
    world.add_session(1, 1)
    world.add_session(2, 2)
    world.add_session(3, 3)
    world.delete_client(2, 10)
    world.revoke_account(2, 20)
    world.revoke_session(1, 30)
    return world


def standard_world():
    return populate_standard(World())


def clock_at(moment):
    def read_clock():
        return moment

    return read_clock


def run_step(world, *, now=NOW, store=None):
    if store is None:
        store = world.store
    return dr.run_recovery_step(
        RESTORE_ID, inputs=world.inputs(), store=store, now=now
    )


def run_steps(world, count, *, now=NOW):
    checkpoint = None
    for _index in range(count):
        checkpoint = run_step(world, now=now)
    return checkpoint


def step_blockers(world, *, now=NOW, store=None):
    """Return the blockers of one rejected step. Fail if it was accepted."""
    try:
        run_step(world, now=now, store=store)
    except RecoveryRejectedError as error:
        return error.blockers
    pytest.fail("the step was accepted but a rejection was expected")


def step_blockers_after(world, count):
    """Run count steps, then return the blockers of the next one."""
    run_steps(world, count)
    return step_blockers(world)


def run_all(world, *, store=None):
    if store is None:
        store = world.store
    return dr.run_recovery(
        RESTORE_ID,
        inputs=world.inputs(),
        store=store,
        read_clock=clock_at(NOW),
    )


def recovered_state(world):
    """The state that the ledger produces from the bundle, without a target."""
    events = tuple(world.ledger.events)
    return dr.apply_ledger_events(dr.state_from_bundle(world.bundle), events)


def assert_no_chained_exception(error):
    assert error.__context__ is None
    assert error.__cause__ is None


def verify_retained_envelopes_open(world):
    """Open every retained envelope with the provider and compare the plaintext."""
    versions = world.bundle.records + world.bundle.history
    for version in versions:
        location = version.location
        plaintext = open_field(
            world.key_provider,
            version.envelope,
            scope_id=location.scope_id,
            field=location.field,
            record_id=location.record_id,
            revision=version.revision,
        )
        expected = world.plaintexts[
            (location.field, location.record_id, version.revision)
        ]
        assert plaintext == expected


def count_removed(counts, resource_id):
    for item in counts:
        if item.resource_id == resource_id:
            return item.count
    return 0


# Full recovery and key availability


def test_full_recovery_completes_and_allows_traffic():
    world = standard_world()

    checkpoint = run_all(world)

    assert checkpoint.completed_steps == rc.STEP_ORDER
    assert checkpoint.generation == STEP_COUNT
    assert world.gate.is_isolated() is False
    assert world.gate.allow_calls == 1


def test_full_recovery_keeps_old_and_rewrapped_envelopes_readable():
    world = standard_world()
    kek_versions = []
    for version in world.bundle.records + world.bundle.history:
        kek_versions.append(version.envelope.wrapped.kek_version)
    assert 1 in kek_versions
    assert 2 in kek_versions

    run_all(world)

    verify_retained_envelopes_open(world)


def test_data_target_holds_the_decisions_after_full_recovery():
    world = standard_world()

    run_all(world)

    state = world.data_target.read_state()
    for version in state.records + state.history:
        assert version.location.record_id != 2
    active_users = []
    for account in state.accounts:
        if account.is_active:
            active_users.append(account.user_id)
    assert active_users == [1, 3]
    assert count_removed(state.removed_records, aad.RESOURCE_CLIENT) == 1
    assert count_removed(state.removed_history, aad.RESOURCE_CLIENT) == 2


def test_missing_kek_version_is_rejected_at_key_check():
    world = standard_world()
    position = index_of(world.records, aad.CLIENT_FIRST_NAME, 3, 3)
    old_version = world.records[position]
    wrapped = WrappedDataKey(
        provider_id=DEV_PROVIDER_ID,
        kek_id=BIZ_KEK,
        kek_version=9,
        wrapped_key=old_version.envelope.wrapped.wrapped_key,
    )
    envelope = dataclasses.replace(old_version.envelope, wrapped=wrapped)
    world.records[position] = dataclasses.replace(old_version, envelope=envelope)

    blockers = None
    try:
        run_steps(world, 3)
    except RecoveryRejectedError as error:
        blockers = error.blockers

    assert blockers == (dr.BLOCKER_KEY_UNAVAILABLE,)
    assert world.gate.is_isolated() is True


def test_missing_registry_entry_is_rejected():
    world = standard_world()
    entries = []
    for entry in default_entries():
        if entry.kek_version == 1 and entry.kek_id == BIZ_KEK:
            continue
        entries.append(entry)
    world.registry = make_registry(tuple(entries))

    assert step_blockers_after(world, 2) == (dr.BLOCKER_KEY_UNAVAILABLE,)
    assert world.gate.is_isolated() is True


@pytest.mark.parametrize("key_state", ["disabled", "destroyed"])
def test_disabled_or_destroyed_key_is_rejected(key_state):
    world = standard_world()
    entries = []
    for entry in default_entries():
        if entry.kek_version == 1 and entry.kek_id == BIZ_KEK:
            entry = make_entry(
                kek_id=BIZ_KEK,
                kek_version=1,
                key_purpose=BUSINESS,
                key_state=key_state,
            )
        entries.append(entry)
    world.registry = make_registry(tuple(entries))

    blockers = None
    try:
        run_steps(world, 3)
    except RecoveryRejectedError as error:
        blockers = error.blockers

    assert blockers == (dr.BLOCKER_KEY_UNAVAILABLE,)
    assert world.gate.is_isolated() is True


def test_missing_scope_binding_is_rejected():
    world = standard_world()
    world.target = make_target(bindings=())

    blockers = step_blockers_after(world, 1)

    assert dr.BLOCKER_SCOPE_BINDINGS in blockers
    assert dr.BLOCKER_UNBOUND_SCOPE in blockers
    assert world.gate.is_isolated() is True


def test_extra_scope_binding_is_rejected():
    world = standard_world()
    world.bundle_bindings.append(rb.ScopeBinding(organization_id=2, scope_id=SCOPE_TWO))

    blockers = step_blockers_after(world, 1)

    assert blockers == (dr.BLOCKER_SCOPE_BINDINGS,)
    assert world.gate.is_isolated() is True


def test_remapped_scope_binding_is_rejected():
    world = standard_world()
    world.target = make_target(
        bindings=(rb.ScopeBinding(organization_id=1, scope_id=SCOPE_TWO),)
    )

    blockers = step_blockers_after(world, 1)

    assert dr.BLOCKER_SCOPE_BINDINGS in blockers
    assert dr.BLOCKER_UNBOUND_SCOPE in blockers
    assert world.gate.is_isolated() is True


def test_provider_of_another_environment_is_rejected():
    world = standard_world()
    world.key_provider = DevKeyProvider(
        keyring=DevKeyring(environment="development", keys=recovery_keys())
    )

    blockers = step_blockers_after(world, 2)

    assert dr.BLOCKER_PROVIDER_NOT_APPROVED in blockers
    assert world.gate.is_isolated() is True


def test_production_target_without_approved_provider_is_rejected():
    world = standard_world()
    world.source_environment = ENVIRONMENT_PRODUCTION
    world.target = make_target(environment=ENVIRONMENT_PRODUCTION)
    world.registry = KeyRegistry(
        environment=ENVIRONMENT_PRODUCTION,
        entries=default_entries(provider_id=FAKE_KMS_PROVIDER_ID),
    )
    world.ledger.environment = ENVIRONMENT_PRODUCTION
    world.ledger.reattest()

    blockers = step_blockers_after(world, 2)

    assert dr.BLOCKER_PROVIDER_NOT_APPROVED in blockers
    assert world.gate.is_isolated() is True


# Ledger validation


def test_missing_ledger_is_rejected():
    world = standard_world()
    world.ledger.fail_reads = True

    assert step_blockers_after(world, 1) == (dr.BLOCKER_LEDGER_UNREADABLE,)
    assert world.gate.is_isolated() is True


def test_malformed_ledger_is_rejected():
    world = standard_world()
    world.ledger.malformed = True

    assert step_blockers_after(world, 1) == (rl.BLOCKER_LEDGER_MALFORMED,)


def test_tampered_event_breaks_the_chain():
    world = standard_world()
    original = world.ledger.events[0]
    world.ledger.events[0] = dataclasses.replace(original, record_id=5)

    blockers = step_blockers_after(world, 1)

    assert rl.BLOCKER_LEDGER_CHAIN in blockers
    assert rl.BLOCKER_LEDGER_ATTESTATION in blockers


def test_sequence_gap_is_rejected():
    world = standard_world()
    world.ledger = FakeLedgerSource(signer=world.ledger_signer)
    for sequence in (1, 2, 4):
        event = make_event(
            sequence,
            10 * sequence,
            event_type=rl.EVENT_ACCOUNT_ACCESS_REVOKED,
            user_id=sequence,
        )
        world.ledger.append(event)

    blockers = step_blockers_after(world, 1)

    assert rl.BLOCKER_LEDGER_SEQUENCE in blockers


def test_time_order_break_is_rejected():
    world = standard_world()
    world.revoke_account(3, 5)

    blockers = step_blockers_after(world, 1)

    assert rl.BLOCKER_LEDGER_ORDER in blockers


def test_stale_ledger_is_rejected():
    world = standard_world()
    world.ledger.set_coverage(covers_until=NOW - timedelta(hours=2))

    blockers = step_blockers_after(world, 1)

    assert rl.BLOCKER_LEDGER_STALE in blockers


def test_stale_attestation_is_rejected():
    world = standard_world()
    world.ledger.set_coverage(
        covers_until=NOW - timedelta(hours=3),
        attested_at=NOW - timedelta(hours=2),
    )

    blockers = step_blockers_after(world, 1)

    assert rl.BLOCKER_LEDGER_STALE in blockers


def test_ledger_before_restore_point_lacks_coverage():
    world = standard_world()
    world.set_restore_point(datetime(2026, 12, 1, 11, 58, tzinfo=UTC))
    world.ledger.set_coverage(covers_until=datetime(2026, 12, 1, 11, 57, tzinfo=UTC))

    blockers = step_blockers_after(world, 1)

    assert rl.BLOCKER_LEDGER_COVERAGE in blockers


def test_event_after_coverage_lacks_coverage():
    world = standard_world()
    world.ledger.set_coverage(covers_until=NOW - timedelta(minutes=1))
    world.revoke_account(3, 12 * 60)

    blockers = step_blockers_after(world, 1)

    assert rl.BLOCKER_LEDGER_COVERAGE in blockers


def test_genuine_attestation_before_isolation_lacks_coverage():
    # Signed by the custodian, after the restore point and within the age
    # limit, but before the traffic was isolated.
    world = standard_world()
    world.ledger.set_coverage(covers_until=NOW - timedelta(minutes=1))

    blockers = step_blockers_after(world, 1)

    assert blockers == (rl.BLOCKER_LEDGER_COVERAGE,)


def test_future_event_is_rejected():
    world = standard_world()
    world.revoke_account(3, 13 * 60)

    blockers = step_blockers_after(world, 1)

    assert rl.BLOCKER_LEDGER_FUTURE in blockers


def test_ledger_of_another_environment_is_rejected():
    world = standard_world()
    world.ledger.environment = "staging"
    world.ledger.reattest()

    blockers = step_blockers_after(world, 1)

    assert rl.BLOCKER_LEDGER_ENVIRONMENT in blockers


def test_unsigned_empty_ledger_attestation_is_rejected():
    world = World()
    world.ledger.attestation = dataclasses.replace(
        world.ledger.attestation, tag=b""
    )

    blockers = step_blockers_after(world, 1)

    assert blockers == (rl.BLOCKER_LEDGER_UNAUTHENTICATED,)


def test_empty_ledger_attested_with_wrong_key_is_rejected():
    world = World()
    world.ledger.attestation = sign_ledger_attestation(
        rl.DevHmacVerifier(key=WRONG_KEY),
        environment=ENVIRONMENT,
        version=0,
        head_digest=rl.GENESIS_DIGEST,
        attested_at=ATTESTED_AT,
        covers_until=LEDGER_COVERS_UNTIL,
    )

    blockers = step_blockers_after(world, 1)

    assert blockers == (rl.BLOCKER_LEDGER_UNAUTHENTICATED,)


def test_truncated_chain_with_unsigned_attestation_is_rejected():
    world = standard_world()
    truncated = tuple(world.ledger.events[:1])
    world.ledger.events = list(truncated)
    world.ledger.stored_version = 1
    world.ledger.stored_head = rl.compute_head_digest(truncated)
    world.ledger.attestation = dataclasses.replace(
        world.ledger.attestation,
        version=1,
        head_digest=world.ledger.stored_head,
        tag=b"",
    )

    blockers = step_blockers_after(world, 1)

    assert rl.BLOCKER_LEDGER_UNAUTHENTICATED in blockers


def test_truncated_chain_with_wrong_key_attestation_is_rejected():
    world = standard_world()
    truncated = tuple(world.ledger.events[:1])
    world.ledger.events = list(truncated)
    world.ledger.stored_version = 1
    world.ledger.stored_head = rl.compute_head_digest(truncated)
    world.ledger.attestation = sign_ledger_attestation(
        rl.DevHmacVerifier(key=WRONG_KEY),
        environment=ENVIRONMENT,
        version=1,
        head_digest=world.ledger.stored_head,
        attested_at=ATTESTED_AT,
        covers_until=LEDGER_COVERS_UNTIL,
    )

    blockers = step_blockers_after(world, 1)

    assert rl.BLOCKER_LEDGER_UNAUTHENTICATED in blockers


def test_coverage_before_restore_point_with_valid_signature_is_rejected():
    world = standard_world()
    world.ledger.set_coverage(covers_until=RESTORE_POINT - timedelta(minutes=1))

    blockers = step_blockers_after(world, 1)

    assert rl.BLOCKER_LEDGER_COVERAGE in blockers


def test_attestation_for_another_environment_is_rejected():
    world = standard_world()
    world.ledger.attestation = sign_ledger_attestation(
        world.ledger_signer,
        environment="staging",
        version=world.ledger.stored_version,
        head_digest=world.ledger.stored_head,
        attested_at=ATTESTED_AT,
        covers_until=LEDGER_COVERS_UNTIL,
    )

    blockers = step_blockers_after(world, 1)

    assert rl.BLOCKER_LEDGER_ENVIRONMENT in blockers


def test_ledger_verifier_above_the_age_limit_is_refused():
    world = standard_world()

    with pytest.raises(ValueError):
        dataclasses.replace(
            world.inputs(), max_ledger_age=timedelta(hours=25)
        )


# Deletion, revocation and sessions


def test_deleted_record_loses_current_and_history_versions():
    world = standard_world()

    state = recovered_state(world)

    for version in state.records:
        assert version.location.record_id != 2
    for version in state.history:
        assert version.location.record_id != 2
    assert count_removed(state.removed_records, aad.RESOURCE_CLIENT) == 1
    assert count_removed(state.removed_history, aad.RESOURCE_CLIENT) == 2


def test_revoked_account_and_its_sessions_are_inactive():
    world = standard_world()

    state = recovered_state(world)

    for account in state.accounts:
        if account.user_id == 2:
            assert account.is_active is False
        if account.user_id == 1:
            assert account.is_active is True
    for session in state.sessions:
        assert session.is_active is False


def test_session_not_revoked_by_the_ledger_is_inactive_after_recovery():
    world = standard_world()

    run_all(world)

    state = world.data_target.read_state()
    for session in state.sessions:
        assert session.is_active is False
    for account in state.accounts:
        if account.user_id == 1:
            assert account.is_active is True


def test_applying_ledger_events_twice_gives_the_same_state():
    world = standard_world()
    events = tuple(world.ledger.events)
    once = dr.apply_ledger_events(dr.state_from_bundle(world.bundle), events)

    twice = dr.apply_ledger_events(once, events)

    assert twice == once


def test_event_for_missing_record_changes_nothing():
    world = standard_world()
    applied = dr.apply_ledger_events(
        dr.state_from_bundle(world.bundle), tuple(world.ledger.events)
    )
    world.delete_client(99, 40)

    state = dr.apply_ledger_events(applied, tuple(world.ledger.events))

    assert state == applied


def test_target_that_ignores_decisions_is_rejected_at_ledger_step():
    world = standard_world()

    class IgnoringTarget(dr.InMemoryRestoredDataTarget):
        def apply_decisions(self, **decisions):
            return None

    world.data_target = IgnoringTarget(endpoint_id=ENDPOINT_ID, bundle=world.bundle)
    run_steps(world, 3)

    blockers = step_blockers(world)

    assert blockers == (dr.BLOCKER_TARGET_STATE,)
    assert world.gate.is_isolated() is True


# Data target tampering


def tamper_target(world, kind):
    """Change the restored data behind the protocol's back."""
    state = world.data_target.read_state()
    if kind == "readd-record":
        version = world.bundle.records[index_of(world.bundle.records, aad.CLIENT_FIRST_NAME, 2, 3)]
        changed = dataclasses.replace(state, records=state.records + (version,))
    else:
        accounts = []
        for account in state.accounts:
            accounts.append(dataclasses.replace(account, is_active=True))
        changed = dataclasses.replace(state, accounts=tuple(accounts))
    world.data_target._state = changed


@pytest.mark.parametrize("kind", ["readd-record", "reactivate-account"])
@pytest.mark.parametrize("stage", [4, 7])
def test_tampered_data_target_is_rejected_and_traffic_stays_closed(kind, stage):
    world = standard_world()
    run_steps(world, stage)
    tamper_target(world, kind)

    blockers = step_blockers(world)

    assert blockers == (dr.BLOCKER_TARGET_STATE,)
    assert world.gate.allow_calls == 0
    assert world.gate.is_isolated() is True


# Invalid bundle and attestation


def bundle_with_first_count_changed(world):
    """Return the bundle with one manifest record count changed by one."""
    counts = list(world.bundle.manifest.record_counts)
    counts[0] = rb.ResourceCount(
        resource_id=counts[0].resource_id, count=counts[0].count + 1
    )
    manifest = dataclasses.replace(world.bundle.manifest, record_counts=tuple(counts))
    return dataclasses.replace(world.bundle, manifest=manifest)


def inputs_for_bundle(world, bundle):
    """Return the inputs for a bundle that the custodian attested again."""
    attestation = sign_backup_attestation(
        world.backup_signer,
        environment=world.source_environment,
        backup_id=BACKUP_ID,
        restore_point=bundle.restore_point,
        bundle_digest=rb.compute_bundle_digest(bundle),
    )
    return dataclasses.replace(
        world.inputs(), bundle=bundle, backup_attestation=attestation
    )


def blockers_for_inputs(world, inputs, *, now=NOW):
    """Run one step with the given inputs. Return its blockers."""
    try:
        dr.run_recovery_step(RESTORE_ID, inputs=inputs, store=world.store, now=now)
    except RecoveryRejectedError as error:
        return error.blockers
    pytest.fail("the step was accepted but a rejection was expected")


def blockers_of_validation_after_isolation(world, inputs):
    """Isolate with the given inputs, then return the blockers of validation.

    Isolation binds the checkpoint to the inputs, so the validation runs
    against the same bundle, as a real restart would.
    """
    dr.run_recovery_step(RESTORE_ID, inputs=inputs, store=world.store, now=NOW)
    return blockers_for_inputs(world, inputs)


def test_changed_manifest_counts_with_old_attestation_are_rejected():
    world = standard_world()
    changed = bundle_with_first_count_changed(world)
    stale = dataclasses.replace(world.inputs(), bundle=changed)

    blockers = blockers_of_validation_after_isolation(world, stale)

    assert dr.BLOCKER_BACKUP_ATTESTATION in blockers
    assert dr.BLOCKER_MANIFEST_COUNT in blockers


def test_changed_manifest_counts_with_new_attestation_are_rejected():
    world = standard_world()
    changed = bundle_with_first_count_changed(world)

    blockers = blockers_of_validation_after_isolation(
        world, inputs_for_bundle(world, changed)
    )

    assert blockers == (dr.BLOCKER_MANIFEST_COUNT,)


def test_changed_account_with_original_attestation_is_rejected():
    world = standard_world()
    original = world.backup_attestation()
    world.accounts[1] = dataclasses.replace(world.accounts[1], role="administrator")
    world.frozen_attestation = original

    assert step_blockers_after(world, 1) == (dr.BLOCKER_BACKUP_ATTESTATION,)


def test_flipped_account_status_with_original_attestation_is_rejected():
    world = standard_world()
    original = world.backup_attestation()
    world.accounts[0] = dataclasses.replace(world.accounts[0], is_active=False)
    world.frozen_attestation = original

    assert step_blockers_after(world, 1) == (dr.BLOCKER_BACKUP_ATTESTATION,)


def test_attestation_signed_with_wrong_key_is_unauthenticated():
    world = standard_world()
    world.frozen_attestation = sign_backup_attestation(
        rl.DevHmacVerifier(key=WRONG_KEY),
        environment=ENVIRONMENT,
        backup_id=BACKUP_ID,
        restore_point=RESTORE_POINT,
        bundle_digest=rb.compute_bundle_digest(world.bundle),
    )

    assert step_blockers_after(world, 1) == (dr.BLOCKER_BACKUP_UNAUTHENTICATED,)


def test_same_verifier_for_ledger_and_backup_is_rejected():
    world = standard_world()
    run_steps(world, 1)
    shared = world.backup_verifier
    inputs = dataclasses.replace(world.inputs(), ledger_verifier=shared)

    blockers = blockers_for_inputs(world, inputs)

    assert dr.BLOCKER_VERIFIERS_NOT_SEPARATE in blockers
    assert world.gate.is_isolated() is True


def test_duplicate_record_entry_is_rejected():
    world = standard_world()
    world.records.append(world.records[0])

    blockers = step_blockers_after(world, 1)

    assert dr.BLOCKER_BUNDLE_DUPLICATE in blockers


def test_restore_point_in_future_is_rejected():
    world = standard_world()
    world.set_restore_point(NOW + timedelta(hours=1))

    blockers = step_blockers_after(world, 1)

    assert dr.BLOCKER_RESTORE_POINT_FUTURE in blockers


def test_tampered_payload_is_rejected_by_the_backup_attestation():
    world = standard_world()
    original = world.backup_attestation()
    position = index_of(world.records, aad.CLIENT_FIRST_NAME, 1, 3)
    version = world.records[position]
    payload = bytearray(version.envelope.payload)
    payload[-1] = payload[-1] ^ 1
    envelope = dataclasses.replace(version.envelope, payload=bytes(payload))
    world.records[position] = dataclasses.replace(version, envelope=envelope)
    world.frozen_attestation = original

    assert step_blockers_after(world, 1) == (dr.BLOCKER_BACKUP_ATTESTATION,)


def test_tampered_payload_with_fresh_attestation_is_unreadable():
    world = standard_world()
    position = index_of(world.records, aad.CLIENT_FIRST_NAME, 1, 3)
    version = world.records[position]
    payload = bytearray(version.envelope.payload)
    payload[-1] = payload[-1] ^ 1
    envelope = dataclasses.replace(version.envelope, payload=bytes(payload))
    world.records[position] = dataclasses.replace(version, envelope=envelope)

    run_steps(world, 4)
    blockers = step_blockers(world)

    assert blockers == (dr.BLOCKER_ENVELOPE_UNREADABLE,)
    assert world.gate.is_isolated() is True


def test_moved_record_location_is_unreadable():
    world = standard_world()
    position = index_of(world.records, aad.CLIENT_FIRST_NAME, 1, 3)
    version = world.records[position]
    location = rb.StoredLocation(
        scope_id=SCOPE_ONE, field=aad.CLIENT_FIRST_NAME, record_id=9
    )
    world.records[position] = dataclasses.replace(version, location=location)

    run_steps(world, 4)
    blockers = step_blockers(world)

    assert blockers == (dr.BLOCKER_ENVELOPE_UNREADABLE,)


# Interruption, restart and repetition


def test_interrupted_run_resumes_in_a_new_invocation():
    world = standard_world()
    run_steps(world, 3)
    before = world.store.read_checkpoint(RESTORE_ID)
    assert before.generation == 3

    world.restart()
    checkpoint = run_all(world)

    assert checkpoint.completed_steps == rc.STEP_ORDER
    assert checkpoint.generation == STEP_COUNT
    assert world.gate.is_isolated() is False
    assert world.gate.allow_calls == 1


def test_crash_between_approval_and_opening_opens_traffic_once():
    world = standard_world()
    run_steps(world, 7)
    world.restart()

    checkpoint = run_all(world)

    assert checkpoint.generation == STEP_COUNT
    assert world.gate.allow_calls == 1
    assert world.gate.is_isolated() is False


def test_completed_run_rerun_never_calls_the_gate():
    world = standard_world()
    first = run_all(world)
    calls_before = world.gate.total_calls()
    allowed_before = world.gate.allow_calls

    second = run_all(world)

    assert second == first
    assert world.gate.total_calls() == calls_before
    assert world.gate.allow_calls == allowed_before
    assert world.gate.is_isolated() is False


def test_write_conflict_is_rejected_and_traffic_stays_isolated():
    world = standard_world()
    conflicting = ConflictingStore(world.store)

    blockers = step_blockers(world, store=conflicting)

    assert blockers == (dr.BLOCKER_CHECKPOINT_CONFLICT,)
    assert world.gate.is_isolated() is True
    assert world.store.read_checkpoint(RESTORE_ID) is None


def test_write_conflict_at_approval_keeps_traffic_isolated():
    world = standard_world()
    run_steps(world, 6)

    blockers = step_blockers(world, store=ConflictingStore(world.store))

    assert blockers == (dr.BLOCKER_CHECKPOINT_CONFLICT,)
    assert world.gate.allow_calls == 0
    assert world.gate.is_isolated() is True
    assert world.store.read_checkpoint(RESTORE_ID).generation == 6


def test_store_failure_at_approval_keeps_traffic_isolated():
    world = standard_world()
    run_steps(world, 6)

    with pytest.raises(RuntimeError):
        step_blockers(world, store=BrokenStore(world.store))

    assert world.gate.allow_calls == 0
    assert world.gate.is_isolated() is True
    assert world.store.read_checkpoint(RESTORE_ID).generation == 6


def test_store_failure_at_opening_closes_the_gate_again():
    world = standard_world()
    run_steps(world, 7)

    with pytest.raises(RuntimeError):
        step_blockers(world, store=BrokenStore(world.store))

    assert world.gate.allow_calls == 1
    assert world.gate.is_isolated() is True
    assert world.store.read_checkpoint(RESTORE_ID).generation == 7


class ScriptedStore(rc.InMemoryCheckpointStore):
    """A store that answers reads from a script and always loses the write.

    The last scripted answer repeats. Used to simulate another run that won
    the race between the write and the second read.
    """

    def __init__(self, reads):
        super().__init__()
        self._reads = list(reads)

    def read_checkpoint(self, restore_id):
        if len(self._reads) > 1:
            return self._reads.pop(0)
        return self._reads[0]

    def compare_and_set(self, restore_id, *, expected_generation, checkpoint):
        return False


def test_lost_write_at_opening_without_winner_closes_the_gate():
    world = standard_world()
    run_steps(world, 7)

    blockers = step_blockers(world, store=ConflictingStore(world.store))

    assert blockers == (dr.BLOCKER_CHECKPOINT_CONFLICT,)
    assert world.gate.allow_calls == 1
    assert world.gate.is_isolated() is True
    assert world.store.read_checkpoint(RESTORE_ID).generation == 7


def test_lost_write_at_opening_with_winner_that_opened_keeps_traffic_open():
    world = standard_world()
    run_steps(world, 7)
    before_open = world.store.read_checkpoint(RESTORE_ID)
    run_step(world)
    opened = world.store.read_checkpoint(RESTORE_ID)
    world.gate.isolate()

    blockers = step_blockers(world, store=ScriptedStore([before_open, opened]))

    assert blockers == (dr.BLOCKER_CHECKPOINT_CONFLICT,)
    assert world.gate.allow_calls == 2
    assert world.gate.is_isolated() is False


def test_lost_write_at_opening_with_winner_that_did_not_open_closes_the_gate():
    world = standard_world()
    run_steps(world, 7)
    before_open = world.store.read_checkpoint(RESTORE_ID)

    blockers = step_blockers(world, store=ScriptedStore([before_open, before_open]))

    assert blockers == (dr.BLOCKER_CHECKPOINT_CONFLICT,)
    assert world.gate.is_isolated() is True


def test_stale_invocation_after_completion_does_not_touch_the_gate():
    world = standard_world()
    run_all(world)
    calls_before = world.gate.total_calls()
    world.add_account(4, role="caregiver")

    blockers = step_blockers(world)

    assert blockers == (rc.BLOCKER_CHECKPOINT_BINDING,)
    assert world.gate.total_calls() == calls_before
    assert world.gate.is_isolated() is False


def test_earlier_invocation_after_completion_does_not_touch_the_gate():
    world = standard_world()
    run_all(world)
    calls_before = world.gate.total_calls()

    blockers = step_blockers(world, now=NOW - timedelta(minutes=1))

    assert blockers == (dr.BLOCKER_TIME_REGRESSION,)
    assert world.gate.total_calls() == calls_before
    assert world.gate.is_isolated() is False


def test_evidence_changed_between_approval_and_opening_is_rejected():
    world = standard_world()
    run_steps(world, 7)
    world.evidence = make_evidence(iam_verified=False)

    blockers = step_blockers(world)

    assert blockers == (dr.BLOCKER_EVIDENCE_MISSING,)
    assert world.gate.allow_calls == 0
    assert world.gate.is_isolated() is True


def test_shuffled_target_state_is_accepted():
    world = standard_world()
    run_steps(world, 4)
    state = world.data_target.read_state()
    world.data_target._state = dataclasses.replace(
        state,
        records=tuple(reversed(state.records)),
        history=tuple(reversed(state.history)),
        accounts=tuple(reversed(state.accounts)),
        sessions=tuple(reversed(state.sessions)),
    )

    checkpoint = run_all(world)

    assert checkpoint.completed_steps == rc.STEP_ORDER
    assert world.gate.is_isolated() is False


def test_two_verifiers_with_the_same_key_are_not_separate():
    world = standard_world()
    run_steps(world, 1)
    inputs = dataclasses.replace(
        world.inputs(), backup_verifier=rl.DevHmacVerifier(key=LEDGER_KEY)
    )

    blockers = blockers_for_inputs(world, inputs)

    assert dr.BLOCKER_VERIFIERS_NOT_SEPARATE in blockers
    assert world.gate.is_isolated() is True


class IsolateFailingGate(CountingGate):
    """A gate whose isolate switch fails with an OS error once armed."""

    def __init__(self, endpoint_id=ENDPOINT_ID):
        super().__init__(endpoint_id=endpoint_id)
        self.armed = False

    def isolate(self):
        if self.armed:
            raise OSError("traffic switch did not answer")
        super().isolate()


def test_failing_isolate_during_failure_path_keeps_the_original_rejection():
    world = standard_world()
    run_steps(world, 6)
    gate = IsolateFailingGate(endpoint_id=ENDPOINT_ID)
    gate.isolate()
    gate.armed = True
    world.gate = gate

    blockers = step_blockers(world, now=LATE)

    assert rl.BLOCKER_LEDGER_STALE in blockers
    assert world.gate.is_isolated() is True


def test_gate_opened_externally_during_a_middle_step_is_rejected():
    world = standard_world()
    run_steps(world, 3)
    world.gate.open_for_test()

    blockers = step_blockers(world)

    assert blockers == (dr.BLOCKER_GATE_NOT_ISOLATED,)
    assert world.gate.is_isolated() is True


def test_gate_of_another_endpoint_is_never_touched():
    world = standard_world()
    world.gate = CountingGate(endpoint_id=OTHER_ENDPOINT_ID)

    blockers = step_blockers(world)

    assert blockers == (dr.BLOCKER_GATE_ENDPOINT,)
    assert world.gate.isolate_calls == 0
    assert world.gate.allow_calls == 0


def test_time_before_the_last_step_is_rejected():
    world = standard_world()
    run_steps(world, 1)

    blockers = step_blockers(world, now=NOW - timedelta(minutes=1))

    assert blockers == (dr.BLOCKER_TIME_REGRESSION,)


# Checkpoint binding


def test_changed_bundle_with_existing_checkpoint_is_rejected():
    world = standard_world()
    run_steps(world, 2)
    world.add_account(4, role="caregiver")

    blockers = step_blockers(world)

    assert blockers == (rc.BLOCKER_CHECKPOINT_BINDING,)


def test_changed_registry_with_existing_checkpoint_is_rejected():
    world = standard_world()
    run_steps(world, 2)
    world.registry = disabled_v1_registry()

    blockers = step_blockers(world)

    assert blockers == (rc.BLOCKER_CHECKPOINT_BINDING,)


def test_changed_endpoint_with_existing_checkpoint_is_rejected():
    world = standard_world()
    run_steps(world, 2)
    world.target = make_target(endpoint_id=OTHER_ENDPOINT_ID)
    world.evidence = make_evidence(endpoint_id=OTHER_ENDPOINT_ID)

    blockers = step_blockers(world)

    assert blockers == (rc.BLOCKER_CHECKPOINT_BINDING,)


def test_changed_ledger_with_existing_checkpoint_is_rejected():
    world = standard_world()
    run_steps(world, 3)
    world.revoke_account(3, 30)

    blockers = step_blockers(world)

    assert blockers == (dr.BLOCKER_LEDGER_BINDING,)
    assert world.gate.is_isolated() is True


def test_checkpoint_from_store_with_wrong_restore_id_is_invalid():
    world = standard_world()
    checkpoint = run_steps(world, 1)
    other = dataclasses.replace(checkpoint, restore_id="restore-2")

    class WrongIdStore(rc.InMemoryCheckpointStore):
        def read_checkpoint(self, restore_id):
            return other

    blockers = step_blockers(world, store=WrongIdStore())

    assert blockers == (dr.BLOCKER_CHECKPOINT_INVALID,)


# Reconciliation


def test_history_without_record_is_rejected():
    world = standard_world()
    position = index_of(world.records, aad.CLIENT_FIRST_NAME, 3, 3)
    del world.records[position]

    blockers = step_blockers_after(world, 5)

    assert blockers == (dr.BLOCKER_HISTORY_ORPHAN,)


def test_non_contiguous_revisions_are_rejected():
    world = standard_world()
    position = index_of(world.history, aad.CLIENT_FIRST_NAME, 1, 1)
    del world.history[position]

    blockers = step_blockers_after(world, 5)

    assert blockers == (dr.BLOCKER_REVISION_GAP,)


# Premature key deletion


def make_inventory(entry, retained, *, observed_state="disabled"):
    counts = []
    for category in ret.REFERENCE_CATEGORIES:
        if category == ret.CATEGORY_RETAINED_BACKUPS:
            counts.append(retained)
        else:
            counts.append(
                ret.ReferenceCount(category=category, count=0, is_complete=True)
            )
    return ret.ReferenceInventory(
        environment=ENVIRONMENT,
        backend_reference=entry.backend_reference,
        observed_key_state=observed_state,
        provider_id=entry.provider_id,
        kek_id=entry.kek_id,
        kek_version=entry.kek_version,
        counts=tuple(counts),
    )


def count_old_versions(world):
    """Count the business versions that still use the old key version."""
    total = 0
    for version in world.bundle.records + world.bundle.history:
        wrapped = version.envelope.wrapped
        if wrapped.kek_id == BIZ_KEK and wrapped.kek_version == 1:
            total = total + 1
    return total


def catalog_of(*backup_ids, environment=ENVIRONMENT):
    return ret.RetainedBackupCatalog(environment=environment, backup_ids=tuple(backup_ids))


def test_disabled_key_used_by_retained_backup_blocks_destruction():
    world = standard_world()
    registry = disabled_v1_registry()
    entry = find_entry(registry, BIZ_KEK, 1)

    retained = ret.count_retained_backup_references(
        registry=registry,
        entry=entry,
        catalog=catalog_of(BACKUP_ID),
        bundles=[world.bundle],
    )
    inventory = make_inventory(entry, retained)

    assert retained.count == count_old_versions(world)
    assert retained.count > 0
    assert ret.BLOCKER_REFERENCES in ret.find_destruction_blockers(
        registry=registry, entry=entry, inventory=inventory
    )
    with pytest.raises(ret.KeyDestructionBlockedError):
        ret.require_destruction_allowed(
            registry=registry, entry=entry, inventory=inventory
        )


def test_disabled_key_without_retained_references_is_not_blocked():
    registry = disabled_v1_registry()
    entry = find_entry(registry, BIZ_KEK, 1)

    retained = ret.count_retained_backup_references(
        registry=registry,
        entry=entry,
        catalog=catalog_of(),
        bundles=[],
    )
    inventory = make_inventory(entry, retained)

    assert retained.count == 0
    assert retained.is_complete is True
    assert ret.find_destruction_blockers(
        registry=registry, entry=entry, inventory=inventory
    ) == ()
    ret.require_destruction_allowed(
        registry=registry, entry=entry, inventory=inventory
    )


def test_missing_catalogued_backup_makes_the_count_incomplete():
    world = standard_world()
    registry = make_registry()
    entry = find_entry(registry, BIZ_KEK, 1)

    retained = ret.count_retained_backup_references(
        registry=registry,
        entry=entry,
        catalog=catalog_of(BACKUP_ID, "backup-2"),
        bundles=[world.bundle],
    )

    assert retained.is_complete is False
    assert retained.count is None


def test_extra_backup_makes_the_count_incomplete():
    world = standard_world()
    registry = make_registry()
    entry = find_entry(registry, BIZ_KEK, 1)
    extra = dataclasses.replace(world.bundle, backup_id="backup-2")

    retained = ret.count_retained_backup_references(
        registry=registry,
        entry=entry,
        catalog=catalog_of(BACKUP_ID),
        bundles=[world.bundle, extra],
    )

    assert retained.is_complete is False


def test_backup_of_another_environment_makes_the_count_incomplete():
    world = standard_world()
    registry = make_registry()
    entry = find_entry(registry, BIZ_KEK, 1)
    staging = world.bundle
    staging = dataclasses.replace(staging, source_environment="staging")

    retained = ret.count_retained_backup_references(
        registry=registry,
        entry=entry,
        catalog=catalog_of(BACKUP_ID),
        bundles=[staging],
    )

    assert retained.is_complete is False


def test_explicit_empty_catalog_gives_a_complete_zero_count():
    registry = make_registry()
    entry = find_entry(registry, BIZ_KEK, 1)

    retained = ret.count_retained_backup_references(
        registry=registry,
        entry=entry,
        catalog=catalog_of(),
        bundles=[],
    )

    assert retained.count == 0
    assert retained.is_complete is True


def test_incomplete_count_keeps_destruction_blocked():
    world = standard_world()
    registry = disabled_v1_registry()
    entry = find_entry(registry, BIZ_KEK, 1)
    retained = ret.count_retained_backup_references(
        registry=registry,
        entry=entry,
        catalog=catalog_of(BACKUP_ID, "backup-2"),
        bundles=[world.bundle],
    )
    inventory = make_inventory(entry, retained)

    with pytest.raises(ret.KeyDestructionBlockedError):
        ret.require_destruction_allowed(
            registry=registry, entry=entry, inventory=inventory
        )


def test_unknown_backup_value_makes_the_count_unknown():
    registry = make_registry()
    entry = find_entry(registry, BIZ_KEK, 1)

    retained = ret.count_retained_backup_references(
        registry=registry,
        entry=entry,
        catalog=catalog_of(BACKUP_ID),
        bundles=["not-a-bundle"],
    )

    assert retained.count is None
    assert retained.is_complete is False


# Approval and traffic


def test_ledger_stale_just_before_approval_blocks_traffic():
    world = standard_world()
    run_steps(world, 6)

    blockers = step_blockers(world, now=LATE)

    assert rl.BLOCKER_LEDGER_STALE in blockers
    assert world.gate.allow_calls == 0
    assert world.gate.is_isolated() is True


def test_gate_opened_before_approval_blocks_traffic():
    world = standard_world()
    run_steps(world, 6)
    world.gate.open_for_test()

    blockers = step_blockers(world)

    assert blockers == (dr.BLOCKER_GATE_NOT_ISOLATED,)
    assert world.gate.allow_calls == 0


def test_no_traffic_is_allowed_before_the_last_step():
    world = standard_world()

    run_steps(world, 6)

    assert world.gate.allow_calls == 0
    assert world.gate.is_isolated() is True


def test_missing_control_plane_evidence_is_rejected():
    world = standard_world()
    world.evidence = make_evidence(iam_verified=False)

    assert step_blockers_after(world, 1) == (dr.BLOCKER_EVIDENCE_MISSING,)


def test_control_plane_evidence_for_another_endpoint_is_rejected():
    world = standard_world()
    world.evidence = make_evidence(endpoint_id=OTHER_ENDPOINT_ID)

    assert step_blockers_after(world, 1) == (dr.BLOCKER_EVIDENCE_ENDPOINT,)


def test_authority_roles_must_be_distinct():
    world = standard_world()
    world.authority = make_authority(
        restore_operator="same-person", backup_custodian="same-person"
    )

    blockers = step_blockers_after(world, 1)

    assert dr.BLOCKER_AUTHORITY_ROLES in blockers


def test_authority_role_with_invalid_identifier_is_rejected():
    world = standard_world()
    world.authority = make_authority(restore_operator="Not A Role")

    blockers = step_blockers_after(world, 1)

    assert dr.BLOCKER_AUTHORITY_ROLES in blockers


def test_restore_operator_must_not_administer_a_key():
    world = standard_world()
    world.authority = make_authority(restore_operator=OWNER_ROLE)

    blockers = step_blockers_after(world, 1)

    assert dr.BLOCKER_AUTHORITY_KEY_ADMIN in blockers


def test_backup_custodian_must_not_administer_a_key():
    world = standard_world()
    world.authority = make_authority(backup_custodian=OWNER_ROLE)

    blockers = step_blockers_after(world, 1)

    assert dr.BLOCKER_AUTHORITY_BACKUP_OWNER in blockers


def test_key_custodian_must_administer_a_key():
    world = standard_world()
    world.authority = make_authority(key_custodian="key-custodian")

    blockers = step_blockers_after(world, 1)

    assert dr.BLOCKER_AUTHORITY_KEY_CUSTODIAN in blockers


def test_production_registry_is_rejected_in_test_target():
    world = standard_world()
    world.registry = KeyRegistry(
        environment=ENVIRONMENT_PRODUCTION,
        entries=default_entries(provider_id=FAKE_KMS_PROVIDER_ID),
    )

    blockers = step_blockers_after(world, 1)

    assert dr.BLOCKER_ENVIRONMENT_MISMATCH in blockers
    assert dr.BLOCKER_PRODUCTION_KEY_IN_TEST in blockers


def test_production_provider_is_rejected_in_test_target():
    world = standard_world()
    world.registry = make_registry(
        entries=default_entries(provider_id=FAKE_KMS_PROVIDER_ID)
    )

    blockers = step_blockers_after(world, 1)

    assert blockers == (dr.BLOCKER_PRODUCTION_KEY_IN_TEST,)


# Exceptions and secrets


def test_rejections_do_not_chain_the_original_exception():
    world = standard_world()
    world.ledger.fail_reads = True
    error = None
    try:
        run_steps(world, 2)
    except RecoveryRejectedError as caught:
        error = caught
    assert error is not None
    assert_no_chained_exception(error)


def test_failing_traffic_switch_is_reported_without_a_chained_exception():
    world = standard_world()
    run_steps(world, 7)
    world.gate = FailingGate(endpoint_id=ENDPOINT_ID)
    world.gate.isolate()

    error = None
    try:
        run_step(world)
    except RecoveryRejectedError as caught:
        error = caught
    assert error is not None
    assert error.blockers == (dr.BLOCKER_GATE_FAILED,)
    assert_no_chained_exception(error)
    assert world.gate.is_isolated() is True


def test_write_conflict_is_reported_without_a_chained_exception():
    world = standard_world()
    error = None
    try:
        run_step(world, store=ConflictingStore(world.store))
    except RecoveryRejectedError as caught:
        error = caught
    assert error is not None
    assert_no_chained_exception(error)


def test_errors_and_inputs_do_not_show_secrets():
    world = standard_world()
    entries = []
    for entry in default_entries():
        if entry.kek_version == 1 and entry.kek_id == BIZ_KEK:
            continue
        entries.append(entry)
    world.registry = make_registry(tuple(entries))

    error = None
    try:
        run_steps(world, 3)
    except RecoveryRejectedError as caught:
        error = caught
    assert error is not None

    texts = [
        str(error),
        repr(error),
        repr(world.inputs()),
        str(world.inputs()),
    ]
    forbidden = [
        "dev-ref-",
        KEY_OLD.hex(),
        KEY_NEW.hex(),
        AUTH_KEY.hex(),
        LEDGER_KEY.hex(),
        BACKUP_KEY.hex(),
        repr(KEY_OLD),
        repr(KEY_NEW),
        PLAINTEXT_SAMPLE.decode("ascii"),
    ]
    for text in texts:
        for secret in forbidden:
            assert secret not in text


# RPO and RTO helpers


def test_estimate_rpo_measures_the_window():
    assert dr.estimate_rpo(RESTORE_POINT, NOW) == timedelta(hours=12)


def test_estimate_rpo_accepts_equal_times():
    assert dr.estimate_rpo(NOW, NOW) == timedelta(0)


def test_estimate_rpo_rejects_restore_point_after_incident():
    with pytest.raises(ValueError):
        dr.estimate_rpo(NOW + timedelta(seconds=1), NOW)


def test_estimate_rpo_rejects_naive_time():
    with pytest.raises(TypeError):
        dr.estimate_rpo(datetime(2026, 12, 1), NOW)


def test_is_within_target_includes_the_boundary():
    target = dr.RPO_TARGET

    assert dr.is_within_target(target, target) is True
    assert dr.is_within_target(target - timedelta(microseconds=1), target) is True
    assert dr.is_within_target(target + timedelta(microseconds=1), target) is False


def test_is_within_target_rejects_bad_values():
    with pytest.raises(ValueError):
        dr.is_within_target(timedelta(seconds=-1), dr.RTO_TARGET)
    with pytest.raises(ValueError):
        dr.is_within_target(timedelta(seconds=1), timedelta(0))
    with pytest.raises(TypeError):
        dr.is_within_target(1, dr.RTO_TARGET)


def test_targets_are_the_design_values():
    assert dr.RPO_TARGET == timedelta(hours=24)
    assert dr.RTO_TARGET == timedelta(hours=8)


# Recovery drill


def populate_drill(world):
    """A larger backup: 200 records with 2 older versions each."""
    for record_id in range(1, 201):
        rewrapped = record_id % 2 == 0
        world.add_record(
            aad.CLIENT_FIRST_NAME, record_id, 3, rewrapped=rewrapped
        )
    for user_id in range(1, 21):
        world.add_account(user_id)
    for session_id in range(1, 41):
        user_id = ((session_id - 1) % 20) + 1
        world.add_session(session_id, user_id)
    for record_id in range(1, 11):
        world.delete_client(record_id, record_id)
    for user_id in range(1, 6):
        world.revoke_account(user_id, 10 + user_id)
    for session_id in (7, 8, 9):
        world.revoke_session(session_id, 20 + session_id)
    return world


def test_recovery_drill_measured():
    world = populate_drill(World())

    start = time.perf_counter()
    checkpoint = run_all(world)
    elapsed = time.perf_counter() - start

    assert checkpoint.completed_steps == rc.STEP_ORDER
    assert world.gate.is_isolated() is False

    state = world.data_target.read_state()
    retained_records = len(state.records)
    history_versions = len(state.history)
    deleted_records = 0
    for item in state.removed_records:
        deleted_records = deleted_records + item.count
    inactive_accounts = 0
    for account in state.accounts:
        if not account.is_active:
            inactive_accounts = inactive_accounts + 1
    inactive_sessions = 0
    for session in state.sessions:
        if not session.is_active:
            inactive_sessions = inactive_sessions + 1

    assert retained_records == 190
    assert history_versions == 380
    assert deleted_records == 10
    assert inactive_accounts == 5
    assert inactive_sessions == 40
    print(
        "recovery drill: elapsed_seconds="
        + format(elapsed, ".3f")
        + " retained_records="
        + str(retained_records)
        + " history_versions="
        + str(history_versions)
        + " deleted_records="
        + str(deleted_records)
        + " inactive_accounts="
        + str(inactive_accounts)
        + " inactive_sessions="
        + str(inactive_sessions)
    )
