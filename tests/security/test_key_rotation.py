"""Tests for the KEK rewrap and DEK reseal protocols of stored envelopes (SEC-11).

They cover carelog.security.key_rotation, envelope_reseal and envelope_verifier
with an in-memory EnvelopeStore. The store keeps a separate user edit history,
which a technical key operation must never change. All keys, identifiers and
values are synthetic. The tests do not use the database, the network or a
cloud service.
"""

import threading
from types import SimpleNamespace

import pytest

from carelog.security import aad
from carelog.security import dev_keyring as dkr
from carelog.security import envelope as env
from carelog.security import envelope_reseal as reseal
from carelog.security import key_management as km
from carelog.security import key_maintenance_policy as privileged
from carelog.security import key_registry as kr
from carelog.security import key_rotation as rot
from carelog.security import kms_key_provider as kms
from carelog.security.dev_key_maintenance import DevMaintenanceKeyProvider
from carelog.security.dev_key_provider import DevKeyProvider
from carelog.security.dev_keyring import DevKey
from carelog.security.dev_keyring import DevKeyring
from carelog.security.envelope_verifier import EnvelopeVerifier
from carelog.security.errors import EncryptedDataError
from carelog.security.errors import KeyUnavailableError

PURPOSE = km.KEY_PURPOSE_BUSINESS_FIELD
KEK_ID = "rot-kek"
REPLACEMENT_KEK_ID = "rot-kek-b"
SCOPE_ID = bytes(range(1, 17))
FIELD = aad.VISIT_NOTE_CONTENT
RECORD_ID = 7
REVISION = 1
PLAINTEXT = b"synthetic visit note"
KEY_OLD = bytes(range(1, 33))
KEY_NEW = bytes(range(33, 65))
KEY_OTHER = bytes(range(65, 97))
CONTEXT = km.KeyContext(scope_id=SCOPE_ID, key_purpose=PURPOSE)
LOCATION = rot.FieldLocation(scope_id=SCOPE_ID, field=FIELD, record_id=RECORD_ID)

COMMITTED = rot.OUTCOME_COMMITTED
ALREADY = rot.OUTCOME_ALREADY_APPLIED
CONFLICT = rot.OUTCOME_CONFLICT
VERIFICATION_MESSAGE = "new envelope was not verified"
KEY_NOT_AVAILABLE_MESSAGE = "key is not available"
REFERENCE_NOT_AVAILABLE_MESSAGE = "key reference is not available"
STORE_ANSWER_MESSAGE = "store did not tell the outcome of the write"
KMS_PROVIDER_ID = "fake-kms"
KMS_ENCRYPTION_ALGORITHM = "SYMMETRIC_DEFAULT"
ARN_OLD = "arn:aws:kms:eu-north-1:000000000000:key/FAKE-rot-old-1"
ARN_NEW = "arn:aws:kms:eu-north-1:000000000000:key/FAKE-rot-new-1"
ARN_MFA = "arn:aws:kms:eu-north-1:000000000000:key/FAKE-rot-mfa-1"


# Keys and providers


def old_key(key_state="decrypt-only"):
    return DevKey(
        key_purpose=PURPOSE,
        kek_id=KEK_ID,
        kek_version=1,
        key_bytes=KEY_OLD,
        key_state=key_state,
    )


def new_key():
    return DevKey(
        key_purpose=PURPOSE,
        kek_id=KEK_ID,
        kek_version=2,
        key_bytes=KEY_NEW,
        key_state="active",
    )


def standard_keyring():
    """The keys after a rotation: version 1 is only decrypt-only."""
    return DevKeyring(environment="test", keys=(old_key(), new_key()))


def replacement_key():
    """The active key of another kek_id, for a move that changes the kek_id."""
    return DevKey(
        key_purpose=PURPOSE,
        kek_id=REPLACEMENT_KEK_ID,
        kek_version=1,
        key_bytes=KEY_NEW,
        key_state="active",
    )


def replacement_keyring():
    """The keys after a move to another kek_id: the old key is decrypt-only."""
    return DevKeyring(environment="test", keys=(old_key(), replacement_key()))


def replacement_approvals():
    """Allow exactly one move: the old key to the replacement key."""
    return (((KEK_ID, 1), (REPLACEMENT_KEK_ID, 1)),)


class CountingRuntime:
    """Wraps a runtime provider and counts the data key operations."""

    def __init__(self, inner):
        self.inner = inner
        self.creates = 0
        self.unwraps = 0

    @property
    def provider_id(self):
        return self.inner.provider_id

    def create_data_key(self, *, context):
        self.creates = self.creates + 1
        return self.inner.create_data_key(context=context)

    def unwrap_data_key(self, wrapped, *, context):
        self.unwraps = self.unwraps + 1
        return self.inner.unwrap_data_key(wrapped, context=context)


class CountingMaintenance:
    """Wraps a maintenance provider, counts its calls and can fail or interleave.

    fail is raised instead of the call. hook runs once, before the call.
    """

    def __init__(self, inner):
        self.inner = inner
        self.calls = 0
        self.fail = None
        self.hook = None

    @property
    def provider_id(self):
        return self.inner.provider_id

    def rewrap_data_key(self, wrapped, *, context):
        self.calls = self.calls + 1
        if self.fail is not None:
            raise self.fail
        hook = self.hook
        if hook is not None:
            self.hook = None
            hook()
        return self.inner.rewrap_data_key(wrapped, context=context)

    def replace_data_key(
        self, wrapped, *, context, destination_kek_id, destination_kek_version
    ):
        self.calls = self.calls + 1
        if self.fail is not None:
            raise self.fail
        return self.inner.replace_data_key(
            wrapped,
            context=context,
            destination_kek_id=destination_kek_id,
            destination_kek_version=destination_kek_version,
        )


class MaliciousMaintenance:
    """Answers a rewrap with a wrapper of a different data key on the destination."""

    provider_id = dkr.DEV_PROVIDER_ID

    def __init__(self, keyring):
        self.keyring = keyring

    def rewrap_data_key(self, wrapped, *, context):
        active_key = self.keyring.find_active_key(PURPOSE)
        return dkr.wrap_with_key(active_key, KEY_OTHER, context)


class ScriptedVerifier:
    """Answers the verification with a fixed value or raises a fixed error."""

    def __init__(self, answer):
        self.answer = answer
        self.seen_dek_ids = []

    def verify_envelope(self, envelope, *, scope_id, field, record_id, revision):
        self.seen_dek_ids.append(envelope.dek_id)
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


# Stored state


class MemoryStore:
    """An in-memory EnvelopeStore with a user edit history and a write counter.

    The fail_* attributes raise a given error once, at the matching step.
    """

    def __init__(self, stored):
        self.lock = threading.Lock()
        self.current = stored
        self.history = [("created", REVISION)]
        self.writes = 0
        self.fail_read = None
        self.fail_before_write = None
        self.fail_after_write = None

    def read_envelope(self, location):
        if self.fail_read is not None:
            error = self.fail_read
            self.fail_read = None
            raise error
        with self.lock:
            return self.current

    def replace_envelope(
        self, location, *, expected_generation, expected_wrapped, new_envelope
    ):
        with self.lock:
            if self.fail_before_write is not None:
                error = self.fail_before_write
                self.fail_before_write = None
                raise error
            current = self.current
            if current is None:
                return False
            if current.generation != expected_generation:
                return False
            if current.envelope.wrapped != expected_wrapped:
                return False
            self.current = rot.StoredEnvelope(
                generation=current.generation + 1,
                revision=current.revision,
                envelope=new_envelope,
            )
            self.writes = self.writes + 1
            if self.fail_after_write is not None:
                error = self.fail_after_write
                self.fail_after_write = None
                raise error
            return True

    def user_edit(self, envelope):
        """Store a content change made by a user: the revision goes up."""
        with self.lock:
            revision = self.current.revision + 1
            self.current = rot.StoredEnvelope(
                generation=self.current.generation + 1,
                revision=revision,
                envelope=envelope,
            )
            self.history.append(("user-edit", revision))


class AnsweringStore(MemoryStore):
    """A store whose replace_envelope always returns the given answer, writes nothing."""

    def __init__(self, stored, answer):
        super().__init__(stored)
        self.answer = answer

    def replace_envelope(
        self, location, *, expected_generation, expected_wrapped, new_envelope
    ):
        return self.answer


class FakeKmsServiceError(Exception):
    """An error answer of the fake KMS without a response, so it is refused."""


class FakeKmsTransportError(Exception):
    pass


class FakeKmsBackendError(Exception):
    pass


KMS_ERROR_TYPES = kms.KmsErrorTypes(
    service_error=FakeKmsServiceError,
    transient_errors=(FakeKmsTransportError,),
    backend_error=FakeKmsBackendError,
)


class FakeKms:
    """An honest fake of GenerateDataKey, Decrypt and ReEncrypt.

    It keeps ciphertext -> (key id, context, plaintext) and records every call
    name in order.
    """

    def __init__(self):
        self.meta = SimpleNamespace(
            config=SimpleNamespace(
                connect_timeout=1.0,
                read_timeout=2.0,
                retries={"total_max_attempts": 1, "mode": "standard"},
            )
        )
        self.store = {}
        self.operations = []
        self.counter = 0

    def _new_blob(self):
        self.counter = self.counter + 1
        return b"FAKE-ROT-BLOB-" + self.counter.to_bytes(8, "big")

    def _success(self, fields):
        response = dict(fields)
        response["ResponseMetadata"] = {"HTTPStatusCode": 200, "RetryAttempts": 0}
        return response

    def generate_data_key(self, **request):
        self.operations.append("GenerateDataKey")
        blob = self._new_blob()
        plaintext = b"\x07" * 32
        self.store[blob] = (request["KeyId"], dict(request["EncryptionContext"]), plaintext)
        return self._success(
            {"KeyId": request["KeyId"], "Plaintext": plaintext, "CiphertextBlob": blob}
        )

    def decrypt(self, **request):
        self.operations.append("Decrypt")
        key_id, context, plaintext = self.store[request["CiphertextBlob"]]
        if key_id != request["KeyId"] or context != request["EncryptionContext"]:
            raise FakeKmsServiceError("IncorrectKeyException")
        return self._success(
            {
                "KeyId": key_id,
                "Plaintext": plaintext,
                "EncryptionAlgorithm": KMS_ENCRYPTION_ALGORITHM,
            }
        )

    def re_encrypt(self, **request):
        self.operations.append("ReEncrypt")
        key_id, context, plaintext = self.store[request["CiphertextBlob"]]
        if key_id != request["SourceKeyId"] or context != request["SourceEncryptionContext"]:
            raise FakeKmsServiceError("IncorrectKeyException")
        blob = self._new_blob()
        self.store[blob] = (
            request["DestinationKeyId"],
            dict(request["DestinationEncryptionContext"]),
            plaintext,
        )
        return self._success(
            {
                "CiphertextBlob": blob,
                "SourceKeyId": request["SourceKeyId"],
                "KeyId": request["DestinationKeyId"],
                "SourceEncryptionAlgorithm": KMS_ENCRYPTION_ALGORITHM,
                "DestinationEncryptionAlgorithm": KMS_ENCRYPTION_ALGORITHM,
            }
        )


def kms_entry(*, kek_id, kek_version, key_state, backend_reference, key_purpose=PURPOSE):
    return kr.KeyEntry(
        provider_id=KMS_PROVIDER_ID,
        kek_id=kek_id,
        kek_version=kek_version,
        key_purpose=key_purpose,
        backend_reference=backend_reference,
        context_profile="kms-context-v1",
        key_state=key_state,
        owner_role="security-operations",
        backup_dependency="database-backups",
    )


def kms_mfa_entry():
    """The active authenticator key, which every registry needs."""
    return kms_entry(
        kek_id="rot-mfa-kek",
        kek_version=1,
        key_state="active",
        backend_reference=ARN_MFA,
        key_purpose=km.KEY_PURPOSE_AUTHENTICATOR_SEED,
    )


def kms_before_registry():
    """The registry before the move: the old business key is active."""
    entries = [kms_entry(kek_id=KEK_ID, kek_version=1, key_state="active", backend_reference=ARN_OLD), kms_mfa_entry()]
    return kr.KeyRegistry(environment="test", entries=entries)


def kms_after_registry():
    """The registry after the move: the old key is quarantined, the replacement is active.

    Returns (registry, policy, old_entry, new_entry). The policy allows the move
    from the quarantined old key to the replacement key, and nothing else.
    """
    old_entry = kms_entry(kek_id=KEK_ID, kek_version=1, key_state="quarantined", backend_reference=ARN_OLD)
    new_entry = kms_entry(
        kek_id=REPLACEMENT_KEK_ID, kek_version=1, key_state="active", backend_reference=ARN_NEW
    )
    registry = kr.KeyRegistry(
        environment="test", entries=[old_entry, new_entry, kms_mfa_entry()]
    )
    policy = privileged.PrivilegedKeyPolicy(
        registry=registry,
        reencrypt_approved_entries=(old_entry, new_entry),
        quarantine_source_entries=(old_entry,),
        approved_replacements=(
            privileged.KeyReplacement(source=old_entry, destination=new_entry),
        ),
    )
    return registry, policy, old_entry, new_entry


def kms_runtime(client, registry):
    return kms.KmsKeyProvider(
        client=client,
        registry=registry,
        provider_id=KMS_PROVIDER_ID,
        capability=kr.CAPABILITY_BUSINESS_RUNTIME,
        error_types=KMS_ERROR_TYPES,
    )


def kms_maintenance(client, policy):
    return kms.KmsMaintenanceKeyProvider(
        client=client,
        policy=policy,
        provider_id=KMS_PROVIDER_ID,
        error_types=KMS_ERROR_TYPES,
    )


def seal_note(provider, plaintext=PLAINTEXT, revision=REVISION):
    return env.seal_field(
        provider,
        scope_id=SCOPE_ID,
        field=FIELD,
        record_id=RECORD_ID,
        revision=revision,
        plaintext=plaintext,
    )


def created_envelope():
    """Seal a note under version 1 while it is still the active key."""
    creator = DevKeyProvider(keyring=DevKeyring(environment="test", keys=(old_key("active"),)))
    return seal_note(creator)


def initial_store():
    stored = rot.StoredEnvelope(generation=1, revision=REVISION, envelope=created_envelope())
    return MemoryStore(stored)


def rewrap_task_for(stored):
    return rot.RewrapTask(
        location=LOCATION,
        revision=stored.revision,
        expected_generation=stored.generation,
        expected_wrapped=stored.envelope.wrapped,
        destination_kek_id=KEK_ID,
        destination_kek_version=2,
    )


def replacement_task_for(stored, destination_kek_version=1):
    return rot.RewrapTask(
        location=LOCATION,
        revision=stored.revision,
        expected_generation=stored.generation,
        expected_wrapped=stored.envelope.wrapped,
        destination_kek_id=REPLACEMENT_KEK_ID,
        destination_kek_version=destination_kek_version,
    )


def reseal_task_for(stored):
    return reseal.ResealTask(
        location=LOCATION,
        revision=stored.revision,
        expected_generation=stored.generation,
        expected_wrapped=stored.envelope.wrapped,
        expected_dek_id=stored.envelope.dek_id,
    )


def read_note(provider, envelope):
    return env.open_field(
        provider,
        envelope,
        scope_id=SCOPE_ID,
        field=FIELD,
        record_id=RECORD_ID,
        revision=REVISION,
    )


def rewrap_with(store, maintenance, verifier, task):
    return rot.rewrap_stored_envelope(store, maintenance, verifier, task)


# KEK rewrap


def test_rewrap_keeps_the_data_key_dek_id_payload_and_revision():
    runtime = DevKeyProvider(keyring=standard_keyring())
    maintenance = DevMaintenanceKeyProvider(keyring=standard_keyring())
    store = initial_store()
    before = store.current
    history_before = list(store.history)
    data_key_before = km.unwrap_checked_data_key(
        runtime, before.envelope.wrapped, context=CONTEXT
    )

    outcome = rewrap_with(store, maintenance, EnvelopeVerifier(provider=runtime), rewrap_task_for(before))

    after = store.current
    assert outcome == COMMITTED
    assert after.generation == before.generation + 1
    assert after.revision == before.revision
    assert after.envelope.dek_id == before.envelope.dek_id
    assert after.envelope.payload == before.envelope.payload
    assert after.envelope.wrapped.kek_version == 2
    assert after.envelope.wrapped.wrapped_key != before.envelope.wrapped.wrapped_key
    assert km.unwrap_checked_data_key(runtime, after.envelope.wrapped, context=CONTEXT) == (
        data_key_before
    )
    assert read_note(runtime, after.envelope) == PLAINTEXT
    assert store.history == history_before


def test_rewrap_of_a_redelivered_task_after_commit_is_already_applied():
    runtime = DevKeyProvider(keyring=standard_keyring())
    maintenance = CountingMaintenance(DevMaintenanceKeyProvider(keyring=standard_keyring()))
    verifier = ScriptedVerifier(True)
    store = initial_store()
    task = rewrap_task_for(store.current)
    assert rewrap_with(store, maintenance, verifier, task) == COMMITTED
    calls_after_commit = maintenance.calls
    seen_after_commit = len(verifier.seen_dek_ids)
    writes_after_commit = store.writes
    current_after_commit = store.current

    outcome = rewrap_with(store, maintenance, verifier, task)

    assert outcome == ALREADY
    assert maintenance.calls == calls_after_commit
    assert len(verifier.seen_dek_ids) == seen_after_commit
    assert store.writes == writes_after_commit
    assert store.current is current_after_commit
    assert read_note(runtime, store.current.envelope) == PLAINTEXT


# DEK reseal


def test_reseal_gives_a_new_data_key_nonce_payload_and_dek_id_with_the_same_revision():
    runtime = DevKeyProvider(keyring=standard_keyring())
    store = initial_store()
    before = store.current

    outcome = reseal.reseal_stored_envelope(
        store,
        reader=runtime,
        sealer=runtime,
        verifier=EnvelopeVerifier(provider=runtime),
        task=reseal_task_for(before),
    )

    after = store.current
    assert outcome == COMMITTED
    assert after.generation == before.generation + 1
    assert after.revision == before.revision
    assert after.envelope.dek_id != before.envelope.dek_id
    assert after.envelope.payload != before.envelope.payload
    assert after.envelope.wrapped.wrapped_key != before.envelope.wrapped.wrapped_key
    assert after.envelope.wrapped.kek_version == 2
    assert read_note(runtime, after.envelope) == PLAINTEXT


def test_reseal_redelivered_after_commit_is_already_applied_without_key_calls():
    keyring = standard_keyring()
    reader = CountingRuntime(DevKeyProvider(keyring=keyring))
    sealer = CountingRuntime(DevKeyProvider(keyring=keyring))
    verifier = ScriptedVerifier(True)
    store = initial_store()
    task = reseal_task_for(store.current)
    assert reseal.reseal_stored_envelope(
        store, reader=reader, sealer=sealer, verifier=verifier, task=task
    ) == COMMITTED
    creates = sealer.creates
    unwraps = reader.unwraps
    writes = store.writes

    outcome = reseal.reseal_stored_envelope(
        store, reader=reader, sealer=sealer, verifier=verifier, task=task
    )

    assert outcome == ALREADY
    assert sealer.creates == creates
    assert reader.unwraps == unwraps
    assert store.writes == writes


# Failed verification keeps the old wrapper and writes nothing


@pytest.mark.parametrize("answer", [False, None, 1, "true"], ids=["false", "none", "one", "text"])
def test_rewrap_with_an_unproven_answer_keeps_the_old_wrapper(answer):
    runtime = DevKeyProvider(keyring=standard_keyring())
    maintenance = CountingMaintenance(DevMaintenanceKeyProvider(keyring=standard_keyring()))
    store = initial_store()
    before = store.current

    with pytest.raises(KeyUnavailableError) as excinfo:
        rewrap_with(store, maintenance, ScriptedVerifier(answer), rewrap_task_for(before))

    assert str(excinfo.value) == VERIFICATION_MESSAGE
    assert store.current is before
    assert store.writes == 0


@pytest.mark.parametrize("answer", [False, None], ids=["false", "none"])
def test_reseal_with_an_unproven_answer_keeps_the_old_envelope(answer):
    runtime = DevKeyProvider(keyring=standard_keyring())
    store = initial_store()
    before = store.current

    with pytest.raises(KeyUnavailableError) as excinfo:
        reseal.reseal_stored_envelope(
            store,
            reader=runtime,
            sealer=runtime,
            verifier=ScriptedVerifier(answer),
            task=reseal_task_for(before),
        )

    assert str(excinfo.value) == VERIFICATION_MESSAGE
    assert store.current is before
    assert store.writes == 0


def test_verifier_error_propagates_and_keeps_the_old_wrapper():
    maintenance = DevMaintenanceKeyProvider(keyring=standard_keyring())
    store = initial_store()
    before = store.current
    error = RuntimeError("synthetic verifier failure")

    with pytest.raises(RuntimeError) as excinfo:
        rewrap_with(store, maintenance, ScriptedVerifier(error), rewrap_task_for(before))

    assert excinfo.value is error
    assert store.current is before
    assert store.writes == 0


# Interruption at each step, then redelivery


@pytest.mark.parametrize(
    "step",
    ["read-error", "maintenance-error", "verifier-error", "write-before", "write-after"],
)
def test_interrupted_rewrap_loses_no_data_when_redelivered(step):
    runtime = DevKeyProvider(keyring=standard_keyring())
    maintenance = CountingMaintenance(DevMaintenanceKeyProvider(keyring=standard_keyring()))
    store = initial_store()
    before = store.current
    task = rewrap_task_for(before)
    verifier = ScriptedVerifier(True)
    fault = RuntimeError("synthetic " + step)

    if step == "read-error":
        store.fail_read = fault
    if step == "maintenance-error":
        maintenance.fail = fault
    if step == "verifier-error":
        verifier = ScriptedVerifier(fault)
    if step == "write-before":
        store.fail_before_write = fault
    if step == "write-after":
        store.fail_after_write = fault

    with pytest.raises(RuntimeError) as excinfo:
        rewrap_with(store, maintenance, verifier, task)
    assert excinfo.value is fault
    maintenance.fail = None
    verifier = ScriptedVerifier(True)

    outcome = rewrap_with(store, maintenance, verifier, task)

    if step == "write-after":
        assert outcome == ALREADY
    else:
        assert outcome == COMMITTED
    assert store.history == [("created", REVISION)]
    assert store.current.revision == before.revision
    assert read_note(runtime, store.current.envelope) == PLAINTEXT


@pytest.mark.parametrize("step", ["write-before", "write-after"])
def test_interrupted_reseal_loses_no_data_when_redelivered(step):
    keyring = standard_keyring()
    runtime = DevKeyProvider(keyring=keyring)
    store = initial_store()
    before = store.current
    task = reseal_task_for(before)
    fault = RuntimeError("synthetic " + step)
    if step == "write-before":
        store.fail_before_write = fault
    if step == "write-after":
        store.fail_after_write = fault

    with pytest.raises(RuntimeError) as excinfo:
        reseal.reseal_stored_envelope(
            store, reader=runtime, sealer=runtime,
            verifier=EnvelopeVerifier(provider=runtime), task=task,
        )
    assert excinfo.value is fault

    outcome = reseal.reseal_stored_envelope(
        store, reader=runtime, sealer=runtime,
        verifier=EnvelopeVerifier(provider=runtime), task=task,
    )

    if step == "write-after":
        assert outcome == ALREADY
    else:
        assert outcome == COMMITTED
    assert store.history == [("created", REVISION)]
    assert read_note(runtime, store.current.envelope) == PLAINTEXT


# Concurrent changes


def test_rewrap_after_a_user_edit_is_a_conflict_without_a_write():
    maintenance = CountingMaintenance(DevMaintenanceKeyProvider(keyring=standard_keyring()))
    store = initial_store()
    task = rewrap_task_for(store.current)
    store.user_edit(created_envelope())
    current = store.current
    history = list(store.history)

    outcome = rewrap_with(store, maintenance, ScriptedVerifier(True), task)

    assert outcome == CONFLICT
    assert maintenance.calls == 0
    assert store.writes == 0
    assert store.current is current
    assert store.history == history


def test_reseal_after_a_user_edit_is_a_conflict_without_a_new_data_key():
    keyring = standard_keyring()
    sealer = CountingRuntime(DevKeyProvider(keyring=keyring))
    store = initial_store()
    task = reseal_task_for(store.current)
    store.user_edit(created_envelope())

    outcome = reseal.reseal_stored_envelope(
        store,
        reader=sealer,
        sealer=sealer,
        verifier=ScriptedVerifier(True),
        task=task,
    )

    assert outcome == CONFLICT
    assert sealer.creates == 0
    assert sealer.unwraps == 0
    assert store.writes == 0


def test_rewrap_loses_to_another_rewrap_between_read_and_write():
    runtime = DevKeyProvider(keyring=standard_keyring())
    maintenance = CountingMaintenance(DevMaintenanceKeyProvider(keyring=standard_keyring()))
    store = initial_store()
    task = rewrap_task_for(store.current)
    inner_outcomes = []

    def other_rewrap():
        inner_outcomes.append(
            rewrap_with(store, maintenance, EnvelopeVerifier(provider=runtime), task)
        )

    maintenance.hook = other_rewrap

    outcome = rewrap_with(store, maintenance, EnvelopeVerifier(provider=runtime), task)

    assert inner_outcomes == [COMMITTED]
    assert outcome == CONFLICT
    assert store.writes == 1
    assert store.current.generation == 2
    assert read_note(runtime, store.current.envelope) == PLAINTEXT


def test_two_threads_running_the_same_rewrap_commit_exactly_once():
    runtime = DevKeyProvider(keyring=standard_keyring())
    maintenance = CountingMaintenance(DevMaintenanceKeyProvider(keyring=standard_keyring()))
    verifier = EnvelopeVerifier(provider=runtime)
    store = initial_store()
    task = rewrap_task_for(store.current)
    barrier = threading.Barrier(2)
    outcomes = []
    failures = []
    result_lock = threading.Lock()

    def worker():
        barrier.wait()
        try:
            result = rewrap_with(store, maintenance, verifier, task)
        except Exception as error:
            with result_lock:
                failures.append(type(error).__name__)
            return
        with result_lock:
            outcomes.append(result)

    threads = []
    for _ in range(2):
        threads.append(threading.Thread(target=worker))
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)

    assert failures == []
    assert len(outcomes) == 2
    assert outcomes.count(COMMITTED) == 1
    for outcome in outcomes:
        assert outcome in (COMMITTED, ALREADY, CONFLICT)
    assert store.writes == 1


def test_missing_record_is_a_conflict_for_rewrap_and_reseal():
    runtime = DevKeyProvider(keyring=standard_keyring())
    maintenance = CountingMaintenance(DevMaintenanceKeyProvider(keyring=standard_keyring()))
    store = initial_store()
    task = rewrap_task_for(store.current)
    store.current = None

    rewrap_outcome = rewrap_with(store, maintenance, ScriptedVerifier(True), task)
    reseal_outcome = reseal.reseal_stored_envelope(
        store,
        reader=runtime,
        sealer=runtime,
        verifier=ScriptedVerifier(True),
        task=reseal.ResealTask(
            location=LOCATION,
            revision=REVISION,
            expected_generation=1,
            expected_wrapped=task.expected_wrapped,
            expected_dek_id=bytes(16),
        ),
    )

    assert rewrap_outcome == CONFLICT
    assert reseal_outcome == CONFLICT
    assert maintenance.calls == 0
    assert store.writes == 0


# A malicious maintenance answer is never activated


def test_wrapper_of_a_different_data_key_is_not_activated():
    keyring = standard_keyring()
    runtime = DevKeyProvider(keyring=keyring)
    store = initial_store()
    before = store.current

    with pytest.raises(EncryptedDataError):
        rewrap_with(
            store,
            MaliciousMaintenance(keyring),
            EnvelopeVerifier(provider=runtime),
            rewrap_task_for(before),
        )

    assert store.current is before
    assert store.writes == 0
    assert read_note(runtime, before.envelope) == PLAINTEXT


# Reseal of a quarantined value


def test_quarantined_source_cannot_be_resealed_before_rewrap():
    quarantined = DevKeyring(
        environment="test",
        keys=(old_key(key_state="quarantined"), new_key()),
    )
    runtime = DevKeyProvider(keyring=quarantined)
    store = initial_store()
    before = store.current

    with pytest.raises(KeyUnavailableError):
        reseal.reseal_stored_envelope(
            store,
            reader=runtime,
            sealer=runtime,
            verifier=EnvelopeVerifier(provider=runtime),
            task=reseal_task_for(before),
        )
    assert store.current is before
    assert store.writes == 0

    authorized = DevMaintenanceKeyProvider(
        keyring=quarantined, quarantine_sources=((KEK_ID, 1),)
    )
    assert rewrap_with(
        store, authorized, EnvelopeVerifier(provider=runtime), rewrap_task_for(before)
    ) == COMMITTED

    current = store.current
    outcome = reseal.reseal_stored_envelope(
        store,
        reader=runtime,
        sealer=runtime,
        verifier=EnvelopeVerifier(provider=runtime),
        task=reseal_task_for(current),
    )
    assert outcome == COMMITTED
    assert read_note(runtime, store.current.envelope) == PLAINTEXT


def test_each_reseal_attempt_uses_a_new_data_key():
    keyring = standard_keyring()
    runtime = DevKeyProvider(keyring=keyring)
    store = initial_store()
    before = store.current
    task = reseal_task_for(before)
    verifier = ScriptedVerifier(False)

    for _ in range(2):
        with pytest.raises(KeyUnavailableError):
            reseal.reseal_stored_envelope(
                store, reader=runtime, sealer=runtime, verifier=verifier, task=task
            )
    verifier.answer = True
    outcome = reseal.reseal_stored_envelope(
        store, reader=runtime, sealer=runtime, verifier=verifier, task=task
    )

    assert outcome == COMMITTED
    assert len(verifier.seen_dek_ids) == 3
    assert len(set(verifier.seen_dek_ids)) == 3
    assert before.envelope.dek_id not in verifier.seen_dek_ids[:2]
    assert store.current.envelope.dek_id == verifier.seen_dek_ids[2]


# KEK replacement to another kek_id


def replacement_maintenance(keyring=None):
    if keyring is None:
        keyring = replacement_keyring()
    inner = DevMaintenanceKeyProvider(
        keyring=keyring, approved_replacements=replacement_approvals()
    )
    return CountingMaintenance(inner)


def test_replacement_commits_with_the_same_data_key_dek_id_payload_and_revision():
    runtime = DevKeyProvider(keyring=replacement_keyring())
    maintenance = replacement_maintenance()
    store = initial_store()
    before = store.current
    history_before = list(store.history)
    data_key_before = km.unwrap_checked_data_key(runtime, before.envelope.wrapped, context=CONTEXT)

    outcome = rewrap_with(
        store, maintenance, EnvelopeVerifier(provider=runtime), replacement_task_for(before)
    )

    after = store.current
    assert outcome == COMMITTED
    assert maintenance.calls == 1
    assert after.generation == before.generation + 1
    assert after.revision == before.revision
    assert after.envelope.dek_id == before.envelope.dek_id
    assert after.envelope.payload == before.envelope.payload
    assert after.envelope.wrapped.kek_id == REPLACEMENT_KEK_ID
    assert after.envelope.wrapped.kek_version == 1
    assert km.unwrap_checked_data_key(runtime, after.envelope.wrapped, context=CONTEXT) == (
        data_key_before
    )
    assert read_note(runtime, after.envelope) == PLAINTEXT
    assert store.history == history_before


def test_replacement_redelivered_after_commit_is_already_applied_without_a_provider_call():
    runtime = DevKeyProvider(keyring=replacement_keyring())
    maintenance = replacement_maintenance()
    verifier = ScriptedVerifier(True)
    store = initial_store()
    task = replacement_task_for(store.current)
    assert rewrap_with(store, maintenance, verifier, task) == COMMITTED
    calls_after_commit = maintenance.calls
    seen_after_commit = len(verifier.seen_dek_ids)
    writes_after_commit = store.writes
    current_after_commit = store.current

    outcome = rewrap_with(store, maintenance, verifier, task)

    assert outcome == ALREADY
    assert maintenance.calls == calls_after_commit
    assert len(verifier.seen_dek_ids) == seen_after_commit
    assert store.writes == writes_after_commit
    assert store.current is current_after_commit
    assert read_note(runtime, store.current.envelope) == PLAINTEXT


def test_replacement_without_an_approval_is_refused_and_writes_nothing():
    maintenance = CountingMaintenance(DevMaintenanceKeyProvider(keyring=replacement_keyring()))
    verifier = ScriptedVerifier(True)
    store = initial_store()
    before = store.current

    with pytest.raises(KeyUnavailableError) as excinfo:
        rewrap_with(store, maintenance, verifier, replacement_task_for(before))

    assert str(excinfo.value) == KEY_NOT_AVAILABLE_MESSAGE
    assert maintenance.calls == 1
    assert verifier.seen_dek_ids == []
    assert store.current is before
    assert store.writes == 0


def test_active_key_that_is_not_the_replacement_destination_writes_nothing():
    # The keyring still has the old kek_id as its active key.
    maintenance = replacement_maintenance(keyring=standard_keyring())
    verifier = ScriptedVerifier(True)
    store = initial_store()
    before = store.current

    with pytest.raises(KeyUnavailableError) as excinfo:
        rewrap_with(store, maintenance, verifier, replacement_task_for(before))

    assert str(excinfo.value) == KEY_NOT_AVAILABLE_MESSAGE
    assert verifier.seen_dek_ids == []
    assert store.current is before
    assert store.writes == 0


def kms_stored_before(client):
    """Seal the note under the old KMS key and return a store that holds it."""
    sealed = seal_note(kms_runtime(client, kms_before_registry()))
    return MemoryStore(rot.StoredEnvelope(generation=1, revision=REVISION, envelope=sealed))


def test_kms_quarantined_source_moves_to_the_replacement_and_is_readable():
    client = FakeKms()
    store = kms_stored_before(client)
    before = store.current
    registry, policy, _, _ = kms_after_registry()
    after_runtime = kms_runtime(client, registry)
    client.operations.clear()

    outcome = rewrap_with(
        store,
        kms_maintenance(client, policy),
        EnvelopeVerifier(provider=after_runtime),
        replacement_task_for(before),
    )

    after = store.current
    assert outcome == COMMITTED
    assert after.generation == before.generation + 1
    assert after.revision == before.revision
    assert after.envelope.dek_id == before.envelope.dek_id
    assert after.envelope.payload == before.envelope.payload
    assert after.envelope.wrapped.kek_id == REPLACEMENT_KEK_ID
    assert after.envelope.wrapped.kek_version == 1
    # One ReEncrypt moves the key, and only the verifier asks for a plaintext key.
    assert client.operations == ["ReEncrypt", "Decrypt"]
    assert read_note(after_runtime, after.envelope) == PLAINTEXT


def test_kms_destination_version_that_is_not_the_active_one_writes_nothing():
    client = FakeKms()
    store = kms_stored_before(client)
    before = store.current
    registry, policy, _, _ = kms_after_registry()
    client.operations.clear()

    with pytest.raises(KeyUnavailableError) as excinfo:
        rewrap_with(
            store,
            kms_maintenance(client, policy),
            EnvelopeVerifier(provider=kms_runtime(client, registry)),
            replacement_task_for(before, destination_kek_version=2),
        )

    assert str(excinfo.value) == REFERENCE_NOT_AVAILABLE_MESSAGE
    assert client.operations == []
    assert store.current is before
    assert store.writes == 0


# Store answers that do not say clearly whether the write happened


@pytest.mark.parametrize("answer", [1, 0, None], ids=["one", "zero", "none"])
def test_store_answer_that_is_not_a_bool_is_refused(answer):
    runtime = DevKeyProvider(keyring=standard_keyring())
    maintenance = DevMaintenanceKeyProvider(keyring=standard_keyring())
    before = initial_store().current
    store = AnsweringStore(before, answer)

    with pytest.raises(KeyUnavailableError) as excinfo:
        rewrap_with(
            store, maintenance, EnvelopeVerifier(provider=runtime), rewrap_task_for(before)
        )

    assert str(excinfo.value) == STORE_ANSWER_MESSAGE
    assert store.current is before


# Input checks


def test_tasks_reject_wrong_types_before_any_store_call():
    with pytest.raises(TypeError):
        rot.rewrap_stored_envelope(initial_store(), None, None, object())
    with pytest.raises(TypeError):
        reseal.reseal_stored_envelope(
            initial_store(), reader=None, sealer=None, verifier=None, task=object()
        )


@pytest.mark.parametrize("length", [0, 15, 17], ids=["empty", "short", "long"])
def test_reseal_task_rejects_a_dek_id_that_is_not_16_bytes(length):
    assert aad.DEK_ID_BYTE_LENGTH == 16

    with pytest.raises(ValueError):
        reseal.ResealTask(
            location=LOCATION,
            revision=REVISION,
            expected_generation=1,
            expected_wrapped=created_envelope().wrapped,
            expected_dek_id=bytes(length),
        )


def test_reseal_task_accepts_a_dek_id_of_16_bytes():
    task = reseal.ResealTask(
        location=LOCATION,
        revision=REVISION,
        expected_generation=1,
        expected_wrapped=created_envelope().wrapped,
        expected_dek_id=bytes(16),
    )

    assert task.expected_dek_id == bytes(16)
