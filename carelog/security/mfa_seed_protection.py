"""Protection of TOTP seeds with the envelope encryption of SEC-04 to SEC-12.

A TOTP seed is a secret that proves possession of an authenticator. It is
stored only as an EncryptedEnvelope (carelog.security.envelope): AES-256-GCM
with a data key (DEK) of its own for every seed, a key encryption key (KEK) of
the approved key purpose "authenticator-seed", and the versioned AAD of
carelog.security.aad (field AUTHENTICATOR_TOTP_SEED). The AAD binds the
ciphertext to the trusted scope, the authenticator id and the revision of the
seed, so ciphertext that is moved to another authenticator, another user's
record or another purpose does not open.

The scope id comes from trusted server state (the immutable crypto scope of the
global identity data, a decision that is still open: see
cryptographic-implementation-contracts.md) and the authenticator id and the
revision come from the stored row of the authenticator that was selected for the
trusted user, never from a request.

Nothing here keeps state: no seed, key or provider is stored in a module, a cache
or a file, and every open call unwraps the data key again. A failure of the key
service or of the decryption never gives a plaintext fallback: the callers fail
closed. The plaintext seed exists only in the local variables of one call.

Python cannot wipe memory. The seed bytes are dropped as soon as possible, but
the interpreter can keep a copy until the memory is reused: this is an accepted
limit of the platform, not a protection.
"""

from carelog.security import aad
from carelog.security.envelope import EncryptedEnvelope
from carelog.security.envelope import encrypted_envelope_from_storage
from carelog.security.envelope import open_field
from carelog.security.envelope import seal_field
from carelog.security.errors import EncryptedDataError
from carelog.security.key_management import RuntimeKeyProvider
from carelog.security.totp import SECRET_BYTE_LENGTH

SEED_FIELD = aad.AUTHENTICATOR_TOTP_SEED
# A new seed is a new authenticator, so the revision of a seed is always 1.
SEED_REVISION = 1

SEED_ERROR = "TOTP seed was rejected"
STORED_ERROR = "stored authenticator values were rejected"

STORED_KEYS = (
    "id",
    "version",
    "aad_version",
    "dek_id",
    "provider_id",
    "kek_id",
    "kek_version",
    "wrapped_key",
    "payload",
)


def seal_totp_seed(
    provider: RuntimeKeyProvider,
    *,
    scope_id: bytes,
    authenticator_id: int,
    seed: bytes,
) -> EncryptedEnvelope:
    """Encrypt a seed for one authenticator with a new data key.

    The seed must be exactly SECRET_BYTE_LENGTH bytes. Any error means that no
    envelope was produced.
    """
    if type(seed) is not bytes:
        raise TypeError(SEED_ERROR)
    if len(seed) != SECRET_BYTE_LENGTH:
        raise ValueError(SEED_ERROR)

    return seal_field(
        provider,
        scope_id=scope_id,
        field=SEED_FIELD,
        record_id=authenticator_id,
        revision=SEED_REVISION,
        plaintext=seed,
    )


def open_totp_seed(
    provider: RuntimeKeyProvider,
    stored: dict,
    *,
    scope_id: bytes,
) -> bytes:
    """Return the seed of a stored authenticator, or raise an error.

    stored is the dict of the repositories that read an authenticator for the
    "mfa" capability. The id and the version in it are the context of the
    AAD. Malformed values and a failed authentication raise EncryptedDataError,
    an unusable key service raises KeyUnavailableError, and a seed of a wrong
    size is rejected.
    """
    if type(stored) is not dict:
        raise EncryptedDataError(STORED_ERROR)
    for key in STORED_KEYS:
        if key not in stored:
            raise EncryptedDataError(STORED_ERROR)

    envelope = encrypted_envelope_from_storage(
        aad_version=stored["aad_version"],
        dek_id=stored["dek_id"],
        provider_id=stored["provider_id"],
        kek_id=stored["kek_id"],
        kek_version=stored["kek_version"],
        wrapped_key=stored["wrapped_key"],
        payload=stored["payload"],
    )

    seed = open_field(
        provider,
        envelope,
        scope_id=scope_id,
        field=SEED_FIELD,
        record_id=stored["id"],
        revision=stored["version"],
    )

    if len(seed) != SECRET_BYTE_LENGTH:
        raise EncryptedDataError(SEED_ERROR)
    return seed
