"""Independent verification of a new envelope (SEC-11).

Before a rewrapped or resealed envelope replaces the stored one, it must be
proven readable. The verifier is a separate, narrow capability with its own
provider instance and workload credentials that only need to unwrap. It must
not be part of a maintenance workload, which never receives a plaintext data
key.

A successful authentication of an unchanged payload also proves that a new
wrapper holds the same data key and that the context did not change. The
decrypted value is discarded at once and never returned.
"""

from typing import NoReturn

from carelog.security.envelope import EncryptedEnvelope
from carelog.security.envelope import open_field
from carelog.security.key_management import SECRET_CHANGE_ERROR
from carelog.security.key_management import SECRET_COPY_ERROR
from carelog.security.key_management import RuntimeKeyProvider


class EnvelopeVerifier:
    """Proves that an envelope can be read, without releasing its content."""

    __slots__ = ("_provider",)

    def __init__(self, *, provider: RuntimeKeyProvider) -> None:
        # object.__setattr__ is needed because __setattr__ below refuses.
        object.__setattr__(self, "_provider", provider)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError(SECRET_CHANGE_ERROR)

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError(SECRET_CHANGE_ERROR)

    def __reduce__(self) -> NoReturn:
        raise TypeError(SECRET_COPY_ERROR)

    def verify_envelope(
        self,
        envelope: EncryptedEnvelope,
        *,
        scope_id: bytes,
        field: tuple[int, int, int],
        record_id: int,
        revision: int,
    ) -> bool:
        """Return True if the envelope authenticates, else raise an error."""
        open_field(
            self._provider,
            envelope,
            scope_id=scope_id,
            field=field,
            record_id=record_id,
            revision=revision,
        )
        return True
