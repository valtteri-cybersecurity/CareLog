"""The maintenance side of the key management boundary.

Rewrapping moves a wrapped data key to the current version of its key
encryption key. The key service does this internally, so the program that asks
for it never receives the plaintext data key and needs no permission to unwrap.

Only maintenance code may import this module. The running application uses
key_management.py, whose error contract and adapter rules apply here too.

A rewrap stays on the same kek_id. Moving a data key to another logical key is
a separate replacement call that names its destination, and the provider must
have that exact pair approved. Neither changes the provider, the scope or the
purpose.

The checked functions cannot prove that the new wrapped key still holds the same
data key, because that would require the plaintext key. Every adapter must be
proven to keep the data key by tests that use test keys.
"""

from typing import Protocol

from carelog.security.errors import KeyUnavailableError
from carelog.security.key_management import PROVIDER_RESPONSE_ERROR
from carelog.security.key_management import KeyContext
from carelog.security.key_management import WrappedDataKey
from carelog.security.key_management import check_kek_id
from carelog.security.key_management import check_kek_version
from carelog.security.key_management import check_stored_key_request
from carelog.security.key_management import is_valid_wrapped_data_key
from carelog.security.key_management import read_provider_id

REPLACEMENT_DESTINATION_ERROR = "replacement needs another kek_id"


class MaintenanceKeyProvider(Protocol):
    """What a key provider of a maintenance program must offer."""

    @property
    def provider_id(self) -> str:
        """Return the name that is stored with every key of this provider."""

    def rewrap_data_key(
        self, wrapped: WrappedDataKey, *, context: KeyContext
    ) -> WrappedDataKey:
        """Wrap the same data key again with the current key version.

        The provider and kek_id stay the same and the version never goes down.
        The same context applies to the old and the new wrapped key.
        """

    def replace_data_key(
        self,
        wrapped: WrappedDataKey,
        *,
        context: KeyContext,
        destination_kek_id: str,
        destination_kek_version: int,
    ) -> WrappedDataKey:
        """Wrap the same data key with an approved replacement key.

        The provider and the context stay the same. The kek_id changes to the
        named destination, which the provider must have approved.
        """


def rewrap_checked_data_key(
    provider: MaintenanceKeyProvider,
    wrapped: WrappedDataKey,
    *,
    context: KeyContext,
) -> WrappedDataKey:
    """Rewrap a stored data key and check the answer."""
    provider_id = read_provider_id(provider)
    check_stored_key_request(provider_id, wrapped, context)

    rewrapped = provider.rewrap_data_key(wrapped, context=context)

    if not is_valid_wrapped_data_key(rewrapped):
        raise KeyUnavailableError(PROVIDER_RESPONSE_ERROR)
    if rewrapped.provider_id != provider_id:
        raise KeyUnavailableError(PROVIDER_RESPONSE_ERROR)
    if rewrapped.kek_id != wrapped.kek_id:
        raise KeyUnavailableError(PROVIDER_RESPONSE_ERROR)
    # Moving back to an older key version is never accepted.
    if rewrapped.kek_version < wrapped.kek_version:
        raise KeyUnavailableError(PROVIDER_RESPONSE_ERROR)

    return rewrapped


def replace_checked_data_key(
    provider: MaintenanceKeyProvider,
    wrapped: WrappedDataKey,
    *,
    context: KeyContext,
    destination_kek_id: str,
    destination_kek_version: int,
) -> WrappedDataKey:
    """Move a stored data key to another logical key and check the answer."""
    provider_id = read_provider_id(provider)
    check_stored_key_request(provider_id, wrapped, context)
    check_kek_id(destination_kek_id)
    check_kek_version(destination_kek_version)
    # A move within one kek_id is an ordinary rewrap with its own checks.
    if destination_kek_id == wrapped.kek_id:
        raise ValueError(REPLACEMENT_DESTINATION_ERROR)

    replaced = provider.replace_data_key(
        wrapped,
        context=context,
        destination_kek_id=destination_kek_id,
        destination_kek_version=destination_kek_version,
    )

    if not is_valid_wrapped_data_key(replaced):
        raise KeyUnavailableError(PROVIDER_RESPONSE_ERROR)
    if replaced.provider_id != provider_id:
        raise KeyUnavailableError(PROVIDER_RESPONSE_ERROR)
    if replaced.kek_id != destination_kek_id:
        raise KeyUnavailableError(PROVIDER_RESPONSE_ERROR)
    if replaced.kek_version != destination_kek_version:
        raise KeyUnavailableError(PROVIDER_RESPONSE_ERROR)

    return replaced
