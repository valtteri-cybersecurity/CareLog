"""Error types of the CareLog security package."""


class EncryptedDataError(Exception):
    """Encrypted data is malformed, unsupported or fails authentication."""


class KeyUnavailableError(Exception):
    """A key or the key provider cannot be used.

    Examples are a missing or disabled key, a provider that is not approved and
    a provider that is misconfigured or does not answer correctly. Changed
    stored metadata can also name a missing key, so a service must give the
    same generic response for this error and for EncryptedDataError.
    """
