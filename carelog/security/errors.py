"""Error types of the CareLog security package."""


class EncryptedDataError(Exception):
    """Encrypted data is malformed, unsupported or fails authentication."""
