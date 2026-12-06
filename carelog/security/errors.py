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


RECOVERY_REJECTED_ERROR = "disaster recovery was rejected"


class RecoveryRejectedError(Exception):
    """A disaster recovery step was rejected and traffic stays isolated.

    The message is fixed. blockers is a tuple of fixed codes that name what
    failed. Neither of them ever holds an input value, a key or personal data.
    """

    def __init__(self, blockers: tuple[str, ...]) -> None:
        super().__init__(RECOVERY_REJECTED_ERROR)
        self.blockers = tuple(blockers)

    def __reduce__(self) -> tuple[type, tuple[tuple[str, ...]]]:
        # Copying must keep the blockers, which are not part of args.
        return (RecoveryRejectedError, (self.blockers,))
