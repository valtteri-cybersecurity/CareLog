"""AES-256-GCM encryption with a versioned binary payload.

The payload has these parts in this order and nothing else:

    magic "CLAE"      4 bytes
    payload format    1 byte
    algorithm suite   1 byte
    nonce             12 bytes
    ciphertext        0 to 65535 bytes
    authentication    16 bytes
    tag

This is an internal low-level building block. The caller must create a new
random key for every encryption and must never encrypt twice with one key.
Reusing a key together with a nonce would break the security of AES-GCM.
"""

import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from carelog.security.errors import EncryptedDataError

KEY_BYTE_LENGTH = 32
AAD_BYTE_LENGTH = 61
NONCE_BYTE_LENGTH = 12
TAG_BYTE_LENGTH = 16
MAX_PLAINTEXT_BYTE_LENGTH = 65535

PAYLOAD_MAGIC = b"CLAE"
PAYLOAD_FORMAT = 1
ALGORITHM_SUITE = 1

# Positions of the payload parts, counted in bytes from the start.
FORMAT_OFFSET = 4
SUITE_OFFSET = 5
NONCE_OFFSET = 6
CIPHERTEXT_OFFSET = NONCE_OFFSET + NONCE_BYTE_LENGTH

# The shortest payload has an empty ciphertext but still a full tag.
MIN_PAYLOAD_BYTE_LENGTH = CIPHERTEXT_OFFSET + TAG_BYTE_LENGTH
MAX_PAYLOAD_BYTE_LENGTH = MIN_PAYLOAD_BYTE_LENGTH + MAX_PLAINTEXT_BYTE_LENGTH

# Error messages are fixed so that keys and data can never appear in them.
KEY_TYPE_ERROR = "key must be bytes"
PLAINTEXT_TYPE_ERROR = "plaintext must be bytes"
AAD_TYPE_ERROR = "aad must be bytes"
PAYLOAD_TYPE_ERROR = "payload must be bytes"
KEY_LENGTH_ERROR = "invalid key length"
PLAINTEXT_LENGTH_ERROR = "invalid plaintext length"
AAD_LENGTH_ERROR = "invalid aad length"
# One shared message does not tell an attacker which check failed.
REJECTED_DATA_ERROR = "encrypted data was rejected"


def encrypt_bytes(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Encrypt the plaintext and return it as a complete payload.

    The additional authenticated data (aad) is not encrypted and not stored in
    the payload. The same aad is required again for decryption. An empty
    plaintext (zero bytes) is valid.
    """
    _check_key(key)
    _check_plaintext(plaintext)
    _check_aad(aad)

    # The nonce is created here for every call, so a caller cannot choose or
    # repeat it. If the secure random source fails, the error is passed on,
    # because a nonce from a weaker source must never be used.
    nonce = secrets.token_bytes(NONCE_BYTE_LENGTH)

    # The library appends the authentication tag to the ciphertext.
    ciphertext_and_tag = AESGCM(key).encrypt(nonce, plaintext, aad)

    version_bytes = bytes([PAYLOAD_FORMAT, ALGORITHM_SUITE])
    return PAYLOAD_MAGIC + version_bytes + nonce + ciphertext_and_tag


def validate_payload(payload: bytes) -> None:
    """Check the structure of a payload without using any key.

    Passing this check does not prove that the data is authentic. Only a
    successful decryption proves that.
    """
    _check_bytes_type(payload, PAYLOAD_TYPE_ERROR)

    # Check the size first, so that too short or too large data is rejected
    # before any further work.
    if len(payload) < MIN_PAYLOAD_BYTE_LENGTH:
        raise EncryptedDataError(REJECTED_DATA_ERROR)
    if len(payload) > MAX_PAYLOAD_BYTE_LENGTH:
        raise EncryptedDataError(REJECTED_DATA_ERROR)

    # Only the exact known values are accepted. Guessing other formats or
    # algorithms could let an attacker force a weaker choice.
    if not payload.startswith(PAYLOAD_MAGIC):
        raise EncryptedDataError(REJECTED_DATA_ERROR)
    if payload[FORMAT_OFFSET] != PAYLOAD_FORMAT:
        raise EncryptedDataError(REJECTED_DATA_ERROR)
    if payload[SUITE_OFFSET] != ALGORITHM_SUITE:
        raise EncryptedDataError(REJECTED_DATA_ERROR)


def decrypt_bytes(key: bytes, payload: bytes, aad: bytes) -> bytes:
    """Return the plaintext of an authentic payload or raise an error."""
    _check_key(key)
    _check_aad(aad)
    validate_payload(payload)

    nonce = payload[NONCE_OFFSET:CIPHERTEXT_OFFSET]
    ciphertext_and_tag = payload[CIPHERTEXT_OFFSET:]

    # The library returns plaintext only if the tag matches the key, nonce,
    # ciphertext and aad. Otherwise no plaintext is released at all.
    plaintext = None
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext_and_tag, aad)
    except InvalidTag:
        # The new error is raised below, outside this block, so that the
        # library error is not attached to it in the exception chain.
        pass

    # An empty plaintext is b"", which is a valid result and is not None.
    if plaintext is None:
        raise EncryptedDataError(REJECTED_DATA_ERROR)

    return plaintext


def _check_bytes_type(value: object, error_message: str) -> None:
    """Raise TypeError unless the value is exactly of type bytes."""
    # Compare the exact type. This rejects changeable values such as bytearray
    # and memoryview, and subclasses that could behave differently.
    if type(value) is not bytes:
        raise TypeError(error_message)


def _check_key(key: bytes) -> None:
    """Raise an error unless the key is exactly 32 bytes."""
    _check_bytes_type(key, KEY_TYPE_ERROR)
    # The library would also accept shorter AES keys, so check the size here.
    if len(key) != KEY_BYTE_LENGTH:
        raise ValueError(KEY_LENGTH_ERROR)


def _check_plaintext(plaintext: bytes) -> None:
    """Raise an error unless the plaintext is bytes within the size limit."""
    _check_bytes_type(plaintext, PLAINTEXT_TYPE_ERROR)
    if len(plaintext) > MAX_PLAINTEXT_BYTE_LENGTH:
        raise ValueError(PLAINTEXT_LENGTH_ERROR)


def _check_aad(aad: bytes) -> None:
    """Raise an error unless the aad is exactly 61 bytes."""
    _check_bytes_type(aad, AAD_TYPE_ERROR)
    # A fixed length means that encryption without a context is not possible.
    if len(aad) != AAD_BYTE_LENGTH:
        raise ValueError(AAD_LENGTH_ERROR)
