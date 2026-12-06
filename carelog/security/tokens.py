"""Secure random tokens and purpose-bound token hashing."""

import base64
import hashlib
import secrets

TOKEN_BYTE_LENGTH = 32
TOKEN_TEXT_LENGTH = 43
TOKEN_ALPHABET = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
    "0123456789"
    "-_"
)
# "mfa-challenge" and "recovery-proof" (SEC-25) are the purposes of the
# authentication challenge and of the proof of a used recovery code. Their digests
# are stored in mfa_challenges, so a digest of one purpose is never valid for
# another one.
ALLOWED_PURPOSES = (
    "session",
    "activation",
    "password-reset",
    "mfa-challenge",
    "recovery-proof",
)
HASH_LABEL = b"carelog-token-v1"
HASH_SEPARATOR = b"\x00"

# Error messages are fixed so that a secret token can never appear in them.
TOKEN_TYPE_ERROR = "token must be a str"
PURPOSE_TYPE_ERROR = "purpose must be a str"
INVALID_TOKEN_ERROR = "invalid token"
INVALID_PURPOSE_ERROR = "invalid token purpose"


def generate_token() -> str:
    """Return a new random token as 43 URL-safe characters."""
    # Use the secure random source of the operating system with an explicit
    # size of 256 bits. If it fails, the error is passed on to the caller,
    # because a token from a weaker source must never be created.
    random_bytes = secrets.token_bytes(TOKEN_BYTE_LENGTH)
    return _encode_token(random_bytes)


def hash_token(token: str, *, purpose: str) -> bytes:
    """Return the 32-byte SHA-256 digest of a token for one purpose."""
    # Compare the exact type, so that str subclasses cannot change how the
    # value behaves during the checks below.
    if type(token) is not str:
        raise TypeError(TOKEN_TYPE_ERROR)
    if type(purpose) is not str:
        raise TypeError(PURPOSE_TYPE_ERROR)
    if purpose not in ALLOWED_PURPOSES:
        raise ValueError(INVALID_PURPOSE_ERROR)

    token_bytes = _decode_token(token)

    # The purpose is part of the hashed data, so the same token gives a
    # different digest for each use. Zero bytes keep the parts separate.
    hash_input = HASH_LABEL + HASH_SEPARATOR
    hash_input += purpose.encode("ascii") + HASH_SEPARATOR
    hash_input += token_bytes
    return hashlib.sha256(hash_input).digest()


def _encode_token(token_bytes: bytes) -> str:
    """Encode bytes as URL-safe base64 text without padding."""
    padded_text = base64.urlsafe_b64encode(token_bytes)
    unpadded_text = padded_text.rstrip(b"=")
    return unpadded_text.decode("ascii")


def _decode_token(token: str) -> bytes:
    """Return the bytes of a valid token or raise ValueError."""
    if len(token) != TOKEN_TEXT_LENGTH:
        raise ValueError(INVALID_TOKEN_ERROR)

    # Check every character here. The base64 module would also accept "+" and
    # "/", and some of its functions silently skip unknown characters.
    for character in token:
        if character not in TOKEN_ALPHABET:
            raise ValueError(INVALID_TOKEN_ERROR)

    try:
        token_bytes = base64.b64decode(token + "=", altchars=b"-_", validate=True)
    except ValueError:
        # Empty bytes fail the length check below. Raising there, outside this
        # block, keeps the decoder error out of the exception chain.
        token_bytes = b""

    if len(token_bytes) != TOKEN_BYTE_LENGTH:
        raise ValueError(INVALID_TOKEN_ERROR)

    # The last character has unused bits, so several texts can decode to the
    # same bytes. Accept only the one text that our own encoder produces.
    if _encode_token(token_bytes) != token:
        raise ValueError(INVALID_TOKEN_ERROR)

    return token_bytes
