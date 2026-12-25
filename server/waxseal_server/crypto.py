"""Zero-knowledge relay cryptographic helpers (base64url codec + Ed25519 verification).

Per GEMINI.md Rule 3, the server never possesses private keys and never decrypts
message ciphertexts; only public-key signature verification and random challenge
nonce generation live in server code.
"""

from __future__ import annotations

import base64
import re

import nacl.exceptions
import nacl.signing
import nacl.utils

ED25519_PUB_LEN = 32
X25519_PUB_LEN = 32
ED25519_SIG_LEN = 64
AUTH_NONCE_LEN = 32
AEAD_NONCE_LEN = 24
AEAD_TAG_LEN = 16

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$", re.ASCII)


def b64url_encode(raw: bytes) -> str:
    """Encode bytes using RFC 4648 Section 5 URL-safe Base64 without padding."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(
    encoded: str,
    *,
    expected_len: int | None = None,
    min_len: int | None = None,
    max_len: int | None = None,
) -> bytes:
    """Strictly decode unpadded URL-safe Base64 (RFC 4648 Section 5).

    Rejects standard base64 ('+', '/'), '=' padding, whitespace, invalid lengths,
    and non-canonical trailing padding bits.
    """
    if not isinstance(encoded, str) or not encoded:
        raise ValueError("Base64url field must be a non-empty string")
    if not _B64URL_RE.fullmatch(encoded):
        raise ValueError("Invalid characters or padding in base64url string")
    if len(encoded) % 4 == 1:
        raise ValueError("Invalid base64url length")

    padded = encoded + ("=" * (-len(encoded) % 4))
    raw = base64.urlsafe_b64decode(padded)
    if b64url_encode(raw) != encoded:
        raise ValueError("Non-canonical base64url trailing bits")

    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"Expected {expected_len} bytes, got {len(raw)}")
    if min_len is not None and len(raw) < min_len:
        raise ValueError(f"Expected at least {min_len} bytes, got {len(raw)}")
    if max_len is not None and len(raw) > max_len:
        raise ValueError(f"Expected at most {max_len} bytes, got {len(raw)}")
    return raw


def generate_challenge_nonce() -> str:
    """Generate a fresh 32-byte random nonce encoded as unpadded base64url."""
    return b64url_encode(nacl.utils.random(AUTH_NONCE_LEN))


def build_register_payload(
    username: str,
    id_pub: str,
    enc_pub: str,
    timestamp: int,
) -> bytes:
    """Build canonical REGISTER_V1 payload bytes per spec/protocol.md Section 3.1."""
    return f"REGISTER_V1\n{username}\n{id_pub}\n{enc_pub}\n{timestamp}".encode("utf-8")


def build_auth_payload(username: str, nonce: str) -> bytes:
    """Build canonical AUTH_V1 payload bytes per spec/protocol.md Section 4.1."""
    return f"AUTH_V1\n{username}\n{nonce}".encode("utf-8")


def build_msg_payload(
    msg_id: str,
    sender: str,
    recipient: str,
    nonce: str,
    ciphertext: str,
) -> bytes:
    """Build canonical MSG_V1 payload bytes per spec/protocol.md Section 4.2."""
    return f"MSG_V1\n{msg_id}\n{sender}\n{recipient}\n{nonce}\n{ciphertext}".encode(
        "utf-8"
    )


def verify_ed25519_signature(
    id_pub_b64: str,
    payload: bytes,
    signature_b64: str,
) -> bool:
    """Verify a detached Ed25519 signature against a base64url public key."""
    try:
        pub_bytes = b64url_decode(id_pub_b64, expected_len=ED25519_PUB_LEN)
        sig_bytes = b64url_decode(signature_b64, expected_len=ED25519_SIG_LEN)
        verify_key = nacl.signing.VerifyKey(pub_bytes)
        verify_key.verify(payload, sig_bytes)
        return True
    except (ValueError, nacl.exceptions.CryptoError):
        return False


def verify_register_signature(
    username: str,
    id_pub: str,
    enc_pub: str,
    timestamp: int,
    signature: str,
) -> bool:
    payload = build_register_payload(username, id_pub, enc_pub, timestamp)
    return verify_ed25519_signature(id_pub, payload, signature)


def verify_auth_signature(
    username: str,
    nonce: str,
    id_pub: str,
    signature: str,
) -> bool:
    payload = build_auth_payload(username, nonce)
    return verify_ed25519_signature(id_pub, payload, signature)


def verify_msg_signature(
    msg_id: str,
    sender: str,
    recipient: str,
    nonce: str,
    ciphertext: str,
    id_pub: str,
    signature: str,
) -> bool:
    payload = build_msg_payload(msg_id, sender, recipient, nonce, ciphertext)
    return verify_ed25519_signature(id_pub, payload, signature)
