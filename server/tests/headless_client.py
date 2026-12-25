"""Headless WaxSeal v1 virtual client using PyNaCl (libsodium) for E2EE integration tests."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx
import nacl.bindings
import nacl.encoding
import nacl.exceptions
import nacl.hash
import nacl.public
import nacl.signing
import nacl.utils
import websockets.asyncio.client
from websockets.asyncio.client import ClientConnection

from waxseal_server.crypto import (
    AEAD_NONCE_LEN,
    ED25519_PUB_LEN,
    ED25519_SIG_LEN,
    X25519_PUB_LEN,
    b64url_decode,
    b64url_encode,
    build_auth_payload,
    build_msg_payload,
    build_register_payload,
)


class BundleVerificationError(Exception):
    """Raised when a fetched user bundle fails REGISTER_V1 signature verification."""


class SecurityKeyChangedError(Exception):
    """Raised when a previously TOFU-pinned contact returns a mutated identity or encryption key."""


class MessageIntegrityError(Exception):
    """Raised when an incoming envelope fails MSG_V1 signature or AEAD authentication."""


@dataclass(frozen=True, slots=True)
class PinnedContact:
    username: str
    id_pub: str
    enc_pub: str
    fingerprint_hex: str


@dataclass(frozen=True, slots=True)
class DecryptedMessage:
    msg_id: str
    sender: str
    recipient: str
    sent_at: int
    body: str
    ciphertext: str


def compute_safety_fingerprint(id_pub_raw: bytes, enc_pub_raw: bytes) -> bytes:
    """Compute 32-byte BLAKE2b-256 safety fingerprint over raw_32b(id_pub) || raw_32b(enc_pub)."""
    return nacl.hash.blake2b(
        id_pub_raw + enc_pub_raw,
        digest_size=32,
        encoder=nacl.encoding.RawEncoder,
    )


class HeadlessClient:
    """Simulated mobile device maintaining on-device Ed25519/X25519 keys, TOFU pins, and inbox."""

    def __init__(
        self,
        username: str,
        *,
        http: httpx.AsyncClient,
        ws_url: str,
        clock: Callable[[], float],
        ed25519_seed: bytes | None = None,
        x25519_secret: bytes | None = None,
    ) -> None:
        self.username = username
        self._http = http
        self._ws_url = ws_url
        self._clock = clock

        self._id_signing_key = (
            nacl.signing.SigningKey(ed25519_seed)
            if ed25519_seed is not None
            else nacl.signing.SigningKey.generate()
        )
        self._enc_private_key = (
            nacl.public.PrivateKey(x25519_secret)
            if x25519_secret is not None
            else nacl.public.PrivateKey.generate()
        )

        self.id_pub_raw = bytes(self._id_signing_key.verify_key)
        self.enc_pub_raw = bytes(self._enc_private_key.public_key)
        self.id_pub = b64url_encode(self.id_pub_raw)
        self.enc_pub = b64url_encode(self.enc_pub_raw)
        self.fingerprint_raw = compute_safety_fingerprint(
            self.id_pub_raw, self.enc_pub_raw
        )
        self.fingerprint_hex = self.fingerprint_raw.hex()

        self.contacts: dict[str, PinnedContact] = {}
        self.inbox: list[DecryptedMessage] = []
        self.delivery_receipts: list[dict[str, Any]] = []
        self.ws: ClientConnection | None = None

    # ------------------------------------------------------------------
    # Directory Registration & TOFU Discovery (Section 3)
    # ------------------------------------------------------------------

    def sign_registration_bundle(self, *, timestamp: int | None = None) -> dict[str, Any]:
        ts = int(self._clock()) if timestamp is None else timestamp
        canonical = build_register_payload(
            self.username, self.id_pub, self.enc_pub, ts
        )
        sig = self._id_signing_key.sign(canonical).signature
        return {
            "username": self.username,
            "id_pub": self.id_pub,
            "enc_pub": self.enc_pub,
            "timestamp": ts,
            "signature": b64url_encode(sig),
        }

    async def register(self, *, timestamp: int | None = None) -> httpx.Response:
        payload = self.sign_registration_bundle(timestamp=timestamp)
        return await self._http.post("/v1/register", json=payload)

    def verify_and_pin_bundle(self, bundle: dict[str, Any]) -> PinnedContact:
        """Verify REGISTER_V1 signature on a directory bundle and enforce TOFU pinning."""
        peer = bundle["username"]
        id_pub = bundle["id_pub"]
        enc_pub = bundle["enc_pub"]
        timestamp = bundle["timestamp"]
        signature = bundle["signature"]

        try:
            id_pub_raw = b64url_decode(id_pub, expected_len=ED25519_PUB_LEN)
            enc_pub_raw = b64url_decode(enc_pub, expected_len=X25519_PUB_LEN)
            sig_raw = b64url_decode(signature, expected_len=ED25519_SIG_LEN)
            canonical = build_register_payload(peer, id_pub, enc_pub, timestamp)
            nacl.signing.VerifyKey(id_pub_raw).verify(canonical, sig_raw)
        except (KeyError, TypeError, ValueError, nacl.exceptions.CryptoError) as exc:
            raise BundleVerificationError(
                f"Invalid REGISTER_V1 bundle for {peer}: {exc}"
            ) from exc

        existing = self.contacts.get(peer)
        if existing is not None and (
            existing.id_pub != id_pub or existing.enc_pub != enc_pub
        ):
            raise SecurityKeyChangedError(
                f"Security key changed for pinned contact @{peer}!"
            )

        fp_hex = compute_safety_fingerprint(id_pub_raw, enc_pub_raw).hex()
        contact = PinnedContact(
            username=peer,
            id_pub=id_pub,
            enc_pub=enc_pub,
            fingerprint_hex=fp_hex,
        )
        self.contacts[peer] = contact
        return contact

    async def lookup_and_pin(self, peer_username: str) -> PinnedContact:
        resp = await self._http.get(f"/v1/users/{peer_username}")
        resp.raise_for_status()
        return self.verify_and_pin_bundle(resp.json())

    # ------------------------------------------------------------------
    # WebSocket Auth & Frame Helpers (Section 4)
    # ------------------------------------------------------------------

    def sign_auth_challenge(self, nonce: str) -> dict[str, str]:
        canonical = build_auth_payload(self.username, nonce)
        sig = self._id_signing_key.sign(canonical).signature
        return {
            "type": "auth_response",
            "username": self.username,
            "signature": b64url_encode(sig),
        }

    async def connect(self) -> tuple[int, list[dict[str, Any]]]:
        """Connect, authenticate via Ed25519 challenge-response, and collect initial flushed frames."""
        ws = await websockets.asyncio.client.connect(self._ws_url)
        self.ws = ws

        challenge = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
        assert challenge["type"] == "auth_challenge"

        auth_resp = self.sign_auth_challenge(challenge["nonce"])
        await ws.send(json.dumps(auth_resp))

        auth_ok = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
        if auth_ok.get("type") != "auth_ok":
            raise RuntimeError(f"Authentication failed: {auth_ok}")

        queued_count = int(auth_ok["queued_count"])
        flushed: list[dict[str, Any]] = []
        for _ in range(queued_count):
            frame = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
            assert frame["type"] == "deliver_msg"
            flushed.append(frame)

        return queued_count, flushed

    async def disconnect(self) -> None:
        if self.ws is not None:
            await self.ws.close()
            self.ws = None

    async def recv_json(self, timeout: float = 3.0) -> dict[str, Any]:
        if self.ws is None:
            raise RuntimeError("WebSocket is not connected")
        raw = await asyncio.wait_for(self.ws.recv(), timeout=timeout)
        return json.loads(raw)

    async def send_raw_json(self, obj: dict[str, Any]) -> None:
        if self.ws is None:
            raise RuntimeError("WebSocket is not connected")
        await self.ws.send(json.dumps(obj))

    # ------------------------------------------------------------------
    # E2EE Encryption, Signing, Verification, Decryption & ACK
    # ------------------------------------------------------------------

    def derive_shared_key(self, peer_enc_pub_b64: str) -> bytes:
        peer_pub_raw = b64url_decode(peer_enc_pub_b64, expected_len=X25519_PUB_LEN)
        return nacl.bindings.crypto_box_beforenm(
            peer_pub_raw, bytes(self._enc_private_key)
        )

    def build_encrypted_envelope(
        self,
        recipient: str,
        body: str,
        *,
        msg_id: str | None = None,
        sent_at: int | None = None,
        nonce_raw: bytes | None = None,
    ) -> dict[str, Any]:
        contact = self.contacts.get(recipient)
        if contact is None:
            raise KeyError(f"Contact @{recipient} is not pinned via TOFU")

        mid = str(uuid.uuid4()) if msg_id is None else msg_id
        ts = int(self._clock()) if sent_at is None else sent_at
        inner_json = json.dumps(
            {"msg_id": mid, "sent_at": ts, "body": body},
            separators=(",", ":"),
        ).encode("utf-8")

        shared_key = self.derive_shared_key(contact.enc_pub)
        nonce_bytes = (
            nacl.utils.random(AEAD_NONCE_LEN) if nonce_raw is None else nonce_raw
        )
        ciphertext_bytes = (
            nacl.bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
                inner_json,
                b"",
                nonce_bytes,
                shared_key,
            )
        )

        nonce_b64 = b64url_encode(nonce_bytes)
        ciphertext_b64 = b64url_encode(ciphertext_bytes)
        canonical_msg = build_msg_payload(
            mid, self.username, recipient, nonce_b64, ciphertext_b64
        )
        sig_b64 = b64url_encode(
            self._id_signing_key.sign(canonical_msg).signature
        )

        return {
            "type": "send_msg",
            "proto_ver": 1,
            "msg_id": mid,
            "from": self.username,
            "to": recipient,
            "nonce": nonce_b64,
            "ciphertext": ciphertext_b64,
            "signature": sig_b64,
            "sent_at": ts,
        }

    async def send_encrypted(
        self,
        recipient: str,
        body: str,
        *,
        msg_id: str | None = None,
        nonce_raw: bytes | None = None,
    ) -> dict[str, Any]:
        if recipient not in self.contacts:
            await self.lookup_and_pin(recipient)
        envelope = self.build_encrypted_envelope(
            recipient,
            body,
            msg_id=msg_id,
            nonce_raw=nonce_raw,
        )
        await self.send_raw_json(envelope)
        while True:
            frame = await self.recv_json()
            if frame.get("type") == "delivery_receipt":
                self.delivery_receipts.append(frame)
                continue
            return frame

    def verify_and_decrypt(self, frame: dict[str, Any]) -> DecryptedMessage:
        if frame.get("type") != "deliver_msg":
            raise MessageIntegrityError(f"Expected deliver_msg, got {frame.get('type')}")
        if frame.get("to") != self.username:
            raise MessageIntegrityError("Recipient mismatch on incoming deliver_msg")

        sender = frame["from"]
        contact = self.contacts.get(sender)
        if contact is None:
            raise MessageIntegrityError(f"Sender @{sender} is not TOFU-pinned")

        msg_id = frame["msg_id"]
        nonce_b64 = frame["nonce"]
        ciphertext_b64 = frame["ciphertext"]
        sig_b64 = frame["signature"]

        try:
            id_pub_raw = b64url_decode(contact.id_pub, expected_len=ED25519_PUB_LEN)
            sig_raw = b64url_decode(sig_b64, expected_len=ED25519_SIG_LEN)
            nonce_raw = b64url_decode(nonce_b64, expected_len=AEAD_NONCE_LEN)
            ct_raw = b64url_decode(ciphertext_b64, min_len=16)
        except ValueError as exc:
            raise MessageIntegrityError(f"Malformed binary field: {exc}") from exc

        canonical = build_msg_payload(
            msg_id, sender, self.username, nonce_b64, ciphertext_b64
        )
        try:
            nacl.signing.VerifyKey(id_pub_raw).verify(canonical, sig_raw)
        except nacl.exceptions.CryptoError as exc:
            raise MessageIntegrityError("Outer MSG_V1 Ed25519 signature invalid") from exc

        shared_key = self.derive_shared_key(contact.enc_pub)
        try:
            plaintext_bytes = (
                nacl.bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
                    ct_raw,
                    b"",
                    nonce_raw,
                    shared_key,
                )
            )
        except nacl.exceptions.CryptoError as exc:
            raise MessageIntegrityError(
                "XChaCha20-Poly1305 authentication tag verification failed"
            ) from exc

        inner = json.loads(plaintext_bytes.decode("utf-8"))
        if inner.get("msg_id") != msg_id:
            raise MessageIntegrityError(
                "Inner payload msg_id does not match signed outer msg_id"
            )

        decrypted = DecryptedMessage(
            msg_id=msg_id,
            sender=sender,
            recipient=self.username,
            sent_at=int(inner["sent_at"]),
            body=str(inner["body"]),
            ciphertext=ciphertext_b64,
        )
        self.inbox.append(decrypted)
        return decrypted

    async def send_ack(self, msg_id: str) -> None:
        await self.send_raw_json({"type": "client_ack", "msg_id": msg_id})

    async def receive_decrypt_and_ack(self, timeout: float = 3.0) -> DecryptedMessage:
        frame = await self.recv_json(timeout=timeout)
        msg = self.verify_and_decrypt(frame)
        await self.send_ack(msg.msg_id)
        return msg
