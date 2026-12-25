# Protocol Specification — WaxSeal (v0.1 Draft)

Status: **Draft v0.1 (Baseline for Phase 1 Implementation)**  
Scope: Text-only, zero-knowledge, username-based end-to-end encrypted messaging for Android and iOS.

---

## 1. Design Goals & Trust Model

1. **No Phone Numbers or Hardware IDs:** Users are identified by an on-device cryptographic keypair, with a human-readable `@username` bound to that keypair by a signature.
2. **Zero-Knowledge Relay:** The server acts solely as a signed directory and temporary encrypted mailbox ("dumb post office"). A compromised server cannot read message content or forge a user's identity key without client detection.
3. **Asynchronous Delivery:** Messages sent to offline devices are queued as opaque ciphertext until the recipient reconnects and acknowledges receipt, at which point the server deletes the ciphertext.
4. **v1 Simplicity, v2 Upgradability:** Every message envelope carries a `proto_ver` field so v1 (`libsodium` authenticated box/AEAD) can later be upgraded to v2 (Double Ratchet / `libsignal`) without breaking transport framing.

### Threat Assumptions
- **Trusted:** The user's unlocked local device and OS hardware keystore.
- **Untrusted:** The network transport (mitigated by TLS 1.3 + E2EE), the relay server (mitigated by E2EE + key fingerprints), and Apple/Google push services (mitigated by sending only wake-up pings or ciphertext).

---

## 2. Cryptographic Primitives (v1 — `libsodium`)

All binary fields serialized in JSON MUST use **URL-safe Base64 without padding** (RFC 4648 Section 5) unless noted otherwise.

| Purpose | Primitive (`libsodium`) | Key / Output Size |
| :--- | :--- | :--- |
| **Identity Signing Keypair** | `Ed25519` (`crypto_sign`) | 32-byte public (`id_pub`), 64-byte secret (`id_priv`) |
| **Message Encryption Keypair** | `X25519` (`crypto_box` / Curve25519) | 32-byte public (`enc_pub`), 32-byte secret (`enc_priv`) |
| **Authenticated Message Cipher** | `XChaCha20-Poly1305` (via `crypto_box` / `crypto_aead_xchacha20poly1305_ietf`) | 24-byte nonce, 16-byte MAC tag |
| **Safety Fingerprint** | `BLAKE2b-256` (`crypto_generichash`) | 32 bytes displayed as grouped hex/digits |

### Key Binding
On first launch, the client generates both an Ed25519 identity keypair and an X25519 encryption keypair. The Ed25519 key signs the X25519 public key and the claimed `@username` so no relay can substitute the encryption key silently.

Deterministic cross-language reference vectors for all v1 primitives and canonical envelopes (`REGISTER_V1`, `AUTH_V1`, `MSG_V1`, and `XChaCha20-Poly1305`) are maintained in `spec/test_vectors_v1.json`.

### Username Rules
- Format: lowercase ASCII `^[a-z0-9_]{3,24}$`
- Stored and compared canonically in lowercase.
- Uniqueness is enforced first-come-first-served by the directory server.

---

## 3. REST API — Registration & Discovery

Base path: `/v1` over HTTPS (TLS 1.3 recommended).

### 3.1 Register Username
`POST /v1/register`

Claims a username and publishes the user's public key bundle.

**Canonical Signed Payload (UTF-8 string joined by newline `\n`):**
```text
REGISTER_V1
<username>
<id_pub_b64>
<enc_pub_b64>
<timestamp_unix_sec>
```

**Request Body:**
```json
{
  "username": "alice",
  "id_pub": "<base64url-ed25519-pub>",
  "enc_pub": "<base64url-x25519-pub>",
  "timestamp": 1766610000,
  "signature": "<base64url-ed25519-sig-over-canonical-payload>",
  "pow_nonce": "<optional-anti-spam-nonce>"
}
```

**Server Validation Rules:**
1. Verify `username` matches `^[a-z0-9_]{3,24}$`.
2. Verify `timestamp` is within +/- 300 seconds of server UTC time.
3. Verify `signature` using `id_pub` over the canonical payload.
4. Reject with `409 Conflict` if `username` is already claimed.
5. Reject with `429 Too Many Requests` if IP rate limit is exceeded.

**Response (`201 Created`):**
```json
{
  "status": "registered",
  "username": "alice",
  "registered_at": 1766610000
}
```

### 3.2 Lookup User Bundle
`GET /v1/users/{username}`

Returns the signed public key bundle for a handle.

**Response (`200 OK`):**
```json
{
  "username": "bob",
  "id_pub": "<base64url-ed25519-pub>",
  "enc_pub": "<base64url-x25519-pub>",
  "timestamp": 1766610000,
  "signature": "<base64url-ed25519-sig>"
}
```

**Client Verification Rules (Mandatory):**
1. Reconstruct the canonical `REGISTER_V1` payload and verify `signature` against `id_pub`. Reject the bundle if invalid.
2. Pin `id_pub` locally on first contact (Trust On First Use — TOFU).
3. If a previously known contact ever returns a different `id_pub`, halt sending and display a prominent **Security Key Changed** warning until the user explicitly re-verifies.

---

## 4. WebSocket Transport & Message Lifecycle

Endpoint: `WSS /v1/ws`

### 4.1 Challenge-Response Authentication
Passwords and static API tokens are NOT used.

1. Client opens WebSocket connection.
2. Server immediately sends a 32-byte random nonce:
   ```json
   {
     "type": "auth_challenge",
     "nonce": "<base64url-32-bytes>",
     "expires_at": 1766610030
   }
   ```
3. Client signs `AUTH_V1\n<username>\n<nonce>` with its Ed25519 `id_priv` and responds:
   ```json
   {
     "type": "auth_response",
     "username": "alice",
     "signature": "<base64url-ed25519-sig>"
   }
   ```
4. Server verifies the signature against the registered `id_pub` for `alice`. On success:
   ```json
   {
     "type": "auth_ok",
     "queued_count": 2
   }
   ```
   The server then immediately flushes any queued offline envelopes for `alice`.

### 4.2 End-to-End Encrypted Message Envelope
Before sending, Alice's client constructs a plaintext JSON inner payload:
```json
{
  "msg_id": "01940000-0000-7000-8000-000000000001",
  "sent_at": 1766610123,
  "body": "Hello from scratch."
}
```
Alice encrypts the UTF-8 inner JSON bytes in two exact `libsodium` steps:
1. **Shared Key Derivation (`X25519` + `HSalsa20`):** `shared_key = crypto_box_beforenm(bob.enc_pub, alice.enc_priv)` (32 bytes; symmetric with `crypto_box_beforenm(alice.enc_pub, bob.enc_priv)`).
2. **AEAD Encryption (`XChaCha20-Poly1305` IETF):** `ciphertext = crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext_utf8, aad=b"", nonce=nonce_24b, key=shared_key)` using empty Additional Authenticated Data (`b""`, 0 bytes) and a fresh cryptographically random 24-byte `nonce`.

Alice signs the outer routing metadata + ciphertext (`MSG_V1\n<msg_id>\n<from>\n<to>\n<nonce>\n<ciphertext>`) with `alice.id_priv` so the relay and recipient can verify authenticity without decrypting.

**Client -> Server (`send_msg`):**
```json
{
  "type": "send_msg",
  "proto_ver": 1,
  "msg_id": "01940000-0000-7000-8000-000000000001",
  "from": "alice",
  "to": "bob",
  "nonce": "<base64url-24-bytes>",
  "ciphertext": "<base64url-encrypted-payload>",
  "signature": "<base64url-ed25519-sig>",
  "sent_at": 1766610123
}
```

**Server Behavior:**
1. Confirm `from` matches the authenticated WebSocket session's username, `to` is a registered username, and the Ed25519 `signature` over `MSG_V1` verifies against `from`'s `id_pub`.
2. Enforce maximum payload size (16 KiB decoded `ciphertext` max for text-only v1).
3. Handle `msg_id` idempotency strictly by routing tuple: if `msg_id` already exists in the queue with the same `(from, to)`, return `server_ack` idempotently; otherwise reject with an `error` frame (`code: "duplicate_msg_id"`).
4. Return a server acceptance receipt to Alice:
   ```json
   {
     "type": "server_ack",
     "msg_id": "01940000-0000-7000-8000-000000000001",
     "received_at": 1766610124
   }
   ```
5. If `bob` has an active WebSocket session, forward the envelope immediately as `"type": "deliver_msg"`.
6. Regardless of online status, hold the envelope in the ephemeral offline queue (TTL: 7 days max) **until** `bob` sends `client_ack`. If `bob` is offline, fire a push wake-up (Section 5).

### 4.3 Delivery Acknowledgment & Immediate Purge
After `bob`'s client verifies `signature`, decrypts `ciphertext`, and commits the message to its local encrypted SQLCipher database, `bob` sends:

**Client -> Server (`client_ack`):**
```json
{
  "type": "client_ack",
  "msg_id": "01940000-0000-7000-8000-000000000001"
}
```

**Server Behavior:**
- Immediately **DELETE** the stored envelope for `msg_id` from the queue, scoped strictly to the authenticated recipient (`to == session.username`).
- Forward a lightweight delivery receipt to `alice` if online:
  ```json
  {
    "type": "delivery_receipt",
    "msg_id": "01940000-0000-7000-8000-000000000001",
    "delivered_at": 1766610125
  }
  ```

### 4.4 WebSocket Error Frame
When authentication or frame validation fails over `WSS /v1/ws`, the server responds with a structured error frame (closing the connection immediately for authentication failures, or keeping the authenticated session open for recoverable per-message errors):
```json
{
  "type": "error",
  "code": "duplicate_msg_id",
  "detail": "msg_id already exists for a different sender/recipient pair",
  "msg_id": "01940000-0000-7000-8000-000000000001"
}
```
(`msg_id` is included when the error applies to a specific message frame and omitted otherwise.)

---

## 5. Background Push Wake-Up Contract (Phase 3)

Clients optionally register a platform push token via an authenticated endpoint:
`POST /v1/push-token` (`{ "platform": "android" | "ios", "token": "<fcm_or_apns_token>" }`)

- **Android (FCM Data Message):** Server sends a high-priority data-only payload containing only `{ "event": "new_message", "msg_id": "..." }` (or the encrypted envelope if under 4 KiB). The app wakes in the background, fetches/decrypts locally, and renders the OS notification.
- **iOS (APNs + Notification Service Extension):** Server sends `mutable-content: 1` with a generic fallback alert (`"New message"`) and the encrypted envelope (or fetch hint). The sandboxed NSE decrypts locally using Keychain keys and updates the banner before display.
- **Zero-Plaintext Guarantee:** Neither Apple nor Google ever receives message text or sender display names.

---

## 6. Local Mobile Storage & Recovery

- **Key Material:** Stored in **Android Keystore** / **iOS Keychain** (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`).
- **Message Store:** Local SQLite encrypted with **SQLCipher**, keyed by a random 256-bit DB key stored in Keystore/Keychain.
- **Cloud Backups:** Explicitly disabled for app database and key files (`android:allowBackup="false"` on Android; `NSURLIsExcludedFromBackupKey` on iOS).
- **Account Recovery (Phase 4):** 12-or-24-word BIP-39 style mnemonic seed derived deterministically into the Ed25519/X25519 master keypair, shown once at setup.

---

## 7. Phased Implementation Milestones

1. **Phase 1 — Relay Server & Headless Test Harness (`/server`):** Implement `/v1/register`, `/v1/users/{username}`, `/v1/ws`, ephemeral queue, and two-client automated E2EE integration tests.
2. **Phase 2 — Flutter Text-Only MVP (`/mobile`):** Key generation, registration, contact lookup/TOFU pinning, SQLCipher storage, and live encrypted chat while open.
3. **Phase 3 — Hardware Keystore & Push Wake-Ups:** Android Keystore + FCM data notifications first, followed by iOS Keychain + Swift NSE.
4. **Phase 4 — Hardening & v2 Crypto Upgrade:** Anti-spam PoW, recovery seed phrase, multi-device linking, and optional `proto_ver: 2` Double Ratchet upgrade.
