---
description: Core workspace rules for the WaxSeal (waxseal) zero-knowledge username messenger monorepo.
---

# Workspace Rules — WaxSeal (`waxseal`)

## 1. Monorepo Layout
This repository is a single-workspace monorepo with strict boundaries:
- `/spec`: Source of truth for protocol contracts (`protocol.md`) and settled architectural choices (`DECISIONS.md`).
- `/server`: Zero-knowledge relay server (REST registration/discovery + WebSocket store-and-forward queue + push triggers).
- `/mobile`: Cross-platform Flutter client targeting Android and iOS.

## 2. Spec-First Discipline
- Read `spec/protocol.md` and `spec/DECISIONS.md` before proposing or modifying any API endpoint, JSON envelope, WebSocket frame, database schema, or cryptographic routine.
- Never silently diverge from `spec/protocol.md`. If an implementation reveals a needed protocol change, update `spec/protocol.md` first and present the diff for approval before modifying `/server` or `/mobile`.
- Never re-litigate decisions recorded in `spec/DECISIONS.md` unless explicitly instructed.

## 3. Cryptographic & Security Guardrails
- **Never hand-roll cryptographic primitives.** Use audited `libsodium` bindings (Ed25519 for identity/signing, X25519 for key agreement, XChaCha20-Poly1305 for authenticated encryption, BLAKE2b for fingerprints) for v1.
- **Zero-knowledge server rule:** The relay server must NEVER receive, log, persist, or inspect plaintext message bodies or private keys.
- **Ephemeral queue rule:** Ciphertext stored for offline delivery must be purged immediately upon signed/authenticated client `ACK` or TTL expiration.
- **No hardware IDs or phone numbers:** Do not request IMEI, IMSI, phone numbers, or contact-list uploads. Identity is strictly derived from the on-device cryptographic keypair plus a signed username claim.
- **Local storage rule:** Chat history and key material on mobile must be stored encrypted at rest (SQLCipher + OS Keychain/Keystore) and explicitly excluded from cloud backups (iCloud / Google Auto Backup).

## 4. Engineering Workflow
- Present a concise Implementation Plan before scaffolding a new milestone or modifying multiple files.
- Keep changes small, modular, and verifiable with automated tests.
- For `/server`, maintain an integration test harness using two headless virtual clients to verify registration, challenge-response WebSocket auth, end-to-end encryption/decryption, offline queuing, and immediate server deletion after `ACK`.
- Avoid adding unnecessary third-party frameworks or external messaging SDKs; keep dependencies minimal and inspectable.
