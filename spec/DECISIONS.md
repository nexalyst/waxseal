# Architecture Decision Records (ADR) — WaxSeal (`waxseal`)

Settled design choices for WaxSeal. Do not reverse these without an explicit decision update.

## ADR-001: Cryptographic Identity Over IMEI / Phone Numbers
- **Status:** Accepted
- **Context:** iOS and modern Android block third-party apps from reading hardware IMEIs, and phone numbers tie accounts to paid cellular carriers.
- **Decision:** Device identity is an on-device Ed25519/X25519 keypair. Public-facing handles are self-chosen `@usernames` cryptographically signed by the device's identity key.

## ADR-002: Clean-Slate Codebase With Vetted Crypto Primitives
- **Status:** Accepted
- **Context:** Building from scratch keeps the protocol, server, and mobile app small and fully understandable, without adopting heavy third-party messaging frameworks (e.g., Matrix SDKs).
- **Decision:** Write all protocol logic, relay server code, and mobile UI from scratch, but strictly delegate cryptographic math to audited `libsodium` bindings. Start v1 with static X25519 + XChaCha20-Poly1305 and version envelopes (`proto_ver: 1`) so v2 can introduce Double Ratchet forward secrecy cleanly.

## ADR-003: Single Monorepo & Spec-First Contract
- **Status:** Accepted
- **Context:** Developing a server and mobile client in parallel with AI agents risks wire-format drift between `/server` and `/mobile`.
- **Decision:** Keep `/spec`, `/server`, and `/mobile` in one monorepo under a single Antigravity Project. All agents load `/GEMINI.md` automatically and treat `/spec/protocol.md` as the binding wire contract.

## ADR-004: Cross-Platform Flutter Client
- **Status:** Accepted (Pending final check before Phase 2)
- **Context:** Targeting both Android and iOS without maintaining two full UI codebases.
- **Decision:** Use Flutter (Dart) for `/mobile` with native platform channels only where required (Keychain/Keystore, FCM, and the small Swift iOS Notification Service Extension).

## ADR-005: Relay Server Stack (Python 3.12+ / FastAPI)
- **Status:** Accepted
- **Context:** Phase 1 requires a minimal, inspectable zero-knowledge relay server with async WebSocket support, audited `libsodium` bindings, lightweight ephemeral persistence, and a headless two-client E2EE integration test harness.
- **Decision:** Implement `/server` in **Python 3.12+** using **FastAPI**, **Uvicorn**, **Pydantic**, **PyNaCl** (`libsodium`), **aiosqlite**, and **pytest**, isolated in a local `.venv` inside `/server`.
