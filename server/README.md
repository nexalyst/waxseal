# `/server` — WaxSeal Zero-Knowledge Relay Server (Phase 1)

This directory holds the clean-slate WaxSeal (`waxseal`) relay server implementing `spec/protocol.md`:
- `POST /v1/register` (signed username + public key registration)
- `GET /v1/users/{username}` (signed key bundle lookup)
- `WSS /v1/ws` (Ed25519 challenge-response auth, message relay, offline queue, immediate delete on `client_ack`)
- Two-client headless E2EE integration test suite

Stack (per `ADR-005`): **Python 3.12+**, **FastAPI**, **Uvicorn**, **Pydantic**, **PyNaCl** (`libsodium`), **aiosqlite**, and **pytest**, using a local `.venv` inside `/server`.
