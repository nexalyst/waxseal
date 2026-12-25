# `/server` — WaxSeal Zero-Knowledge Relay Server (Phase 1)

Clean-slate WaxSeal (`waxseal`) relay server implementing `spec/protocol.md` (v0.1):
- `POST /v1/register` — Ed25519-signed username + public key bundle registration (`REGISTER_V1`, ±300s clock skew check, per-IP sliding-window rate limiting)
- `GET /v1/users/{username}` — signed key bundle lookup for peer TOFU verification
- `WSS /v1/ws` — Ed25519 challenge-response authentication (`AUTH_V1`), lock-ordered offline queue flush, `MSG_V1` signed E2EE relay, scoped `msg_id` idempotency, recipient-scoped immediate deletion on `client_ack`, `delivery_receipt` forwarding, and 7-day TTL purge
- `tests/` — two-client headless `PyNaCl` E2EE integration test harness and cross-language parity tests against `../spec/test_vectors_v1.json`

Stack (per `ADR-005`): **Python 3.12+**, **FastAPI**, **Uvicorn**, **Pydantic v2**, **PyNaCl** (`libsodium`), **aiosqlite** (`WAL` + `secure_delete=ON`), and **pytest**, isolated in `server/.venv`.

## Local Setup & Commands (PowerShell)

```powershell
# 1. Create and populate local virtual environment
python -m venv server/.venv
server/.venv/Scripts/python.exe -m pip install -e "server[dev]"

# 2. Run the full E2EE + test-vector pytest suite
server/.venv/Scripts/python.exe -m pytest server -v

# 3. Run the relay server locally
server/.venv/Scripts/python.exe -m uvicorn waxseal_server.main:app --host 127.0.0.1 --port 8000
```
