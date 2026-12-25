# `/mobile` — WaxSeal Cross-Platform Flutter Client (Phase 2+)

This directory will hold the WaxSeal (`waxseal`) Flutter client implementing `spec/protocol.md`:
- On-device Ed25519/X25519 key generation via `libsodium`
- Username registration and TOFU key-pinning / safety numbers
- Encrypted local persistence via SQLite + SQLCipher
- Hardware key storage (Android Keystore / iOS Keychain) and encrypted push wake-ups (FCM / APNs NSE)
