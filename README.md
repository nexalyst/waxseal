# WaxSeal (`waxseal`) Workspace

Starter monorepo for **WaxSeal**, a clean-slate zero-knowledge encrypted messenger, configured for **Google Antigravity** (App, IDE, or CLI) with spec-first rules and zero-knowledge messaging foundations.

## Directory Structure

```text
waxseal/
├── GEMINI.md             # Always-on workspace rules loaded automatically by Antigravity
├── README.md             # This file
├── .gitignore            # Covers Go, Python, Flutter, Android/iOS, SQLite, and secrets
├── spec/
│   ├── protocol.md       # Binding v0.1 wire protocol, crypto, REST, and WebSocket contract
│   └── DECISIONS.md      # Settled Architecture Decision Records (ADRs)
├── server/
│   └── README.md         # Phase 1: Zero-knowledge relay server + E2EE test harness
└── mobile/
    └── README.md         # Phase 2+: Flutter Android/iOS client
```

## Opening This Environment in Google Antigravity

1. **Extract** this archive into a permanent local directory (for example, `C:\Users\<you>\projects\waxseal`).
2. **Initialize Git** inside that folder so Antigravity can track diffs and use worktrees cleanly:
   ```powershell
   cd C:\Users\<you>\projects\waxseal
   git init -b main
   git add .
   git commit -m "chore: initialize WaxSeal workspace, protocol v0.1 spec, and ADR-005"
   ```
3. **Register as a Project in Google Antigravity:**
   - Open the **Google Antigravity App** (or CLI via `agy --new-project`).
   - Click **Create New Project** in the left sidebar -> **Add Folder** -> select your `waxseal` folder -> **Create**.
   - Antigravity will automatically detect and load `GEMINI.md` as your always-on workspace rules.
4. **Start Phase 1 inside Antigravity** with a prompt such as:
   > "Read `spec/protocol.md` and `spec/DECISIONS.md`. Propose an Implementation Plan for Phase 1 in `/server` using Python 3.12+ / FastAPI and an ephemeral SQLite (`aiosqlite`) queue, including a two-client headless E2EE integration test harness. Do not write code until I approve the plan."
