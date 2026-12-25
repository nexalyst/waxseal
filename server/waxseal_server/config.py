"""Runtime configuration for the WaxSeal zero-knowledge relay server."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Settings:
    """Immutable server settings loaded from environment or test overrides."""

    db_path: str = "waxseal_relay.db"
    register_timestamp_skew_sec: int = 300
    register_rate_limit_max: int = 10
    register_rate_limit_window_sec: int = 60
    auth_challenge_ttl_sec: int = 30
    queue_ttl_sec: int = 7 * 24 * 60 * 60  # 604,800 seconds (7 days max)
    cleanup_interval_sec: float = 60.0
    max_ciphertext_bytes: int = 16 * 1024  # 16 KiB decoded ciphertext max
    max_ws_frame_bytes: int = 32 * 1024    # Raw JSON frame cap (covers 16 KiB b64url + envelope)

    @classmethod
    def from_env(cls) -> Settings:
        defaults = cls()
        return cls(
            db_path=os.environ.get("WAXSEAL_DB_PATH", defaults.db_path),
            register_timestamp_skew_sec=int(
                os.environ.get(
                    "WAXSEAL_REGISTER_SKEW_SEC", defaults.register_timestamp_skew_sec
                )
            ),
            register_rate_limit_max=int(
                os.environ.get(
                    "WAXSEAL_REGISTER_RATE_MAX", defaults.register_rate_limit_max
                )
            ),
            register_rate_limit_window_sec=int(
                os.environ.get(
                    "WAXSEAL_REGISTER_RATE_WINDOW_SEC",
                    defaults.register_rate_limit_window_sec,
                )
            ),
            auth_challenge_ttl_sec=int(
                os.environ.get(
                    "WAXSEAL_AUTH_CHALLENGE_TTL_SEC", defaults.auth_challenge_ttl_sec
                )
            ),
            queue_ttl_sec=int(
                os.environ.get("WAXSEAL_QUEUE_TTL_SEC", defaults.queue_ttl_sec)
            ),
            cleanup_interval_sec=float(
                os.environ.get(
                    "WAXSEAL_CLEANUP_INTERVAL_SEC", defaults.cleanup_interval_sec
                )
            ),
            max_ciphertext_bytes=int(
                os.environ.get(
                    "WAXSEAL_MAX_CIPHERTEXT_BYTES", defaults.max_ciphertext_bytes
                )
            ),
            max_ws_frame_bytes=int(
                os.environ.get("WAXSEAL_MAX_WS_FRAME_BYTES", defaults.max_ws_frame_bytes)
            ),
        )
