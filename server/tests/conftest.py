"""Pytest fixtures for isolated SQLite databases and live async Uvicorn relay servers."""

from __future__ import annotations

import asyncio
import contextlib
import pathlib
import socket
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass

import aiosqlite
import httpx
import pytest
import uvicorn
from fastapi import FastAPI

from waxseal_server.config import Settings
from waxseal_server.main import create_app


class MutableClock:
    """Deterministic synthetic UTC clock for testing skew, challenge expiry, and 7-day TTL."""

    def __init__(self, initial: float = 1766610000.0) -> None:
        self._now = float(initial)

    def __call__(self) -> float:
        return self._now

    def advance(self, seconds: float) -> float:
        self._now += seconds
        return self._now


@dataclass
class RelayTestEnv:
    app: FastAPI
    settings: Settings
    clock: MutableClock
    db_path: pathlib.Path
    http: httpx.AsyncClient
    base_url: str
    ws_url: str

    async def count_queued_messages(self) -> int:
        async with aiosqlite.connect(self.db_path) as conn:
            cursor = await conn.execute("SELECT COUNT(*) FROM message_queue")
            row = await cursor.fetchone()
            await cursor.close()
            return int(row[0]) if row else 0

    async def fetch_queued_rows(self) -> list[dict[str, object]]:
        async with aiosqlite.connect(self.db_path) as conn:
            conn.row_factory = aiosqlite.Row
            cursor = await conn.execute(
                "SELECT * FROM message_queue ORDER BY seq ASC"
            )
            rows = await cursor.fetchall()
            await cursor.close()
            return [dict(r) for r in rows]


@contextlib.asynccontextmanager
async def start_relay_env(
    tmp_path: pathlib.Path,
    *,
    settings_overrides: dict[str, object] | None = None,
    initial_time: float = 1766610000.0,
) -> AsyncIterator[RelayTestEnv]:
    db_path = tmp_path / "waxseal_test.db"
    clock = MutableClock(initial=initial_time)

    cfg_kwargs: dict[str, object] = {
        "db_path": str(db_path),
        "register_rate_limit_max": 50,
        "cleanup_interval_sec": 3600.0,
    }
    if settings_overrides:
        cfg_kwargs.update(settings_overrides)
    settings = Settings(**cfg_kwargs)  # type: ignore[arg-type]

    app = create_app(settings=settings, clock=clock)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    sock.setblocking(False)
    port = sock.getsockname()[1]

    uv_config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="error",
        ws="websockets-sansio",
    )
    server = uvicorn.Server(uv_config)
    serve_task = asyncio.create_task(server.serve(sockets=[sock]))

    while not server.started:
        if serve_task.done():
            serve_task.result()
        await asyncio.sleep(0.005)

    base_url = f"http://127.0.0.1:{port}"
    ws_url = f"ws://127.0.0.1:{port}/v1/ws"

    async with httpx.AsyncClient(base_url=base_url, timeout=5.0) as http_client:
        try:
            yield RelayTestEnv(
                app=app,
                settings=settings,
                clock=clock,
                db_path=db_path,
                http=http_client,
                base_url=base_url,
                ws_url=ws_url,
            )
        finally:
            server.should_exit = True
            await serve_task
            sock.close()


@pytest.fixture
async def relay_env(tmp_path: pathlib.Path) -> AsyncIterator[RelayTestEnv]:
    async with start_relay_env(tmp_path) as env:
        yield env


@pytest.fixture
def relay_env_factory(
    tmp_path: pathlib.Path,
) -> Callable[..., contextlib.AbstractAsyncContextManager[RelayTestEnv]]:
    idx = 0

    @contextlib.asynccontextmanager
    async def _factory(
        **overrides: object,
    ) -> AsyncIterator[RelayTestEnv]:
        nonlocal idx
        idx += 1
        sub_dir = tmp_path / f"env_{idx}"
        sub_dir.mkdir(parents=True, exist_ok=True)
        async with start_relay_env(sub_dir, settings_overrides=overrides) as env:
            yield env

    return _factory
