"""FastAPI application factory and background TTL queue cleanup lifespan."""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import AsyncIterator, Callable

from fastapi import FastAPI

from waxseal_server.config import Settings
from waxseal_server.connection_manager import ConnectionManager, NoOpPushNotifier
from waxseal_server.database import Database
from waxseal_server.rate_limit import SlidingWindowRateLimiter
from waxseal_server.routes import directory, ws


async def _ttl_cleanup_loop(
    db: Database,
    interval_sec: float,
    clock: Callable[[], float],
) -> None:
    while True:
        await asyncio.sleep(interval_sec)
        try:
            await db.purge_expired(int(clock()))
        except Exception:
            # Never crash the background sweeper; next tick or read-time guard will retry.
            pass


def create_app(
    settings: Settings | None = None,
    *,
    clock: Callable[[], float] = time.time,
) -> FastAPI:
    cfg = settings if settings is not None else Settings.from_env()

    @contextlib.asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        db = Database(cfg.db_path)
        await db.connect()

        connection_manager = ConnectionManager()
        push_notifier = NoOpPushNotifier()
        rate_limiter = SlidingWindowRateLimiter(
            max_requests=cfg.register_rate_limit_max,
            window_sec=cfg.register_rate_limit_window_sec,
        )

        application.state.settings = cfg
        application.state.clock = clock
        application.state.db = db
        application.state.connection_manager = connection_manager
        application.state.push_notifier = push_notifier
        application.state.register_rate_limiter = rate_limiter

        cleanup_task = asyncio.create_task(
            _ttl_cleanup_loop(db, cfg.cleanup_interval_sec, clock),
            name="waxseal-ttl-cleanup",
        )
        try:
            yield
        finally:
            cleanup_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await cleanup_task
            await connection_manager.close_all()
            await db.close()

    application = FastAPI(
        title="WaxSeal Zero-Knowledge Relay Server",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    application.include_router(directory.router)
    application.include_router(ws.router)
    return application


app = create_app()
