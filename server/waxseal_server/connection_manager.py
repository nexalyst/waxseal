"""In-memory registry of authenticated WebSocket sessions and offline push hook."""

from __future__ import annotations

import asyncio
from typing import Any, Protocol

from fastapi import WebSocket


class PushNotifier(Protocol):
    """Zero-plaintext offline wake-up hook (implemented in Phase 3 for FCM/APNs)."""

    async def notify_offline(self, *, recipient: str, msg_id: str) -> None: ...


class NoOpPushNotifier:
    """Phase 1 default push notifier stub."""

    def __init__(self) -> None:
        self.events: list[tuple[str, str]] = []

    async def notify_offline(self, *, recipient: str, msg_id: str) -> None:
        # Store bounded event metadata (never plaintext) so unit tests can inspect triggers
        if len(self.events) >= 1024:
            self.events.pop(0)
        self.events.append((recipient, msg_id))


class ClientSession:
    """Authenticated WebSocket session with serialized frame transmission.

    Acquiring `send_lock` prior to registering in `ConnectionManager` and holding it
    until `auth_ok` + queued messages are flushed guarantees:
    1. `auth_ok` is always the very first frame transmitted after authentication.
    2. No live `deliver_msg` arriving mid-handshake is lost or duplicated.
    """

    def __init__(self, *, username: str, websocket: WebSocket) -> None:
        self.username = username
        self.websocket = websocket
        self.send_lock = asyncio.Lock()
        self._handshake_flushed_ids: set[str] = set()
        self._closed = False

    def record_handshake_flushed_ids(self, msg_ids: set[str]) -> None:
        self._handshake_flushed_ids = msg_ids

    async def send_json_unlocked(self, payload: dict[str, Any]) -> None:
        """Send JSON while caller already holds `self.send_lock`."""
        if self._closed:
            return
        await self.websocket.send_json(payload)

    async def send_json(self, payload: dict[str, Any]) -> bool:
        """Thread/task-safe JSON transmission serialized via `self.send_lock`."""
        async with self.send_lock:
            if self._closed:
                return False
            try:
                await self.websocket.send_json(payload)
                return True
            except Exception:
                self._closed = True
                return False

    async def deliver_live_message(
        self,
        *,
        msg_id: str,
        payload: dict[str, Any],
    ) -> bool:
        """Deliver a live `deliver_msg` frame, deduplicating against mid-handshake flush."""
        async with self.send_lock:
            if self._closed:
                return False
            if msg_id in self._handshake_flushed_ids:
                # Already transmitted inside the atomic auth_ok flush window.
                self._handshake_flushed_ids.discard(msg_id)
                return True
            try:
                await self.websocket.send_json(payload)
                return True
            except Exception:
                self._closed = True
                return False

    async def close_superseded(self) -> None:
        """Close a stale session superseded by a newer login for the same username."""
        self._closed = True
        try:
            await self.websocket.close(code=4000, reason="Session superseded")
        except Exception:
            pass


class ConnectionManager:
    """Tracks active authenticated single-device v1 WebSocket sessions."""

    def __init__(self) -> None:
        self._sessions: dict[str, ClientSession] = {}

    def register(self, session: ClientSession) -> ClientSession | None:
        """Register `session` as active for `session.username`, returning any superseded session."""
        previous = self._sessions.get(session.username)
        self._sessions[session.username] = session
        return previous if previous is not session else None

    def unregister(self, session: ClientSession) -> None:
        """Remove `session` only if it is still the current registered session."""
        if self._sessions.get(session.username) is session:
            del self._sessions[session.username]

    def get(self, username: str) -> ClientSession | None:
        return self._sessions.get(username)

    async def deliver_message(
        self,
        recipient: str,
        msg_id: str,
        payload: dict[str, Any],
    ) -> bool:
        session = self._sessions.get(recipient)
        if session is None:
            return False
        delivered = await session.deliver_live_message(msg_id=msg_id, payload=payload)
        if not delivered:
            self.unregister(session)
        return delivered

    async def send_control_frame(
        self,
        recipient: str,
        payload: dict[str, Any],
    ) -> bool:
        session = self._sessions.get(recipient)
        if session is None:
            return False
        sent = await session.send_json(payload)
        if not sent:
            self.unregister(session)
        return sent

    async def close_all(self) -> None:
        sessions = list(self._sessions.values())
        self._sessions.clear()
        for s in sessions:
            try:
                await s.websocket.close(code=1001)
            except Exception:
                pass
