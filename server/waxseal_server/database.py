"""SQLite (aiosqlite) persistence for user key bundles and ephemeral ciphertext queue."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Literal

import aiosqlite

SCHEMA_DDL = """
CREATE TABLE IF NOT EXISTS users (
    username         TEXT PRIMARY KEY
                     CHECK (length(username) BETWEEN 3 AND 24),
    id_pub           TEXT NOT NULL,
    enc_pub          TEXT NOT NULL,
    signed_timestamp INTEGER NOT NULL,
    signature        TEXT NOT NULL,
    registered_at    INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS message_queue (
    seq              INTEGER PRIMARY KEY AUTOINCREMENT,
    msg_id           TEXT NOT NULL UNIQUE,
    proto_ver        INTEGER NOT NULL CHECK (proto_ver = 1),
    sender           TEXT NOT NULL REFERENCES users(username),
    recipient        TEXT NOT NULL REFERENCES users(username),
    nonce            TEXT NOT NULL,
    ciphertext       TEXT NOT NULL,
    signature        TEXT NOT NULL,
    sent_at          INTEGER NOT NULL,
    received_at      INTEGER NOT NULL,
    expires_at       INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_message_queue_recipient_seq
    ON message_queue (recipient, seq);

CREATE INDEX IF NOT EXISTS idx_message_queue_expires_at
    ON message_queue (expires_at);
"""


@dataclass(frozen=True, slots=True)
class UserRecord:
    username: str
    id_pub: str
    enc_pub: str
    signed_timestamp: int
    signature: str
    registered_at: int


@dataclass(frozen=True, slots=True)
class QueuedMessage:
    seq: int
    msg_id: str
    proto_ver: int
    sender: str
    recipient: str
    nonce: str
    ciphertext: str
    signature: str
    sent_at: int
    received_at: int
    expires_at: int


@dataclass(frozen=True, slots=True)
class EnqueueOutcome:
    status: Literal["inserted", "idempotent_duplicate", "duplicate_msg_id_conflict"]
    received_at: int | None = None


class Database:
    """Async SQLite storage with WAL mode and secure_delete enabled."""

    def __init__(self, db_path: str) -> None:
        self._db_path = db_path
        self._conn: aiosqlite.Connection | None = None
        self._write_lock = asyncio.Lock()

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database connection is not initialized")
        return self._conn

    async def connect(self) -> None:
        conn = await aiosqlite.connect(self._db_path)
        conn.row_factory = aiosqlite.Row
        await conn.execute("PRAGMA journal_mode = WAL;")
        await conn.execute("PRAGMA synchronous = NORMAL;")
        await conn.execute("PRAGMA foreign_keys = ON;")
        await conn.execute("PRAGMA secure_delete = ON;")
        await conn.execute("PRAGMA busy_timeout = 5000;")
        await conn.executescript(SCHEMA_DDL)
        await conn.commit()
        self._conn = conn

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    async def create_user(
        self,
        *,
        username: str,
        id_pub: str,
        enc_pub: str,
        signed_timestamp: int,
        signature: str,
        registered_at: int,
    ) -> bool:
        """Insert a new user bundle; returns False if username already exists."""
        async with self._write_lock:
            try:
                await self.conn.execute(
                    """
                    INSERT INTO users (
                        username, id_pub, enc_pub, signed_timestamp, signature, registered_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        username,
                        id_pub,
                        enc_pub,
                        signed_timestamp,
                        signature,
                        registered_at,
                    ),
                )
                await self.conn.commit()
                return True
            except aiosqlite.IntegrityError:
                await self.conn.rollback()
                return False

    async def get_user(self, username: str) -> UserRecord | None:
        cursor = await self.conn.execute(
            """
            SELECT username, id_pub, enc_pub, signed_timestamp, signature, registered_at
            FROM users
            WHERE username = ?
            """,
            (username,),
        )
        row = await cursor.fetchone()
        await cursor.close()
        if row is None:
            return None
        return UserRecord(
            username=row["username"],
            id_pub=row["id_pub"],
            enc_pub=row["enc_pub"],
            signed_timestamp=row["signed_timestamp"],
            signature=row["signature"],
            registered_at=row["registered_at"],
        )

    async def enqueue_message(
        self,
        *,
        msg_id: str,
        proto_ver: int,
        sender: str,
        recipient: str,
        nonce: str,
        ciphertext: str,
        signature: str,
        sent_at: int,
        received_at: int,
        expires_at: int,
    ) -> EnqueueOutcome:
        """Store an encrypted envelope with scoped msg_id idempotency.

        Duplicate msg_id is treated as idempotent only if (sender, recipient) match
        the existing queued row; otherwise returns 'duplicate_msg_id_conflict'.
        """
        async with self._write_lock:
            try:
                await self.conn.execute(
                    """
                    INSERT INTO message_queue (
                        msg_id, proto_ver, sender, recipient,
                        nonce, ciphertext, signature,
                        sent_at, received_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        msg_id,
                        proto_ver,
                        sender,
                        recipient,
                        nonce,
                        ciphertext,
                        signature,
                        sent_at,
                        received_at,
                        expires_at,
                    ),
                )
                await self.conn.commit()
                return EnqueueOutcome(status="inserted", received_at=received_at)
            except aiosqlite.IntegrityError:
                await self.conn.rollback()
                cursor = await self.conn.execute(
                    """
                    SELECT sender, recipient, received_at
                    FROM message_queue
                    WHERE msg_id = ?
                    """,
                    (msg_id,),
                )
                existing = await cursor.fetchone()
                await cursor.close()
                if (
                    existing is not None
                    and existing["sender"] == sender
                    and existing["recipient"] == recipient
                ):
                    return EnqueueOutcome(
                        status="idempotent_duplicate",
                        received_at=existing["received_at"],
                    )
                return EnqueueOutcome(status="duplicate_msg_id_conflict")

    async def purge_and_fetch_pending(
        self,
        recipient: str,
        now_sec: int,
    ) -> list[QueuedMessage]:
        """Purge expired items for recipient and return remaining pending envelopes in FIFO order."""
        async with self._write_lock:
            cursor = await self.conn.execute(
                "DELETE FROM message_queue WHERE recipient = ? AND expires_at <= ?",
                (recipient, now_sec),
            )
            deleted = cursor.rowcount
            await cursor.close()
            if deleted and deleted > 0:
                await self.conn.commit()

            cursor = await self.conn.execute(
                """
                SELECT seq, msg_id, proto_ver, sender, recipient,
                       nonce, ciphertext, signature,
                       sent_at, received_at, expires_at
                FROM message_queue
                WHERE recipient = ? AND expires_at > ?
                ORDER BY seq ASC
                """,
                (recipient, now_sec),
            )
            rows = await cursor.fetchall()
            await cursor.close()

        return [
            QueuedMessage(
                seq=row["seq"],
                msg_id=row["msg_id"],
                proto_ver=row["proto_ver"],
                sender=row["sender"],
                recipient=row["recipient"],
                nonce=row["nonce"],
                ciphertext=row["ciphertext"],
                signature=row["signature"],
                sent_at=row["sent_at"],
                received_at=row["received_at"],
                expires_at=row["expires_at"],
            )
            for row in rows
        ]

    async def ack_and_delete_message(
        self,
        *,
        msg_id: str,
        recipient: str,
    ) -> str | None:
        """Immediately delete queued ciphertext if recipient matches; returns sender username if deleted."""
        async with self._write_lock:
            cursor = await self.conn.execute(
                """
                DELETE FROM message_queue
                WHERE msg_id = ? AND recipient = ?
                RETURNING sender
                """,
                (msg_id, recipient),
            )
            row = await cursor.fetchone()
            await cursor.close()
            await self.conn.commit()
            if row is None:
                return None
            return str(row["sender"])

    async def purge_expired(self, now_sec: int) -> int:
        """Delete all expired messages across all recipients; returns number of rows purged."""
        async with self._write_lock:
            cursor = await self.conn.execute(
                "DELETE FROM message_queue WHERE expires_at <= ?",
                (now_sec,),
            )
            deleted = cursor.rowcount if cursor.rowcount is not None and cursor.rowcount > 0 else 0
            await cursor.close()
            if deleted > 0:
                await self.conn.commit()
            return deleted
