"""WebSocket transport & message lifecycle: WSS /v1/ws."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from pydantic import ValidationError

from waxseal_server.config import Settings
from waxseal_server.connection_manager import (
    ClientSession,
    ConnectionManager,
    PushNotifier,
)
from waxseal_server.crypto import (
    AEAD_NONCE_LEN,
    AEAD_TAG_LEN,
    ED25519_SIG_LEN,
    b64url_decode,
    generate_challenge_nonce,
    verify_auth_signature,
    verify_msg_signature,
)
from waxseal_server.database import Database, UserRecord
from waxseal_server.models import (
    MSG_ID_RE,
    AuthChallengeFrame,
    AuthOkFrame,
    AuthResponseFrame,
    ClientAckFrame,
    DeliverMsgFrame,
    DeliveryReceiptFrame,
    SendMsgFrame,
    ServerAckFrame,
    WsErrorFrame,
)

router = APIRouter(prefix="/v1", tags=["websocket"])


def _extract_safe_msg_id(raw_obj: dict[str, Any]) -> str | None:
    candidate = raw_obj.get("msg_id")
    if isinstance(candidate, str) and MSG_ID_RE.fullmatch(candidate):
        return candidate
    return None


async def _send_auth_error_and_close(
    websocket: WebSocket,
    *,
    code: str,
    detail: str,
    close_code: int = 1008,
) -> None:
    try:
        err = WsErrorFrame(code=code, detail=detail)
        await websocket.send_json(err.to_wire_dict())
        await websocket.close(code=close_code)
    except Exception:
        pass


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    settings: Settings = websocket.app.state.settings
    db: Database = websocket.app.state.db
    connection_manager: ConnectionManager = websocket.app.state.connection_manager
    push_notifier: PushNotifier = websocket.app.state.push_notifier
    clock = websocket.app.state.clock

    await websocket.accept()

    # ------------------------------------------------------------------
    # 1. Challenge-Response Authentication (Section 4.1)
    # ------------------------------------------------------------------
    challenge_nonce = generate_challenge_nonce()
    issued_at = int(clock())
    expires_at = issued_at + settings.auth_challenge_ttl_sec

    await websocket.send_json(
        AuthChallengeFrame(
            nonce=challenge_nonce,
            expires_at=expires_at,
        ).model_dump()
    )

    try:
        first_msg = await asyncio.wait_for(
            websocket.receive(),
            timeout=float(settings.auth_challenge_ttl_sec),
        )
    except asyncio.TimeoutError:
        await _send_auth_error_and_close(
            websocket,
            code="auth_timeout",
            detail="Authentication challenge timed out",
        )
        return
    except WebSocketDisconnect:
        return

    if first_msg.get("type") == "websocket.disconnect":
        return

    raw_auth_text = first_msg.get("text")
    if not isinstance(raw_auth_text, str):
        await _send_auth_error_and_close(
            websocket,
            code="invalid_frame",
            detail="Expected UTF-8 JSON text frame",
        )
        return

    if len(raw_auth_text.encode("utf-8")) > settings.max_ws_frame_bytes:
        await _send_auth_error_and_close(
            websocket,
            code="payload_too_large",
            detail="Authentication frame exceeds maximum size",
            close_code=1009,
        )
        return

    if int(clock()) > expires_at:
        await _send_auth_error_and_close(
            websocket,
            code="auth_expired",
            detail="Authentication challenge expired",
        )
        return

    try:
        auth_obj = json.loads(raw_auth_text)
    except json.JSONDecodeError:
        await _send_auth_error_and_close(
            websocket,
            code="invalid_json",
            detail="Malformed JSON frame",
        )
        return

    if not isinstance(auth_obj, dict) or auth_obj.get("type") != "auth_response":
        await _send_auth_error_and_close(
            websocket,
            code="unauthenticated",
            detail="Must complete auth_response before sending other frames",
        )
        return

    try:
        auth_resp = AuthResponseFrame.model_validate(auth_obj)
    except ValidationError:
        await _send_auth_error_and_close(
            websocket,
            code="invalid_auth_response",
            detail="Invalid auth_response schema",
        )
        return

    user: UserRecord | None = await db.get_user(auth_resp.username)
    if user is None or not verify_auth_signature(
        username=auth_resp.username,
        nonce=challenge_nonce,
        id_pub=user.id_pub,
        signature=auth_resp.signature,
    ):
        await _send_auth_error_and_close(
            websocket,
            code="auth_failed",
            detail="Invalid username or Ed25519 challenge signature",
        )
        return

    # ------------------------------------------------------------------
    # 2. Atomic Session Registration -> Offline Queue Query -> Flush
    # ------------------------------------------------------------------
    session = ClientSession(username=user.username, websocket=websocket)
    try:
        async with session.send_lock:
            superseded = connection_manager.register(session)
            if superseded is not None:
                await superseded.close_superseded()

            pending = await db.purge_and_fetch_pending(
                recipient=user.username,
                now_sec=int(clock()),
            )
            session.record_handshake_flushed_ids({m.msg_id for m in pending})

            await session.send_json_unlocked(
                AuthOkFrame(queued_count=len(pending)).model_dump()
            )
            for item in pending:
                deliver = DeliverMsgFrame(
                    proto_ver=item.proto_ver,
                    msg_id=item.msg_id,
                    sender=item.sender,
                    recipient=item.recipient,
                    nonce=item.nonce,
                    ciphertext=item.ciphertext,
                    signature=item.signature,
                    sent_at=item.sent_at,
                )
                await session.send_json_unlocked(deliver.model_dump(by_alias=True))

        # ------------------------------------------------------------------
        # 3. Authenticated Frame Loop (send_msg & client_ack)
        # ------------------------------------------------------------------
        while True:
            ws_event = await websocket.receive()
            if ws_event.get("type") == "websocket.disconnect":
                break

            raw_text = ws_event.get("text")
            if not isinstance(raw_text, str):
                await session.send_json(
                    WsErrorFrame(
                        code="invalid_frame",
                        detail="Binary WebSocket frames are not supported",
                    ).to_wire_dict()
                )
                continue

            if len(raw_text.encode("utf-8")) > settings.max_ws_frame_bytes:
                await session.send_json(
                    WsErrorFrame(
                        code="payload_too_large",
                        detail="WebSocket frame exceeds maximum allowed size",
                    ).to_wire_dict()
                )
                continue

            try:
                raw_obj = json.loads(raw_text)
            except json.JSONDecodeError:
                await session.send_json(
                    WsErrorFrame(
                        code="invalid_json",
                        detail="Malformed JSON frame",
                    ).to_wire_dict()
                )
                continue

            if not isinstance(raw_obj, dict):
                await session.send_json(
                    WsErrorFrame(
                        code="invalid_frame",
                        detail="JSON frame must be an object",
                    ).to_wire_dict()
                )
                continue

            frame_type = raw_obj.get("type")
            if frame_type == "send_msg":
                await _handle_send_msg(
                    raw_obj=raw_obj,
                    session=session,
                    sender_user=user,
                    settings=settings,
                    db=db,
                    connection_manager=connection_manager,
                    push_notifier=push_notifier,
                    clock=clock,
                )
            elif frame_type == "client_ack":
                await _handle_client_ack(
                    raw_obj=raw_obj,
                    session=session,
                    db=db,
                    connection_manager=connection_manager,
                    clock=clock,
                )
            else:
                await session.send_json(
                    WsErrorFrame(
                        code="unsupported_frame_type",
                        detail="Unsupported WebSocket frame type",
                        msg_id=_extract_safe_msg_id(raw_obj),
                    ).to_wire_dict()
                )
    except WebSocketDisconnect:
        pass
    finally:
        connection_manager.unregister(session)


async def _handle_send_msg(
    *,
    raw_obj: dict[str, Any],
    session: ClientSession,
    sender_user: UserRecord,
    settings: Settings,
    db: Database,
    connection_manager: ConnectionManager,
    push_notifier: PushNotifier,
    clock: Any,
) -> None:
    safe_msg_id = _extract_safe_msg_id(raw_obj)
    try:
        frame = SendMsgFrame.model_validate(raw_obj)
    except ValidationError:
        await session.send_json(
            WsErrorFrame(
                code="invalid_envelope",
                detail="Invalid send_msg envelope fields",
                msg_id=safe_msg_id,
            ).to_wire_dict()
        )
        return

    if frame.sender != session.username:
        await session.send_json(
            WsErrorFrame(
                code="sender_mismatch",
                detail="Envelope 'from' must match authenticated session username",
                msg_id=frame.msg_id,
            ).to_wire_dict()
        )
        return

    try:
        b64url_decode(frame.nonce, expected_len=AEAD_NONCE_LEN)
        ciphertext_bytes = b64url_decode(frame.ciphertext)
        b64url_decode(frame.signature, expected_len=ED25519_SIG_LEN)
    except ValueError as exc:
        await session.send_json(
            WsErrorFrame(
                code="invalid_encoding",
                detail=f"Invalid base64url field: {exc}",
                msg_id=frame.msg_id,
            ).to_wire_dict()
        )
        return

    if len(ciphertext_bytes) < AEAD_TAG_LEN:
        await session.send_json(
            WsErrorFrame(
                code="invalid_ciphertext",
                detail="Ciphertext shorter than 16-byte AEAD authentication tag",
                msg_id=frame.msg_id,
            ).to_wire_dict()
        )
        return

    if len(ciphertext_bytes) > settings.max_ciphertext_bytes:
        await session.send_json(
            WsErrorFrame(
                code="payload_too_large",
                detail=f"Ciphertext exceeds {settings.max_ciphertext_bytes}-byte v1 limit",
                msg_id=frame.msg_id,
            ).to_wire_dict()
        )
        return

    if not verify_msg_signature(
        msg_id=frame.msg_id,
        sender=frame.sender,
        recipient=frame.recipient,
        nonce=frame.nonce,
        ciphertext=frame.ciphertext,
        id_pub=sender_user.id_pub,
        signature=frame.signature,
    ):
        await session.send_json(
            WsErrorFrame(
                code="invalid_signature",
                detail="Ed25519 MSG_V1 signature verification failed",
                msg_id=frame.msg_id,
            ).to_wire_dict()
        )
        return

    recipient_user = await db.get_user(frame.recipient)
    if recipient_user is None:
        await session.send_json(
            WsErrorFrame(
                code="recipient_not_found",
                detail="Recipient username is not registered",
                msg_id=frame.msg_id,
            ).to_wire_dict()
        )
        return

    now_sec = int(clock())
    expires_at = now_sec + settings.queue_ttl_sec
    outcome = await db.enqueue_message(
        msg_id=frame.msg_id,
        proto_ver=frame.proto_ver,
        sender=frame.sender,
        recipient=frame.recipient,
        nonce=frame.nonce,
        ciphertext=frame.ciphertext,
        signature=frame.signature,
        sent_at=frame.sent_at,
        received_at=now_sec,
        expires_at=expires_at,
    )

    if outcome.status == "duplicate_msg_id_conflict":
        await session.send_json(
            WsErrorFrame(
                code="duplicate_msg_id",
                detail="msg_id already exists for a different sender/recipient pair",
                msg_id=frame.msg_id,
            ).to_wire_dict()
        )
        return

    ack_received_at = outcome.received_at if outcome.received_at is not None else now_sec
    await session.send_json(
        ServerAckFrame(
            msg_id=frame.msg_id,
            received_at=ack_received_at,
        ).model_dump()
    )

    if outcome.status == "inserted":
        deliver = DeliverMsgFrame(
            proto_ver=frame.proto_ver,
            msg_id=frame.msg_id,
            sender=frame.sender,
            recipient=frame.recipient,
            nonce=frame.nonce,
            ciphertext=frame.ciphertext,
            signature=frame.signature,
            sent_at=frame.sent_at,
        )
        delivered_online = await connection_manager.deliver_message(
            recipient=frame.recipient,
            msg_id=frame.msg_id,
            payload=deliver.model_dump(by_alias=True),
        )
        if not delivered_online:
            await push_notifier.notify_offline(
                recipient=frame.recipient,
                msg_id=frame.msg_id,
            )


async def _handle_client_ack(
    *,
    raw_obj: dict[str, Any],
    session: ClientSession,
    db: Database,
    connection_manager: ConnectionManager,
    clock: Any,
) -> None:
    safe_msg_id = _extract_safe_msg_id(raw_obj)
    try:
        ack = ClientAckFrame.model_validate(raw_obj)
    except ValidationError:
        await session.send_json(
            WsErrorFrame(
                code="invalid_ack",
                detail="Invalid client_ack frame",
                msg_id=safe_msg_id,
            ).to_wire_dict()
        )
        return

    sender_username = await db.ack_and_delete_message(
        msg_id=ack.msg_id,
        recipient=session.username,
    )
    if sender_username is not None:
        receipt = DeliveryReceiptFrame(
            msg_id=ack.msg_id,
            delivered_at=int(clock()),
        )
        await connection_manager.send_control_frame(
            recipient=sender_username,
            payload=receipt.model_dump(),
        )
