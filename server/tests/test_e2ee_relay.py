"""Two-client headless E2EE integration tests over WSS /v1/ws."""

from __future__ import annotations

import asyncio
import json
import uuid

import pytest
import websockets.asyncio.client

from tests.conftest import RelayTestEnv
from tests.headless_client import HeadlessClient, MessageIntegrityError
from waxseal_server.crypto import b64url_decode, b64url_encode


async def _register_pair(
    env: RelayTestEnv,
) -> tuple[HeadlessClient, HeadlessClient]:
    alice = HeadlessClient(
        "alice",
        http=env.http,
        ws_url=env.ws_url,
        clock=env.clock,
    )
    bob = HeadlessClient(
        "bob",
        http=env.http,
        ws_url=env.ws_url,
        clock=env.clock,
    )
    assert (await alice.register()).status_code == 201
    assert (await bob.register()).status_code == 201
    await alice.lookup_and_pin("bob")
    await bob.lookup_and_pin("alice")
    return alice, bob


async def test_online_bidirectional_e2ee_and_zero_retention_after_ack(
    relay_env: RelayTestEnv,
) -> None:
    alice, bob = await _register_pair(relay_env)

    q_alice, _ = await alice.connect()
    q_bob, _ = await bob.connect()
    assert q_alice == 0
    assert q_bob == 0

    secret_text = "Zero-knowledge rendezvous at 22:00 UTC."
    ack = await alice.send_encrypted("bob", secret_text)
    assert ack["type"] == "server_ack"
    msg_id = ack["msg_id"]

    # Bob receives live deliver_msg; before client_ack, server holds 1 opaque ciphertext row
    deliver_frame = await bob.recv_json()
    assert deliver_frame["type"] == "deliver_msg"
    assert deliver_frame["msg_id"] == msg_id

    queued_rows = await relay_env.fetch_queued_rows()
    assert len(queued_rows) == 1
    assert queued_rows[0]["msg_id"] == msg_id
    assert secret_text not in json.dumps(queued_rows)

    # Confirm raw SQLite files on disk never contain plaintext
    for db_file in relay_env.db_path.parent.glob("waxseal_test.db*"):
        assert secret_text.encode("utf-8") not in db_file.read_bytes()

    # Bob verifies MSG_V1 signature, decrypts, and sends client_ack
    decrypted = bob.verify_and_decrypt(deliver_frame)
    assert decrypted.body == secret_text
    assert decrypted.sender == "alice"
    await bob.send_ack(msg_id)

    # Alice receives delivery_receipt and server SQLite queue retains ZERO ciphertext
    receipt = await alice.recv_json()
    assert receipt == {
        "type": "delivery_receipt",
        "msg_id": msg_id,
        "delivered_at": int(relay_env.clock()),
    }
    assert await relay_env.count_queued_messages() == 0

    # Bob replies encrypted to Alice
    reply_ack = await bob.send_encrypted("alice", "Copy that, Alice.")
    assert reply_ack["type"] == "server_ack"
    alice_msg = await alice.receive_decrypt_and_ack()
    assert alice_msg.body == "Copy that, Alice."
    assert alice_msg.sender == "bob"

    bob_receipt = await bob.recv_json()
    assert bob_receipt["type"] == "delivery_receipt"
    assert bob_receipt["msg_id"] == reply_ack["msg_id"]
    assert await relay_env.count_queued_messages() == 0

    await alice.disconnect()
    await bob.disconnect()


async def test_offline_queue_fifo_flush_crash_recovery_and_purge(
    relay_env: RelayTestEnv,
) -> None:
    alice, bob = await _register_pair(relay_env)
    await alice.connect()

    bodies = [
        "Offline dispatch #1",
        "Offline dispatch #2",
        "Offline dispatch #3",
    ]
    sent_ids: list[str] = []
    for text in bodies:
        ack = await alice.send_encrypted("bob", text)
        assert ack["type"] == "server_ack"
        sent_ids.append(ack["msg_id"])

    assert await relay_env.count_queued_messages() == 3

    # Push notifier stub recorded 3 metadata-only wake-up triggers (zero plaintext)
    push_events = relay_env.app.state.push_notifier.events
    assert push_events == [("bob", mid) for mid in sent_ids]

    # Alice goes offline too; Bob comes online and receives all 3 in FIFO order
    await alice.disconnect()
    queued_count, flushed = await bob.connect()
    assert queued_count == 3
    assert [f["msg_id"] for f in flushed] == sent_ids

    # Bob decrypts & ACKs #1 and #2, then crashes/disconnects BEFORE acking #3
    for idx in (0, 1):
        msg = bob.verify_and_decrypt(flushed[idx])
        assert msg.body == bodies[idx]
        await bob.send_ack(msg.msg_id)

    # Give server a moment to process the two ACKs before disconnecting
    while await relay_env.count_queued_messages() > 1:
        await asyncio.sleep(0.01)
    await bob.disconnect()
    assert await relay_env.count_queued_messages() == 1

    # Bob reconnects -> unacked message #3 is redelivered
    queued_again, flushed_again = await bob.connect()
    assert queued_again == 1
    msg3 = bob.verify_and_decrypt(flushed_again[0])
    assert msg3.msg_id == sent_ids[2]
    assert msg3.body == bodies[2]
    await bob.send_ack(msg3.msg_id)

    while await relay_env.count_queued_messages() != 0:
        await asyncio.sleep(0.01)
    assert await relay_env.count_queued_messages() == 0
    await bob.disconnect()


async def test_scoped_msg_id_idempotency_and_conflict(
    relay_env: RelayTestEnv,
) -> None:
    alice, bob = await _register_pair(relay_env)
    charlie = HeadlessClient(
        "charlie",
        http=relay_env.http,
        ws_url=relay_env.ws_url,
        clock=relay_env.clock,
    )
    assert (await charlie.register()).status_code == 201
    await alice.lookup_and_pin("charlie")
    await charlie.lookup_and_pin("bob")

    await alice.connect()
    await charlie.connect()

    shared_mid = str(uuid.uuid4())
    ack1 = await alice.send_encrypted("bob", "First transmission", msg_id=shared_mid)
    assert ack1["type"] == "server_ack"
    first_received_at = ack1["received_at"]

    relay_env.clock.advance(15)

    # Exact retry with matching (sender='alice', recipient='bob') -> idempotent server_ack
    ack_retry = await alice.send_encrypted(
        "bob", "First transmission", msg_id=shared_mid
    )
    assert ack_retry == {
        "type": "server_ack",
        "msg_id": shared_mid,
        "received_at": first_received_at,
    }
    assert await relay_env.count_queued_messages() == 1

    # Same msg_id with different recipient ('charlie') -> duplicate_msg_id error
    err_diff_recipient = await alice.send_encrypted(
        "charlie", "Different recipient", msg_id=shared_mid
    )
    assert err_diff_recipient["type"] == "error"
    assert err_diff_recipient["code"] == "duplicate_msg_id"
    assert err_diff_recipient["msg_id"] == shared_mid

    # Same msg_id from different sender ('charlie' -> 'bob') -> duplicate_msg_id error
    err_diff_sender = await charlie.send_encrypted(
        "bob", "Collision attempt", msg_id=shared_mid
    )
    assert err_diff_sender["type"] == "error"
    assert err_diff_sender["code"] == "duplicate_msg_id"
    assert err_diff_sender["msg_id"] == shared_mid

    assert await relay_env.count_queued_messages() == 1
    await alice.disconnect()
    await charlie.disconnect()


async def test_concurrent_handshake_flush_and_live_send_ordering(
    relay_env: RelayTestEnv,
) -> None:
    alice, bob = await _register_pair(relay_env)
    await alice.connect()

    # Seed 5 offline messages for Bob
    expected_bodies = [f"msg-{i}" for i in range(15)]
    for i in range(5):
        ack = await alice.send_encrypted("bob", expected_bodies[i])
        assert ack["type"] == "server_ack"

    # Simultaneously send 10 live messages while Bob performs WS handshake
    async def _alice_burst() -> None:
        for i in range(5, 15):
            ack = await alice.send_encrypted("bob", expected_bodies[i])
            assert ack["type"] == "server_ack"
            await asyncio.sleep(0.001)

    async def _bob_connect_and_drain() -> list[str]:
        ws = await websockets.asyncio.client.connect(relay_env.ws_url)
        bob.ws = ws
        challenge = json.loads(await ws.recv())
        assert challenge["type"] == "auth_challenge"
        await ws.send(json.dumps(bob.sign_auth_challenge(challenge["nonce"])))

        # First frame MUST be auth_ok regardless of concurrent live deliveries
        first_frame = json.loads(await ws.recv())
        assert first_frame["type"] == "auth_ok"

        received_bodies: list[str] = []
        seen_ids: set[str] = set()
        for _ in range(15):
            frame = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
            assert frame["type"] == "deliver_msg"
            assert frame["msg_id"] not in seen_ids, "Duplicate delivery detected"
            seen_ids.add(frame["msg_id"])
            dec = bob.verify_and_decrypt(frame)
            received_bodies.append(dec.body)
            await bob.send_ack(dec.msg_id)
        return received_bodies

    _, got_bodies = await asyncio.gather(_alice_burst(), _bob_connect_and_drain())
    assert got_bodies == expected_bodies

    while await relay_env.count_queued_messages() != 0:
        await asyncio.sleep(0.01)
    assert await relay_env.count_queued_messages() == 0

    await alice.disconnect()
    await bob.disconnect()


async def test_security_rejections_auth_spoofing_tampering_cross_ack_and_oversize(
    relay_env: RelayTestEnv,
) -> None:
    alice, bob = await _register_pair(relay_env)
    mallory = HeadlessClient(
        "mallory",
        http=relay_env.http,
        ws_url=relay_env.ws_url,
        clock=relay_env.clock,
    )
    assert (await mallory.register()).status_code == 201

    # 1. Sending send_msg prior to auth_response -> rejected & closed
    async with websockets.asyncio.client.connect(relay_env.ws_url) as ws:
        challenge = json.loads(await ws.recv())
        assert challenge["type"] == "auth_challenge"
        await ws.send(json.dumps({"type": "client_ack", "msg_id": str(uuid.uuid4())}))
        err = json.loads(await ws.recv())
        assert err["type"] == "error"
        assert err["code"] == "unauthenticated"

    # 2. Wrong signature on auth_response -> rejected & closed
    async with websockets.asyncio.client.connect(relay_env.ws_url) as ws:
        challenge = json.loads(await ws.recv())
        forged_auth = mallory.sign_auth_challenge(challenge["nonce"])
        forged_auth["username"] = "alice"
        await ws.send(json.dumps(forged_auth))
        err = json.loads(await ws.recv())
        assert err["type"] == "error"
        assert err["code"] == "auth_failed"

    # 3. Expired auth_challenge (>30s) -> rejected & closed
    async with websockets.asyncio.client.connect(relay_env.ws_url) as ws:
        challenge = json.loads(await ws.recv())
        relay_env.clock.advance(31)
        await ws.send(json.dumps(alice.sign_auth_challenge(challenge["nonce"])))
        err = json.loads(await ws.recv())
        assert err["type"] == "error"
        assert err["code"] == "auth_expired"

    # 4. Authenticated session security checks
    await alice.connect()
    await mallory.connect()

    # 4a. Sender spoofing ('from': 'bob' on Alice's session)
    spoof_env = alice.build_encrypted_envelope("bob", "Spoofed")
    spoof_env["from"] = "bob"
    await alice.send_raw_json(spoof_env)
    spoof_err = await alice.recv_json()
    assert spoof_err["type"] == "error"
    assert spoof_err["code"] == "sender_mismatch"

    # 4b. Tampered MSG_V1 signature rejected by server
    tampered_env = alice.build_encrypted_envelope("bob", "Original")
    ct_bytes = bytearray(b64url_decode(tampered_env["ciphertext"]))
    ct_bytes[0] ^= 0xFF
    tampered_env["ciphertext"] = b64url_encode(bytes(ct_bytes))
    await alice.send_raw_json(tampered_env)
    sig_err = await alice.recv_json()
    assert sig_err["type"] == "error"
    assert sig_err["code"] == "invalid_signature"

    # 4c. Client-side tamper detection if a malicious relay ever altered ciphertext or signature
    valid_deliver = dict(alice.build_encrypted_envelope("bob", "Check me"))
    valid_deliver["type"] = "deliver_msg"
    corrupted_deliver = dict(valid_deliver)
    corrupted_deliver["ciphertext"] = tampered_env["ciphertext"]
    with pytest.raises(MessageIntegrityError):
        bob.verify_and_decrypt(corrupted_deliver)

    # 4d. Oversized ciphertext (> 16 KiB) rejected
    huge_env = alice.build_encrypted_envelope("bob", "A" * (16 * 1024 + 64))
    await alice.send_raw_json(huge_env)
    size_err = await alice.recv_json()
    assert size_err["type"] == "error"
    assert size_err["code"] == "payload_too_large"
    assert await relay_env.count_queued_messages() == 0

    # 4e. Cross-user client_ack: Mallory cannot delete Bob's queued ciphertext!
    real_ack = await alice.send_encrypted("bob", "For Bob's eyes only")
    assert real_ack["type"] == "server_ack"
    bob_msg_id = real_ack["msg_id"]
    assert await relay_env.count_queued_messages() == 1

    await mallory.send_ack(bob_msg_id)
    # Send a probe invalid frame so we know Mallory's prior client_ack finished processing
    await mallory.send_raw_json({"type": "ping_unknown"})
    probe_err = await mallory.recv_json()
    assert probe_err["code"] == "unsupported_frame_type"
    assert await relay_env.count_queued_messages() == 1  # Bob's message is STILL intact!

    # Bob connects, receives his intact message, decrypts, and deletes via valid client_ack
    q_bob, flushed_bob = await bob.connect()
    assert q_bob == 1
    dec = bob.verify_and_decrypt(flushed_bob[0])
    assert dec.body == "For Bob's eyes only"
    await bob.send_ack(dec.msg_id)
    receipt = await alice.recv_json()
    assert receipt["type"] == "delivery_receipt"
    assert await relay_env.count_queued_messages() == 0

    await alice.disconnect()
    await mallory.disconnect()
    await bob.disconnect()


async def test_ttl_expiration_read_guard_and_background_sweeper(
    relay_env_factory,
) -> None:
    # 1. Read-time TTL guard on reconnect after 7 days
    async with relay_env_factory() as env:
        alice, bob = await _register_pair(env)
        await alice.connect()
        ack = await alice.send_encrypted("bob", "Ephemeral 7-day note")
        assert ack["type"] == "server_ack"
        assert await env.count_queued_messages() == 1
        await alice.disconnect()

        # Advance 7 days + 1 second (604,801s)
        env.clock.advance(7 * 24 * 60 * 60 + 1)

        queued_count, flushed = await bob.connect()
        assert queued_count == 0
        assert flushed == []
        assert await env.count_queued_messages() == 0
        await bob.disconnect()

    # 2. Background periodic TTL sweeper purges expired rows even when recipient stays offline
    async with relay_env_factory(cleanup_interval_sec=0.03) as env:
        alice, _ = await _register_pair(env)
        await alice.connect()
        ack = await alice.send_encrypted("bob", "Swept while Bob stays offline")
        assert ack["type"] == "server_ack"
        assert await env.count_queued_messages() == 1
        await alice.disconnect()

        env.clock.advance(7 * 24 * 60 * 60 + 5)
        for _ in range(30):
            if await env.count_queued_messages() == 0:
                break
            await asyncio.sleep(0.02)
        assert await env.count_queued_messages() == 0
