"""Cross-language byte-for-byte parity tests against spec/test_vectors_v1.json."""

from __future__ import annotations

import json
import pathlib

import nacl.bindings
import nacl.public
import nacl.signing

from tests.conftest import RelayTestEnv
from tests.headless_client import HeadlessClient, compute_safety_fingerprint
from waxseal_server.crypto import (
    b64url_decode,
    b64url_encode,
    build_auth_payload,
    build_msg_payload,
    build_register_payload,
    verify_auth_signature,
    verify_msg_signature,
    verify_register_signature,
)

VECTORS_PATH = (
    pathlib.Path(__file__).resolve().parents[2] / "spec" / "test_vectors_v1.json"
)


def _load_vectors() -> dict:
    return json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


def test_v1_vectors_keys_fingerprints_signatures_and_aead() -> None:
    vec = _load_vectors()
    assert vec["proto_ver"] == 1

    for name in ("alice", "bob"):
        actor = vec["actors"][name]
        ed_seed = b64url_decode(actor["ed25519_seed"], expected_len=32)
        x_secret = b64url_decode(actor["x25519_secret"], expected_len=32)

        sk = nacl.signing.SigningKey(ed_seed)
        xk = nacl.public.PrivateKey(x_secret)

        id_pub_raw = bytes(sk.verify_key)
        enc_pub_raw = bytes(xk.public_key)
        assert b64url_encode(id_pub_raw) == actor["id_pub"]
        assert b64url_encode(enc_pub_raw) == actor["enc_pub"]

        fp = compute_safety_fingerprint(id_pub_raw, enc_pub_raw)
        assert fp.hex() == actor["fingerprint_blake2b_256_hex"]
        assert b64url_encode(fp) == actor["fingerprint_blake2b_256_b64url"]

        reg = actor["register_v1"]
        expected_reg_payload = build_register_payload(
            name, actor["id_pub"], actor["enc_pub"], reg["timestamp"]
        )
        assert expected_reg_payload.decode("utf-8") == reg["canonical_payload"]
        assert b64url_encode(sk.sign(expected_reg_payload).signature) == reg["signature"]
        assert verify_register_signature(
            name,
            actor["id_pub"],
            actor["enc_pub"],
            reg["timestamp"],
            reg["signature"],
        )

    # AUTH_V1 parity
    alice = vec["actors"]["alice"]
    bob = vec["actors"]["bob"]
    auth = vec["auth_v1"]
    alice_sk = nacl.signing.SigningKey(b64url_decode(alice["ed25519_seed"]))
    auth_payload = build_auth_payload(auth["username"], auth["nonce"])
    assert auth_payload.decode("utf-8") == auth["canonical_payload"]
    assert b64url_encode(alice_sk.sign(auth_payload).signature) == auth["signature"]
    assert verify_auth_signature(
        auth["username"], auth["nonce"], alice["id_pub"], auth["signature"]
    )

    # Shared key symmetry & XChaCha20-Poly1305 AEAD parity
    msg = vec["e2ee_msg_v1"]
    alice_priv = b64url_decode(alice["x25519_secret"], expected_len=32)
    alice_pub = b64url_decode(alice["enc_pub"], expected_len=32)
    bob_priv = b64url_decode(bob["x25519_secret"], expected_len=32)
    bob_pub = b64url_decode(bob["enc_pub"], expected_len=32)

    shared_alice = nacl.bindings.crypto_box_beforenm(bob_pub, alice_priv)
    shared_bob = nacl.bindings.crypto_box_beforenm(alice_pub, bob_priv)
    assert shared_alice == shared_bob
    assert b64url_encode(shared_alice) == msg["shared_key"]

    nonce_raw = b64url_decode(msg["nonce"], expected_len=24)
    aad = bytes.fromhex(msg["aead_aad_hex"])
    assert aad == b""

    ct_raw = nacl.bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
        msg["inner_plaintext_json"].encode("utf-8"),
        aad,
        nonce_raw,
        shared_alice,
    )
    assert b64url_encode(ct_raw) == msg["ciphertext"]

    pt_raw = nacl.bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
        ct_raw,
        aad,
        nonce_raw,
        shared_bob,
    )
    assert pt_raw.decode("utf-8") == msg["inner_plaintext_json"]

    msg_payload = build_msg_payload(
        msg["msg_id"], msg["from"], msg["to"], msg["nonce"], msg["ciphertext"]
    )
    assert msg_payload.decode("utf-8") == msg["canonical_payload"]
    assert b64url_encode(alice_sk.sign(msg_payload).signature) == msg["signature"]
    assert verify_msg_signature(
        msg["msg_id"],
        msg["from"],
        msg["to"],
        msg["nonce"],
        msg["ciphertext"],
        alice["id_pub"],
        msg["signature"],
    )


async def test_v1_vector_replayed_end_to_end_over_live_relay(
    relay_env: RelayTestEnv,
) -> None:
    vec = _load_vectors()
    alice_vec = vec["actors"]["alice"]
    bob_vec = vec["actors"]["bob"]
    msg_vec = vec["e2ee_msg_v1"]

    alice = HeadlessClient(
        "alice",
        http=relay_env.http,
        ws_url=relay_env.ws_url,
        clock=relay_env.clock,
        ed25519_seed=b64url_decode(alice_vec["ed25519_seed"]),
        x25519_secret=b64url_decode(alice_vec["x25519_secret"]),
    )
    bob = HeadlessClient(
        "bob",
        http=relay_env.http,
        ws_url=relay_env.ws_url,
        clock=relay_env.clock,
        ed25519_seed=b64url_decode(bob_vec["ed25519_seed"]),
        x25519_secret=b64url_decode(bob_vec["x25519_secret"]),
    )

    assert (await alice.register(timestamp=1766610000)).status_code == 201
    assert (await bob.register(timestamp=1766610000)).status_code == 201
    await alice.lookup_and_pin("bob")
    await bob.lookup_and_pin("alice")

    await alice.connect()
    await bob.connect()

    envelope = alice.build_encrypted_envelope(
        "bob",
        "Hello from scratch.",
        msg_id=msg_vec["msg_id"],
        sent_at=msg_vec["sent_at"],
        nonce_raw=b64url_decode(msg_vec["nonce"]),
    )
    assert envelope["ciphertext"] == msg_vec["ciphertext"]
    assert envelope["signature"] == msg_vec["signature"]

    await alice.send_raw_json(envelope)
    ack = await alice.recv_json()
    assert ack["type"] == "server_ack"
    assert ack["msg_id"] == msg_vec["msg_id"]

    decrypted = await bob.receive_decrypt_and_ack()
    assert decrypted.body == "Hello from scratch."
    assert decrypted.msg_id == msg_vec["msg_id"]

    receipt = await alice.recv_json()
    assert receipt["type"] == "delivery_receipt"
    assert receipt["msg_id"] == msg_vec["msg_id"]
    assert await relay_env.count_queued_messages() == 0

    await alice.disconnect()
    await bob.disconnect()
