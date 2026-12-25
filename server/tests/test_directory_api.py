"""Directory REST API tests: POST /v1/register and GET /v1/users/{username}."""

from __future__ import annotations

import base64

import pytest

from tests.conftest import RelayTestEnv
from tests.headless_client import (
    BundleVerificationError,
    HeadlessClient,
    SecurityKeyChangedError,
)


async def test_register_lookup_and_tofu_verification(relay_env: RelayTestEnv) -> None:
    alice = HeadlessClient(
        "alice",
        http=relay_env.http,
        ws_url=relay_env.ws_url,
        clock=relay_env.clock,
    )
    bob = HeadlessClient(
        "bob",
        http=relay_env.http,
        ws_url=relay_env.ws_url,
        clock=relay_env.clock,
    )

    # Offset client timestamp within +/- 300s to verify server preserves signed_timestamp
    reg_resp = await bob.register(timestamp=int(relay_env.clock()) - 42)
    assert reg_resp.status_code == 201
    assert reg_resp.json() == {
        "status": "registered",
        "username": "bob",
        "registered_at": int(relay_env.clock()),
    }

    pinned = await alice.lookup_and_pin("bob")
    assert pinned.username == "bob"
    assert pinned.id_pub == bob.id_pub
    assert pinned.enc_pub == bob.enc_pub
    assert pinned.fingerprint_hex == bob.fingerprint_hex

    # Tampered signature in directory response must be rejected by client
    raw_bundle = (await relay_env.http.get("/v1/users/bob")).json()
    tampered_sig_bundle = dict(raw_bundle)
    tampered_sig_bundle["enc_pub"] = alice.enc_pub  # Breaks REGISTER_V1 signature
    with pytest.raises(BundleVerificationError):
        alice.verify_and_pin_bundle(tampered_sig_bundle)

    # Validly self-signed rogue key substitution for already-pinned @bob must trigger TOFU alert
    impostor_bob = HeadlessClient(
        "bob",
        http=relay_env.http,
        ws_url=relay_env.ws_url,
        clock=relay_env.clock,
    )
    rogue_bundle = impostor_bob.sign_registration_bundle()
    with pytest.raises(SecurityKeyChangedError):
        alice.verify_and_pin_bundle(rogue_bundle)


async def test_register_duplicate_username_returns_409(relay_env: RelayTestEnv) -> None:
    alice_1 = HeadlessClient(
        "alice",
        http=relay_env.http,
        ws_url=relay_env.ws_url,
        clock=relay_env.clock,
    )
    alice_2 = HeadlessClient(
        "alice",
        http=relay_env.http,
        ws_url=relay_env.ws_url,
        clock=relay_env.clock,
    )

    assert (await alice_1.register()).status_code == 201
    assert (await alice_2.register()).status_code == 409

    # Original Alice bundle remains untouched
    fetched = (await relay_env.http.get("/v1/users/alice")).json()
    assert fetched["id_pub"] == alice_1.id_pub


@pytest.mark.parametrize(
    "bad_username",
    ["ab", "Alice", "alice-bob", "alice.bob", "a" * 25, "alice\nbob", ""],
)
async def test_register_invalid_username_rejected(
    relay_env: RelayTestEnv,
    bad_username: str,
) -> None:
    client = HeadlessClient(
        "valid_user",
        http=relay_env.http,
        ws_url=relay_env.ws_url,
        clock=relay_env.clock,
    )
    body = client.sign_registration_bundle()
    body["username"] = bad_username
    resp = await relay_env.http.post("/v1/register", json=body)
    assert resp.status_code == 422


async def test_register_timestamp_skew_enforced(relay_env: RelayTestEnv) -> None:
    now = int(relay_env.clock())

    too_old = HeadlessClient(
        "old_user",
        http=relay_env.http,
        ws_url=relay_env.ws_url,
        clock=relay_env.clock,
    )
    assert (await too_old.register(timestamp=now - 301)).status_code == 400

    too_future = HeadlessClient(
        "future_user",
        http=relay_env.http,
        ws_url=relay_env.ws_url,
        clock=relay_env.clock,
    )
    assert (await too_future.register(timestamp=now + 301)).status_code == 400

    on_boundary = HeadlessClient(
        "edge_user",
        http=relay_env.http,
        ws_url=relay_env.ws_url,
        clock=relay_env.clock,
    )
    assert (await on_boundary.register(timestamp=now - 300)).status_code == 201


async def test_register_bad_signature_and_padded_base64_rejected(
    relay_env: RelayTestEnv,
) -> None:
    alice = HeadlessClient(
        "alice",
        http=relay_env.http,
        ws_url=relay_env.ws_url,
        clock=relay_env.clock,
    )
    other = HeadlessClient(
        "other",
        http=relay_env.http,
        ws_url=relay_env.ws_url,
        clock=relay_env.clock,
    )

    # Signature from wrong key -> 401
    bad_sig_body = alice.sign_registration_bundle()
    bad_sig_body["signature"] = other.sign_registration_bundle()["signature"]
    resp_sig = await relay_env.http.post("/v1/register", json=bad_sig_body)
    assert resp_sig.status_code == 401

    # Padded base64 ('=') rejected -> 400
    padded_body = alice.sign_registration_bundle()
    padded_body["id_pub"] = base64.urlsafe_b64encode(alice.id_pub_raw).decode("ascii")
    assert padded_body["id_pub"].endswith("=")
    resp_pad = await relay_env.http.post("/v1/register", json=padded_body)
    assert resp_pad.status_code == 400


async def test_lookup_nonexistent_and_invalid_username(relay_env: RelayTestEnv) -> None:
    resp_missing = await relay_env.http.get("/v1/users/ghost_user")
    assert resp_missing.status_code == 404

    resp_bad = await relay_env.http.get("/v1/users/INVALID_HANDLE")
    assert resp_bad.status_code == 400


async def test_register_ip_rate_limiting_returns_429(relay_env_factory) -> None:
    async with relay_env_factory(register_rate_limit_max=2) as env:
        for idx in range(2):
            c = HeadlessClient(
                f"user_{idx}",
                http=env.http,
                ws_url=env.ws_url,
                clock=env.clock,
            )
            assert (await c.register()).status_code == 201

        c3 = HeadlessClient(
            "user_3",
            http=env.http,
            ws_url=env.ws_url,
            clock=env.clock,
        )
        resp_limited = await c3.register()
        assert resp_limited.status_code == 429
