"""REST directory endpoints: POST /v1/register and GET /v1/users/{username}."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, status

from waxseal_server.config import Settings
from waxseal_server.crypto import (
    ED25519_PUB_LEN,
    ED25519_SIG_LEN,
    X25519_PUB_LEN,
    b64url_decode,
    verify_register_signature,
)
from waxseal_server.database import Database
from waxseal_server.models import (
    USERNAME_RE,
    RegisterRequest,
    RegisterResponse,
    UserBundleResponse,
)
from waxseal_server.rate_limit import SlidingWindowRateLimiter

router = APIRouter(prefix="/v1", tags=["directory"])


@router.post(
    "/register",
    response_model=RegisterResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register_user(body: RegisterRequest, request: Request) -> RegisterResponse:
    settings: Settings = request.app.state.settings
    db: Database = request.app.state.db
    rate_limiter: SlidingWindowRateLimiter = request.app.state.register_rate_limiter
    clock = request.app.state.clock

    client_ip = request.client.host if request.client else "unknown"
    if not rate_limiter.allow(client_ip):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Registration rate limit exceeded",
        )

    now_sec = int(clock())
    if abs(now_sec - body.timestamp) > settings.register_timestamp_skew_sec:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Timestamp outside +/- 300s window",
        )

    try:
        b64url_decode(body.id_pub, expected_len=ED25519_PUB_LEN)
        b64url_decode(body.enc_pub, expected_len=X25519_PUB_LEN)
        b64url_decode(body.signature, expected_len=ED25519_SIG_LEN)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid base64url encoding: {exc}",
        ) from exc

    if not verify_register_signature(
        username=body.username,
        id_pub=body.id_pub,
        enc_pub=body.enc_pub,
        timestamp=body.timestamp,
        signature=body.signature,
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Ed25519 registration signature",
        )

    created = await db.create_user(
        username=body.username,
        id_pub=body.id_pub,
        enc_pub=body.enc_pub,
        signed_timestamp=body.timestamp,
        signature=body.signature,
        registered_at=now_sec,
    )
    if not created:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username is already claimed",
        )

    return RegisterResponse(username=body.username, registered_at=now_sec)


@router.get(
    "/users/{username}",
    response_model=UserBundleResponse,
    status_code=status.HTTP_200_OK,
)
async def lookup_user_bundle(username: str, request: Request) -> UserBundleResponse:
    if not USERNAME_RE.fullmatch(username):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid username format",
        )

    db: Database = request.app.state.db
    user = await db.get_user(username)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    return UserBundleResponse(
        username=user.username,
        id_pub=user.id_pub,
        enc_pub=user.enc_pub,
        timestamp=user.signed_timestamp,
        signature=user.signature,
    )
