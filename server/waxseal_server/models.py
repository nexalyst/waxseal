"""Pydantic v2 wire schemas matching spec/protocol.md v0.1."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

USERNAME_RE = re.compile(r"^[a-z0-9_]{3,24}$", re.ASCII)
MSG_ID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
    re.ASCII,
)


def validate_username_format(value: str) -> str:
    if not USERNAME_RE.fullmatch(value):
        raise ValueError("username must match ^[a-z0-9_]{3,24}$")
    return value


def validate_msg_id_format(value: str) -> str:
    if not MSG_ID_RE.fullmatch(value):
        raise ValueError("msg_id must be a canonical 36-character UUID")
    return value


# ---------------------------------------------------------------------------
# REST Schemas (Section 3)
# ---------------------------------------------------------------------------


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str
    id_pub: str
    enc_pub: str
    timestamp: int
    signature: str
    pow_nonce: str | None = None

    @field_validator("username")
    @classmethod
    def _check_username(cls, v: str) -> str:
        return validate_username_format(v)


class RegisterResponse(BaseModel):
    status: Literal["registered"] = "registered"
    username: str
    registered_at: int


class UserBundleResponse(BaseModel):
    username: str
    id_pub: str
    enc_pub: str
    timestamp: int
    signature: str


# ---------------------------------------------------------------------------
# WebSocket Frames (Section 4)
# ---------------------------------------------------------------------------


class AuthChallengeFrame(BaseModel):
    type: Literal["auth_challenge"] = "auth_challenge"
    nonce: str
    expires_at: int


class AuthResponseFrame(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["auth_response"]
    username: str
    signature: str

    @field_validator("username")
    @classmethod
    def _check_username(cls, v: str) -> str:
        return validate_username_format(v)


class AuthOkFrame(BaseModel):
    type: Literal["auth_ok"] = "auth_ok"
    queued_count: int


class SendMsgFrame(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    type: Literal["send_msg"]
    proto_ver: int
    msg_id: str
    sender: str = Field(alias="from")
    recipient: str = Field(alias="to")
    nonce: str
    ciphertext: str
    signature: str
    sent_at: int

    @field_validator("proto_ver")
    @classmethod
    def _check_proto_ver(cls, v: int) -> int:
        if v != 1:
            raise ValueError("Unsupported proto_ver; expected 1")
        return v

    @field_validator("msg_id")
    @classmethod
    def _check_msg_id(cls, v: str) -> str:
        return validate_msg_id_format(v)

    @field_validator("sender", "recipient")
    @classmethod
    def _check_handle(cls, v: str) -> str:
        return validate_username_format(v)


class DeliverMsgFrame(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    type: Literal["deliver_msg"] = "deliver_msg"
    proto_ver: int
    msg_id: str
    sender: str = Field(alias="from")
    recipient: str = Field(alias="to")
    nonce: str
    ciphertext: str
    signature: str
    sent_at: int


class ServerAckFrame(BaseModel):
    type: Literal["server_ack"] = "server_ack"
    msg_id: str
    received_at: int


class ClientAckFrame(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["client_ack"]
    msg_id: str

    @field_validator("msg_id")
    @classmethod
    def _check_msg_id(cls, v: str) -> str:
        return validate_msg_id_format(v)


class DeliveryReceiptFrame(BaseModel):
    type: Literal["delivery_receipt"] = "delivery_receipt"
    msg_id: str
    delivered_at: int


class WsErrorFrame(BaseModel):
    type: Literal["error"] = "error"
    code: str
    detail: str
    msg_id: str | None = None

    def to_wire_dict(self) -> dict[str, str]:
        return self.model_dump(exclude_none=True)
