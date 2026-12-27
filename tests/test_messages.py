"""Tests des messages du protocole (shared.messages)."""

from __future__ import annotations

import json

import pytest

from shared.exceptions import (
    InvalidMessageError,
    MissingFieldError,
    UnknownMessageTypeError,
    UnsupportedVersionError,
)
from shared.messages import Message, MessageType, make_error, make_request, make_response


def _valid_dict() -> dict:
    return make_request(MessageType.PING).to_dict()


def test_make_request_generates_id_and_timestamp() -> None:
    msg = make_request(MessageType.HELLO, {"platform": "windows"}, client_id="agent-01")
    assert msg.type is MessageType.HELLO
    assert msg.request_id  # UUID non vide
    assert msg.timestamp.endswith("Z")
    assert msg.client_id == "agent-01"
    assert msg.payload == {"platform": "windows"}


def test_to_dict_omits_none_optionals() -> None:
    data = make_request(MessageType.PING).to_dict()
    assert set(data) == {"version", "type", "request_id", "timestamp", "payload"}


def test_json_roundtrip() -> None:
    original = make_response(
        MessageType.HELLO_ACK,
        in_reply_to="req-1",
        session_id="S-7",
        payload={"server_version": "1.0"},
    )
    restored = Message.from_json_bytes(original.to_json_bytes())
    assert restored.type is MessageType.HELLO_ACK
    assert restored.in_reply_to == "req-1"
    assert restored.session_id == "S-7"
    assert restored.status == "ok"


def test_missing_required_field() -> None:
    data = _valid_dict()
    del data["timestamp"]
    with pytest.raises(MissingFieldError):
        Message.from_dict(data)


def test_unknown_message_type() -> None:
    data = _valid_dict()
    data["type"] = "LAUNCH_MISSILES"
    with pytest.raises(UnknownMessageTypeError):
        Message.from_dict(data)


def test_unsupported_version() -> None:
    data = _valid_dict()
    data["version"] = "0.9"
    with pytest.raises(UnsupportedVersionError):
        Message.from_dict(data)


def test_invalid_json_bytes() -> None:
    with pytest.raises(InvalidMessageError):
        Message.from_json_bytes(b"{not valid json")


def test_payload_must_be_object() -> None:
    data = _valid_dict()
    data["payload"] = "pas un objet"
    with pytest.raises(InvalidMessageError):
        Message.from_dict(data)


def test_make_error_shape() -> None:
    err = make_error(in_reply_to="req-9", code="ERR_AUTH_FAILED", message="refusé")
    data = json.loads(err.to_json_bytes())
    assert data["type"] == "ERROR"
    assert data["status"] == "error"
    assert data["error"] == {"code": "ERR_AUTH_FAILED", "message": "refusé"}
    assert data["in_reply_to"] == "req-9"
