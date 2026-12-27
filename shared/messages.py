"""Messages du protocole RAT : structure, (dé)sérialisation JSON et validation.

Enveloppe commune à tous les messages (voir docs/protocol.md) :
    version, type, request_id, timestamp, payload  -> obligatoires
    session_id, client_id, status, in_reply_to, error -> facultatifs
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from shared.exceptions import (
    InvalidMessageError,
    MissingFieldError,
    UnknownMessageTypeError,
    UnsupportedVersionError,
)
from shared.protocol import PROTOCOL_VERSION, SUPPORTED_VERSIONS


class MessageType(str, Enum):
    """Types de messages du plan de contrôle (aucune commande système sensible)."""

    HELLO = "HELLO"
    HELLO_ACK = "HELLO_ACK"
    AUTH = "AUTH"
    AUTH_RESULT = "AUTH_RESULT"
    PING = "PING"
    PONG = "PONG"
    COMMAND = "COMMAND"
    RESULT = "RESULT"
    FILE_OFFER = "FILE_OFFER"
    FILE_CHUNK = "FILE_CHUNK"
    FILE_ACK = "FILE_ACK"
    FILE_DONE = "FILE_DONE"
    ERROR = "ERROR"
    BYE = "BYE"


_REQUIRED_FIELDS = ("version", "type", "request_id", "timestamp", "payload")
_OPTIONAL_FIELDS = ("session_id", "client_id", "status", "in_reply_to", "error")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_request_id() -> str:
    """Génère un identifiant de requête unique (UUID4)."""
    return str(uuid.uuid4())


@dataclass
class Message:
    """Représentation en mémoire d'un message du protocole."""

    type: MessageType
    payload: dict[str, Any] = field(default_factory=dict)
    version: str = PROTOCOL_VERSION
    request_id: str = field(default_factory=new_request_id)
    timestamp: str = field(default_factory=_utc_now_iso)
    session_id: str | None = None
    client_id: str | None = None
    status: str | None = None
    in_reply_to: str | None = None
    error: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Sérialise le message en dictionnaire (champs facultatifs omis si None)."""
        data: dict[str, Any] = {
            "version": self.version,
            "type": self.type.value,
            "request_id": self.request_id,
            "timestamp": self.timestamp,
            "payload": self.payload,
        }
        for key in _OPTIONAL_FIELDS:
            value = getattr(self, key)
            if value is not None:
                data[key] = value
        return data

    def to_json_bytes(self) -> bytes:
        """Sérialise le message en JSON compact encodé UTF-8."""
        return json.dumps(self.to_dict(), separators=(",", ":")).encode("utf-8")

    @classmethod
    def from_dict(cls, data: Any) -> "Message":
        """Construit et valide un message depuis un dictionnaire."""
        if not isinstance(data, dict):
            raise InvalidMessageError("le message doit être un objet JSON")
        for req in _REQUIRED_FIELDS:
            if req not in data:
                raise MissingFieldError(f"champ obligatoire manquant: {req}")
        version = data["version"]
        if version not in SUPPORTED_VERSIONS:
            raise UnsupportedVersionError(f"version non supportée: {version}")
        raw_type = data["type"]
        try:
            msg_type = MessageType(raw_type)
        except ValueError as exc:
            raise UnknownMessageTypeError(f"type inconnu: {raw_type}") from exc
        payload = data["payload"]
        if not isinstance(payload, dict):
            raise InvalidMessageError("`payload` doit être un objet JSON")
        return cls(
            type=msg_type,
            payload=payload,
            version=version,
            request_id=str(data["request_id"]),
            timestamp=str(data["timestamp"]),
            session_id=data.get("session_id"),
            client_id=data.get("client_id"),
            status=data.get("status"),
            in_reply_to=data.get("in_reply_to"),
            error=data.get("error"),
        )

    @classmethod
    def from_json_bytes(cls, raw: bytes) -> "Message":
        """Désérialise et valide un message depuis du JSON encodé UTF-8."""
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise InvalidMessageError(f"JSON invalide: {exc}") from exc
        return cls.from_dict(data)


def make_request(
    msg_type: MessageType,
    payload: dict[str, Any] | None = None,
    *,
    client_id: str | None = None,
    session_id: str | None = None,
) -> Message:
    """Crée un message de requête (request_id et timestamp générés)."""
    return Message(type=msg_type, payload=payload or {}, client_id=client_id, session_id=session_id)


def make_response(
    msg_type: MessageType,
    *,
    in_reply_to: str,
    status: str = "ok",
    payload: dict[str, Any] | None = None,
    session_id: str | None = None,
    error: dict[str, Any] | None = None,
) -> Message:
    """Crée un message de réponse corrélé à une requête (``in_reply_to``)."""
    return Message(
        type=msg_type,
        payload=payload or {},
        status=status,
        in_reply_to=in_reply_to,
        session_id=session_id,
        error=error,
    )


def make_error(*, in_reply_to: str, code: str, message: str, session_id: str | None = None) -> Message:
    """Crée un message d'erreur (``status="error"`` et objet ``error``)."""
    return make_response(
        MessageType.ERROR,
        in_reply_to=in_reply_to,
        status="error",
        session_id=session_id,
        error={"code": code, "message": message},
    )
