"""Protocole applicatif de LABCONSOLE.

Ce module est partagé par le serveur et l'agent. Il ne contient que des
fonctions de cadrage, d'authentification et quelques utilitaires d'affichage.

Chaque message est une trame JSON précédée de sa longueur sur 4 octets
(entier non signé, gros-boutiste). Une trame ne peut pas dépasser MAX_FRAME.
Les fichiers sont découpés en morceaux de CHUNK_SIZE octets, encodés en base64.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import json
import re
import socket
import struct
from typing import Any

PROTOCOL_VERSION = 1
AUTH_CONTEXT = b"labconsole/v1"

MAX_FRAME = 1024 * 1024  # 1 Mio de JSON maximum par trame
CHUNK_SIZE = 128 * 1024  # 128 Kio de données brutes par morceau
MAX_TRANSFER_BYTES = 64 * 1024 * 1024  # 64 Mio par fichier

_AGENT_ID_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_HEX64_RE = re.compile(r"[0-9a-f]{64}")


class ProtocolError(Exception):
    """Trame invalide ou incohérente."""


class AuthError(Exception):
    """Échec d'authentification applicative."""


class RemoteError(Exception):
    """Commande refusée ou échouée côté agent."""


def is_agent_id(value: Any) -> bool:
    return isinstance(value, str) and bool(_AGENT_ID_RE.fullmatch(value))


def is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64_RE.fullmatch(value))


def make_proof(token: str, role: str, server_nonce: str, agent_nonce: str, agent_id: str) -> str:
    """Calcule une preuve HMAC-SHA256 liée au rôle et aux deux nonces.

    Le jeton n'est jamais envoyé sur le réseau. Le client et le serveur
    prouvent chacun qu'ils le connaissent, ce qui protège aussi contre le
    rejeu grâce aux nonces aléatoires.
    """

    if role not in ("agent", "server"):
        raise ValueError("rôle inconnu")
    message = b"|".join(
        [
            AUTH_CONTEXT,
            role.encode("ascii"),
            server_nonce.encode("ascii"),
            agent_nonce.encode("ascii"),
            agent_id.encode("ascii"),
        ]
    )
    return hmac.new(token.encode("utf-8"), message, hashlib.sha256).hexdigest()


def encode_frame(obj: dict[str, Any]) -> bytes:
    if not isinstance(obj, dict):
        raise ProtocolError("un objet JSON est attendu")
    try:
        raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ProtocolError(f"message non sérialisable : {exc}") from exc
    if len(raw) > MAX_FRAME:
        raise ProtocolError("trame trop grande")
    return struct.pack("!I", len(raw)) + raw


def decode_frame(raw: bytes) -> dict[str, Any]:
    if not raw:
        raise ProtocolError("trame vide")
    if len(raw) > MAX_FRAME:
        raise ProtocolError("trame trop grande")
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("trame JSON invalide") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("un objet JSON est attendu")
    return obj


def b64encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64decode_strict(data: Any) -> bytes:
    if not isinstance(data, str):
        raise ProtocolError("morceau de fichier invalide")
    try:
        raw = base64.b64decode(data.encode("ascii"), validate=True)
    except (UnicodeEncodeError, ValueError, binascii.Error) as exc:
        raise ProtocolError("encodage base64 invalide") from exc
    if len(raw) > CHUNK_SIZE:
        raise ProtocolError("morceau de fichier trop grand")
    return raw


async def async_write_frame(writer: asyncio.StreamWriter, obj: dict[str, Any]) -> None:
    writer.write(encode_frame(obj))
    await writer.drain()


async def async_read_frame(reader: asyncio.StreamReader) -> dict[str, Any]:
    try:
        header = await reader.readexactly(4)
    except asyncio.IncompleteReadError as exc:
        raise ConnectionError("connexion fermée par le pair") from exc
    (size,) = struct.unpack("!I", header)
    if size == 0 or size > MAX_FRAME:
        raise ProtocolError("taille de trame invalide")
    try:
        raw = await reader.readexactly(size)
    except asyncio.IncompleteReadError as exc:
        raise ConnectionError("connexion fermée pendant une trame") from exc
    return decode_frame(raw)


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise ConnectionError("connexion fermée par le pair")
        buf.extend(chunk)
    return bytes(buf)


class SyncTransport:
    """Transport bloquant utilisé par l'agent (socket TLS)."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock

    def send(self, obj: dict[str, Any]) -> None:
        try:
            self.sock.sendall(encode_frame(obj))
        except OSError as exc:
            raise ConnectionError(f"envoi impossible : {exc}") from exc

    def recv(self) -> dict[str, Any]:
        try:
            header = _recv_exact(self.sock, 4)
            (size,) = struct.unpack("!I", header)
            if size == 0 or size > MAX_FRAME:
                raise ProtocolError("taille de trame invalide")
            raw = _recv_exact(self.sock, size)
        except OSError as exc:
            raise ConnectionError(f"réception impossible : {exc}") from exc
        return decode_frame(raw)


def human_size(size: Any) -> str:
    """Formate une taille en octets pour l'affichage."""

    try:
        value = float(size)
    except (TypeError, ValueError):
        return "?"
    if value < 0:
        return "?"
    for unit in ("o", "Ko", "Mo", "Go"):
        if value < 1024 or unit == "Go":
            if unit == "o":
                return f"{int(value)} {unit}"
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} Go"
