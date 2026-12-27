"""Framing TCP et constantes du protocole RAT.

Framing : un préfixe de longueur de 4 octets big-endian non signé, suivi d'une
charge utile JSON encodée en UTF-8. Ce cadrage résout le découpage arbitraire
des flux TCP (un ``recv`` peut renvoyer une portion de trame ou plusieurs).
"""

from __future__ import annotations

import socket
import struct

from shared.exceptions import FrameTooLargeError, IncompleteFrameError

PROTOCOL_VERSION = "1.0"
SUPPORTED_VERSIONS = frozenset({"1.0"})

LENGTH_PREFIX_BYTES = 4
_LENGTH_STRUCT = ">I"  # entier non signé, big-endian, 4 octets
MAX_FRAME_SIZE = 1 * 1024 * 1024  # 1 MiB


def encode_frame(payload: bytes, *, max_size: int = MAX_FRAME_SIZE) -> bytes:
    """Préfixe ``payload`` de sa longueur. Lève FrameTooLargeError si trop grand."""
    if len(payload) > max_size:
        raise FrameTooLargeError(f"trame de {len(payload)} octets > max {max_size}")
    return struct.pack(_LENGTH_STRUCT, len(payload)) + payload


def decode_frame(
    buffer: bytes, *, max_size: int = MAX_FRAME_SIZE
) -> tuple[bytes | None, bytes]:
    """Extrait une trame complète d'un tampon de réception.

    Retourne ``(charge_utile, reste)``. Si aucune trame complète n'est disponible
    (message incomplet), retourne ``(None, buffer)`` inchangé. Lève
    FrameTooLargeError si l'en-tête annonce une taille supérieure à ``max_size``.
    """
    if len(buffer) < LENGTH_PREFIX_BYTES:
        return None, buffer
    (length,) = struct.unpack(_LENGTH_STRUCT, buffer[:LENGTH_PREFIX_BYTES])
    if length > max_size:
        raise FrameTooLargeError(f"en-tête annonce {length} octets > max {max_size}")
    total = LENGTH_PREFIX_BYTES + length
    if len(buffer) < total:
        return None, buffer
    return buffer[LENGTH_PREFIX_BYTES:total], buffer[total:]


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """Lit exactement ``n`` octets. Lève IncompleteFrameError si le flux se ferme avant."""
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise IncompleteFrameError("connexion fermée avant la fin de la trame")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_frame(sock: socket.socket, *, max_size: int = MAX_FRAME_SIZE) -> bytes:
    """Lit une trame complète (en-tête de longueur + charge utile) sur ``sock``."""
    header = recv_exact(sock, LENGTH_PREFIX_BYTES)
    (length,) = struct.unpack(_LENGTH_STRUCT, header)
    if length > max_size:
        raise FrameTooLargeError(f"en-tête annonce {length} octets > max {max_size}")
    return recv_exact(sock, length)


def send_frame(sock: socket.socket, payload: bytes, *, max_size: int = MAX_FRAME_SIZE) -> None:
    """Envoie une trame complète (en-tête de longueur + charge utile) sur ``sock``."""
    sock.sendall(encode_frame(payload, max_size=max_size))
