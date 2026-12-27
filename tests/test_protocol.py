"""Tests du framing TCP (shared.protocol)."""

from __future__ import annotations

import socket
import struct

import pytest

from shared import protocol
from shared.exceptions import FrameTooLargeError, IncompleteFrameError


def test_encode_decode_roundtrip() -> None:
    payload = b'{"type":"PING"}'
    frame = protocol.encode_frame(payload)
    assert len(frame) == protocol.LENGTH_PREFIX_BYTES + len(payload)
    decoded, rest = protocol.decode_frame(frame)
    assert decoded == payload
    assert rest == b""


def test_decode_incomplete_buffer_returns_none() -> None:
    frame = protocol.encode_frame(b"hello")
    # On ne fournit qu'une partie de la trame : rien ne doit être décodé.
    decoded, rest = protocol.decode_frame(frame[:4])
    assert decoded is None
    assert rest == frame[:4]


def test_decode_two_concatenated_frames() -> None:
    buffer = protocol.encode_frame(b"aaa") + protocol.encode_frame(b"bbbb")
    first, rest = protocol.decode_frame(buffer)
    assert first == b"aaa"
    second, rest = protocol.decode_frame(rest)
    assert second == b"bbbb"
    assert rest == b""


def test_encode_frame_too_large() -> None:
    with pytest.raises(FrameTooLargeError):
        protocol.encode_frame(b"x" * 11, max_size=10)


def test_decode_header_too_large() -> None:
    # En-tête annonçant 999 octets alors que max_size vaut 10.
    buffer = struct.pack(">I", 999) + b"x" * 5
    with pytest.raises(FrameTooLargeError):
        protocol.decode_frame(buffer, max_size=10)


def test_send_recv_frame_over_socketpair() -> None:
    a, b = socket.socketpair()
    try:
        protocol.send_frame(a, b'{"type":"PONG"}')
        received = protocol.recv_frame(b)
        assert received == b'{"type":"PONG"}'
    finally:
        a.close()
        b.close()


def test_recv_frame_incomplete_raises() -> None:
    a, b = socket.socketpair()
    try:
        # On envoie un en-tête annonçant 10 octets puis on ferme sans les envoyer.
        a.sendall(struct.pack(">I", 10) + b"abc")
        a.close()
        with pytest.raises(IncompleteFrameError):
            protocol.recv_frame(b)
    finally:
        b.close()
