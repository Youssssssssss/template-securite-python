"""Tests du transfert de fichiers câblé dans le serveur (FILE_* -> FileReceiver)."""

from __future__ import annotations

import socket
from pathlib import Path

from server.server import ERR_NO_TRANSFER, ERR_UNAUTHENTICATED, TLSServer
from server.session import Session
from shared.configuration import Config
from shared.files import encode_chunk, sha256_bytes, split_bytes
from shared.messages import Message, MessageType, make_request
from shared.protocol import recv_frame, send_frame

AUTH_KEY = "cle-de-lab-tres-secrete"


def _server(upload_dir: Path) -> TLSServer:
    config = Config(
        tls_enabled=False, host="127.0.0.1", port=0, auth_key=AUTH_KEY, upload_dir=str(upload_dir)
    )
    return TLSServer(config)


def _auth_session() -> Session:
    session = Session(session_id="S-1", address=("127.0.0.1", 5000))
    session.authenticated = True
    return session


def _offer(name: str, data: bytes, chunk_size: int = 4096) -> Message:
    return make_request(
        MessageType.FILE_OFFER,
        {"name": name, "size": len(data), "sha256": sha256_bytes(data), "chunk_size": chunk_size},
    )


# ----- unités : _handle_file_message ----- #


def test_file_upload_writes_under_root(tmp_path: Path) -> None:
    root = tmp_path / "reçus"
    server = _server(root)
    session = _auth_session()
    data = b"contenu binaire de test" * 1000

    ack = server._handle_file_message(_offer("copie.bin", data, chunk_size=4096), session)
    assert ack.type is MessageType.FILE_ACK
    assert ack.payload["ready"] is True

    for index, block in enumerate(split_bytes(data, 4096)):
        chunk_ack = server._handle_file_message(
            make_request(MessageType.FILE_CHUNK, encode_chunk(index, block)), session
        )
        assert chunk_ack.type is MessageType.FILE_ACK

    done = server._handle_file_message(make_request(MessageType.FILE_DONE), session)
    assert done.type is MessageType.FILE_DONE
    assert done.payload["stored"] is True

    written = (root / "copie.bin").resolve()
    assert written.read_bytes() == data
    assert session.incoming_file is None  # état nettoyé après DONE


def test_file_transfer_requires_auth(tmp_path: Path) -> None:
    server = _server(tmp_path)
    session = Session(session_id="S-1", address=("127.0.0.1", 1))  # non authentifiée
    resp = server._handle_file_message(_offer("x.bin", b"abc"), session)
    assert resp.type is MessageType.ERROR
    assert resp.error["code"] == ERR_UNAUTHENTICATED


def test_chunk_without_offer_rejected(tmp_path: Path) -> None:
    server = _server(tmp_path)
    resp = server._handle_file_message(
        make_request(MessageType.FILE_CHUNK, encode_chunk(0, b"abc")), _auth_session()
    )
    assert resp.type is MessageType.ERROR
    assert resp.error["code"] == ERR_NO_TRANSFER


def test_offer_with_traversal_name_rejected(tmp_path: Path) -> None:
    server = _server(tmp_path)
    resp = server._handle_file_message(_offer("../evil.bin", b"abc"), _auth_session())
    assert resp.type is MessageType.ERROR
    assert resp.error["code"] == "ERR_PATH_TRAVERSAL"


def test_checksum_mismatch_rejected_and_state_cleared(tmp_path: Path) -> None:
    server = _server(tmp_path)
    session = _auth_session()
    bad_offer = make_request(
        MessageType.FILE_OFFER, {"name": "f.bin", "size": 3, "sha256": "deadbeef", "chunk_size": 4096}
    )
    assert server._handle_file_message(bad_offer, session).type is MessageType.FILE_ACK
    server._handle_file_message(make_request(MessageType.FILE_CHUNK, encode_chunk(0, b"abc")), session)
    done = server._handle_file_message(make_request(MessageType.FILE_DONE), session)
    assert done.type is MessageType.ERROR
    assert done.error["code"] == "ERR_CHECKSUM_MISMATCH"
    assert session.incoming_file is None


# ----- intégration : upload complet sur une socket ----- #


def _exchange(conn: socket.socket, msg: Message) -> Message:
    send_frame(conn, msg.to_json_bytes())
    return Message.from_json_bytes(recv_frame(conn))


def test_integration_file_upload(tmp_path: Path) -> None:
    root = tmp_path / "up"
    server = _server(root)
    host, port = server.start()
    try:
        conn = socket.create_connection((host, port), timeout=3.0)
        conn.settimeout(3.0)
        try:
            assert _exchange(conn, make_request(MessageType.HELLO, {})).type is MessageType.HELLO_ACK
            assert _exchange(conn, make_request(MessageType.AUTH, {"key": AUTH_KEY})).status == "ok"

            data = b"charge utile reseau" * 2000
            assert _exchange(conn, _offer("recu.bin", data, 4096)).type is MessageType.FILE_ACK
            for index, block in enumerate(split_bytes(data, 4096)):
                r = _exchange(conn, make_request(MessageType.FILE_CHUNK, encode_chunk(index, block)))
                assert r.type is MessageType.FILE_ACK
            done = _exchange(conn, make_request(MessageType.FILE_DONE))
            assert done.type is MessageType.FILE_DONE and done.payload["stored"] is True
        finally:
            conn.close()
        assert (root / "recu.bin").read_bytes() == data
    finally:
        server.stop()
