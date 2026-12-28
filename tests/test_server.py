"""Tests du serveur : routage pur (_route) et intégration réseau (TCP/TLS)."""

from __future__ import annotations

import shutil
import socket
import ssl
import subprocess
import time
from pathlib import Path

import pytest

from server.server import (
    ALLOWED_COMMANDS,
    ERR_AUTH_FAILED,
    ERR_SERVER_BUSY,
    ERR_UNAUTHENTICATED,
    ERR_UNEXPECTED_TYPE,
    ERR_UNKNOWN_COMMAND,
    TLSServer,
    _route,
    build_tls_context,
)
from server.session import Session
from shared.configuration import Config
from shared.messages import Message, MessageType, make_request
from shared.files import build_offer, read_chunks, sha256_file
from shared.protocol import recv_frame, send_frame

AUTH_KEY = "cle-de-lab-tres-secrete"


def _session() -> Session:
    return Session(session_id="S-1", address=("127.0.0.1", 5000))


def _config(**kw) -> Config:
    base = dict(auth_key=AUTH_KEY, tls_enabled=False)
    base.update(kw)
    return Config(**base)


# --------------------------------------------------------------------------- #
# Routage pur : _route ne fait aucune I/O réseau                              #
# --------------------------------------------------------------------------- #


def test_route_hello_sets_client_and_acks() -> None:
    session = _session()
    msg = make_request(MessageType.HELLO, {"platform": "windows"}, client_id="agent-01")
    resp = _route(msg, session, _config())
    assert resp.type is MessageType.HELLO_ACK
    assert resp.in_reply_to == msg.request_id
    assert resp.payload["session_id"] == "S-1"
    assert session.client_id == "agent-01"
    assert session.metadata["platform"] == "windows"


def test_route_auth_success() -> None:
    session = _session()
    resp = _route(make_request(MessageType.AUTH, {"key": AUTH_KEY}), session, _config())
    assert resp.type is MessageType.AUTH_RESULT
    assert resp.status == "ok"
    assert resp.payload == {"authenticated": True}
    assert session.authenticated is True


def test_route_auth_failure_wrong_key() -> None:
    session = _session()
    resp = _route(make_request(MessageType.AUTH, {"key": "mauvaise"}), session, _config())
    assert resp.type is MessageType.ERROR
    assert resp.error["code"] == ERR_AUTH_FAILED
    assert session.authenticated is False


def test_route_auth_failure_when_server_key_empty() -> None:
    session = _session()
    # Clé serveur vide : aucune authentification ne doit réussir.
    resp = _route(make_request(MessageType.AUTH, {"key": ""}), session, _config(auth_key=""))
    assert resp.type is MessageType.ERROR
    assert session.authenticated is False


def test_route_ping_pong_echoes_nonce() -> None:
    resp = _route(make_request(MessageType.PING, {"nonce": "abc"}), _session(), _config())
    assert resp.type is MessageType.PONG
    assert resp.payload == {"nonce": "abc"}


def test_route_command_requires_auth() -> None:
    session = _session()  # authenticated = False
    resp = _route(make_request(MessageType.COMMAND, {"command": "info"}), session, _config())
    assert resp.type is MessageType.ERROR
    assert resp.error["code"] == ERR_UNAUTHENTICATED


def test_route_command_help_and_info_after_auth() -> None:
    session = _session()
    session.authenticated = True
    cfg = _config()

    help_resp = _route(make_request(MessageType.COMMAND, {"command": "help"}), session, cfg)
    assert help_resp.type is MessageType.RESULT
    assert set(help_resp.payload["commands"]) == set(ALLOWED_COMMANDS)

    info_resp = _route(make_request(MessageType.COMMAND, {"command": "INFO"}), session, cfg)
    assert info_resp.type is MessageType.RESULT
    assert info_resp.payload["session_id"] == "S-1"
    assert info_resp.payload["authenticated"] is True


def test_route_unknown_command_rejected() -> None:
    session = _session()
    session.authenticated = True
    resp = _route(make_request(MessageType.COMMAND, {"command": "rm -rf /"}), session, _config())
    assert resp.type is MessageType.ERROR
    assert resp.error["code"] == ERR_UNKNOWN_COMMAND


def test_route_bye() -> None:
    resp = _route(make_request(MessageType.BYE), _session(), _config())
    assert resp.type is MessageType.BYE
    assert resp.payload == {"bye": True}


def test_route_unexpected_type() -> None:
    # Un message que seul le client devrait émettre.
    resp = _route(make_request(MessageType.PONG), _session(), _config())
    assert resp.type is MessageType.ERROR
    assert resp.error["code"] == ERR_UNEXPECTED_TYPE


# --------------------------------------------------------------------------- #
# Contexte TLS                                                                 #
# --------------------------------------------------------------------------- #


def test_build_tls_context_missing_cert_raises(tmp_path: Path) -> None:
    cfg = Config(tls_cert=str(tmp_path / "absent.pem"), tls_key=str(tmp_path / "absent.key"))
    with pytest.raises((FileNotFoundError, ssl.SSLError, OSError)):
        build_tls_context(cfg)


@pytest.fixture(scope="module")
def tls_certs(tmp_path_factory) -> tuple[str, str] | None:
    """Génère un certificat auto-signé éphémère si openssl est disponible."""
    if shutil.which("openssl") is None:
        return None
    directory = tmp_path_factory.mktemp("certs")
    cert = directory / "server.pem"
    key = directory / "server.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    return str(cert), str(key)


def test_build_tls_context_minimum_version(tls_certs) -> None:
    if tls_certs is None:
        pytest.skip("openssl indisponible")
    cert, key = tls_certs
    ctx = build_tls_context(Config(tls_cert=cert, tls_key=key))
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2


# --------------------------------------------------------------------------- #
# Intégration réseau de bout en bout                                           #
# --------------------------------------------------------------------------- #


def _exchange(conn: socket.socket, msg: Message) -> Message:
    """Envoie une requête et lit la réponse (une trame)."""
    send_frame(conn, msg.to_json_bytes())
    return Message.from_json_bytes(recv_frame(conn))


def _wait_until(predicate, timeout: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def _run_end_to_end(server: TLSServer, connect) -> None:
    """Scénario complet HELLO/AUTH/PING/COMMAND/BYE contre un serveur démarré."""
    host, port = server.start()
    try:
        conn = connect(host, port)
        try:
            conn.settimeout(3.0)

            hello = _exchange(conn, make_request(MessageType.HELLO, {"platform": "linux"}, client_id="c1"))
            assert hello.type is MessageType.HELLO_ACK

            auth = _exchange(conn, make_request(MessageType.AUTH, {"key": AUTH_KEY}))
            assert auth.type is MessageType.AUTH_RESULT and auth.status == "ok"

            pong = _exchange(conn, make_request(MessageType.PING, {"nonce": "xyz"}))
            assert pong.type is MessageType.PONG and pong.payload == {"nonce": "xyz"}

            result = _exchange(conn, make_request(MessageType.COMMAND, {"command": "info"}))
            assert result.type is MessageType.RESULT
            assert result.payload["client_id"] == "c1"
            assert result.payload["authenticated"] is True

            bye = _exchange(conn, make_request(MessageType.BYE))
            assert bye.type is MessageType.BYE
        finally:
            conn.close()
        # La session doit être retirée du registre après déconnexion.
        assert _wait_until(lambda: len(server.sessions) == 0)
    finally:
        server.stop()


def test_integration_plaintext() -> None:
    server = TLSServer(_config(host="127.0.0.1", port=0))

    def connect(host, port):
        return socket.create_connection((host, port), timeout=3.0)

    _run_end_to_end(server, connect)


def test_integration_multiple_clients_are_independent() -> None:
    server = TLSServer(_config(host="127.0.0.1", port=0))
    host, port = server.start()
    clients: list[socket.socket] = []
    try:
        for client_id in ("client-a", "client-b"):
            conn = socket.create_connection((host, port), timeout=3.0)
            conn.settimeout(3.0)
            clients.append(conn)
            hello = _exchange(
                conn,
                make_request(MessageType.HELLO, {}, client_id=client_id),
            )
            assert hello.type is MessageType.HELLO_ACK
            auth = _exchange(conn, make_request(MessageType.AUTH, {"key": AUTH_KEY}))
            assert auth.type is MessageType.AUTH_RESULT and auth.status == "ok"

        assert _wait_until(lambda: len(server.sessions) == 2)
        session_ids = {session.session_id for session in server.sessions.list()}
        assert len(session_ids) == 2

        for conn, nonce in zip(clients, ("first", "second"), strict=True):
            pong = _exchange(conn, make_request(MessageType.PING, {"nonce": nonce}))
            assert pong.type is MessageType.PONG
            assert pong.payload["nonce"] == nonce

        for conn in clients:
            conn.close()
        clients.clear()
        assert _wait_until(lambda: len(server.sessions) == 0)
    finally:
        for conn in clients:
            conn.close()
        server.stop()


def test_integration_tls(tls_certs) -> None:
    if tls_certs is None:
        pytest.skip("openssl indisponible")
    cert, key = tls_certs
    config = Config(host="127.0.0.1", port=0, tls_enabled=True, tls_cert=cert, tls_key=key, auth_key=AUTH_KEY)
    server = TLSServer(config)

    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    client_ctx.load_verify_locations(cafile=cert)
    client_ctx.check_hostname = False  # cert auto-signé de lab

    def connect(host, port):
        raw = socket.create_connection((host, port), timeout=3.0)
        return client_ctx.wrap_socket(raw, server_hostname="localhost")

    _run_end_to_end(server, connect)


def test_integration_idle_session_is_dropped() -> None:
    # idle_timeout court : une session établie mais silencieuse doit être fermée.
    server = TLSServer(_config(host="127.0.0.1", port=0, idle_timeout=0.5, recv_timeout=0.5))
    host, port = server.start()
    conn = socket.create_connection((host, port), timeout=3.0)
    try:
        conn.settimeout(3.0)
        hello = _exchange(conn, make_request(MessageType.HELLO, {}, client_id="idle"))
        assert hello.type is MessageType.HELLO_ACK
        assert _wait_until(lambda: len(server.sessions) == 1)

        # On se tait : passé idle_timeout, le serveur ferme la session...
        assert _wait_until(lambda: len(server.sessions) == 0, timeout=3.0)
        # ... et côté client la socket est fermée par le serveur (EOF).
        assert conn.recv(1) == b""
    finally:
        conn.close()
        server.stop()


def test_integration_max_sessions_rejects_beyond_cap() -> None:
    server = TLSServer(_config(host="127.0.0.1", port=0, max_sessions=2))
    host, port = server.start()
    conns: list[socket.socket] = []
    try:
        # Deux sessions dans la limite : acceptées.
        for i in range(2):
            conn = socket.create_connection((host, port), timeout=3.0)
            conn.settimeout(3.0)
            conns.append(conn)
            ack = _exchange(conn, make_request(MessageType.HELLO, {}, client_id=f"c{i}"))
            assert ack.type is MessageType.HELLO_ACK
        assert _wait_until(lambda: len(server.sessions) == 2)

        # La connexion de trop est refusée proprement, sans créer de session.
        extra = socket.create_connection((host, port), timeout=3.0)
        extra.settimeout(3.0)
        conns.append(extra)
        refus = _exchange(extra, make_request(MessageType.HELLO, {}, client_id="de-trop"))
        assert refus.type is MessageType.ERROR
        assert refus.error["code"] == ERR_SERVER_BUSY
        assert extra.recv(1) == b""  # le serveur ferme la connexion refusée
        assert len(server.sessions) == 2

        # Une place se libère : une nouvelle connexion est de nouveau acceptée.
        conns[0].close()
        assert _wait_until(lambda: len(server.sessions) == 1)
        late = socket.create_connection((host, port), timeout=3.0)
        late.settimeout(3.0)
        conns.append(late)
        ack = _exchange(late, make_request(MessageType.HELLO, {}, client_id="tardif"))
        assert ack.type is MessageType.HELLO_ACK
        assert _wait_until(lambda: len(server.sessions) == 2)
    finally:
        for conn in conns:
            try:
                conn.close()
            except OSError:
                pass
        server.stop()


def test_integration_file_transfer_end_to_end(tmp_path: Path) -> None:
    """Transfert complet OFFER -> CHUNK* -> DONE sur socket, puis vérification disque."""
    upload_dir = tmp_path / "uploads"
    server = TLSServer(_config(host="127.0.0.1", port=0, upload_dir=str(upload_dir)))
    host, port = server.start()
    conn = socket.create_connection((host, port), timeout=3.0)
    try:
        conn.settimeout(3.0)
        hello = _exchange(conn, make_request(MessageType.HELLO, {}, client_id="sender"))
        assert hello.type is MessageType.HELLO_ACK
        auth = _exchange(conn, make_request(MessageType.AUTH, {"key": AUTH_KEY}))
        assert auth.type is MessageType.AUTH_RESULT

        content = b"donnees-de-test-" * 10_000  # ~160 KiB -> plusieurs chunks de 64 KiB
        source = tmp_path / "source.bin"
        source.write_bytes(content)
        offer = build_offer(source, name="recu.bin", chunk_size=64 * 1024)

        ack = _exchange(conn, make_request(MessageType.FILE_OFFER, offer))
        assert ack.type is MessageType.FILE_ACK and ack.payload["ready"] is True

        chunks = 0
        for chunk_payload in read_chunks(source, chunk_size=64 * 1024):
            cack = _exchange(conn, make_request(MessageType.FILE_CHUNK, chunk_payload))
            assert cack.type is MessageType.FILE_ACK
            chunks += 1
        assert chunks > 1  # le fichier a bien été découpé en plusieurs trames

        done = _exchange(conn, make_request(MessageType.FILE_DONE, {}))
        assert done.type is MessageType.FILE_DONE
        assert done.payload["stored"] is True
        assert done.payload["name"] == "recu.bin"
        assert done.payload["size"] == len(content)

        # Vérification disque : fichier confiné sous upload_dir, contenu + SHA-256 identiques.
        stored = upload_dir / "recu.bin"
        assert stored.is_file()
        assert stored.read_bytes() == content
        assert sha256_file(stored) == offer["sha256"]
    finally:
        conn.close()
        server.stop()


def test_integration_file_offer_requires_auth(tmp_path: Path) -> None:
    """Un transfert sans authentification est refusé et rien n'est écrit."""
    upload_dir = tmp_path / "uploads"
    server = TLSServer(_config(host="127.0.0.1", port=0, upload_dir=str(upload_dir)))
    host, port = server.start()
    conn = socket.create_connection((host, port), timeout=3.0)
    try:
        conn.settimeout(3.0)
        hello = _exchange(conn, make_request(MessageType.HELLO, {}))
        assert hello.type is MessageType.HELLO_ACK
        # Pas d'AUTH : l'offre de fichier doit être rejetée.
        offer = {"name": "x.bin", "size": 3, "sha256": "", "chunk_size": 1024}
        resp = _exchange(conn, make_request(MessageType.FILE_OFFER, offer))
        assert resp.type is MessageType.ERROR
        assert resp.error["code"] == ERR_UNAUTHENTICATED
        assert not (upload_dir / "x.bin").exists()
    finally:
        conn.close()
        server.stop()
