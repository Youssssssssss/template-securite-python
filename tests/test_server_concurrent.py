"""Charge légère : plusieurs clients en parallèle contre le serveur.

Complète ``test_integration_multiple_clients_are_independent`` (qui ouvre les
clients l'un après l'autre) en les faisant frapper **en même temps**. On
éprouve ainsi le vrai parallélisme (un thread par connexion) et le caractère
thread-safe du ``SessionManager`` : aucune collision d'identifiant sous
contention, N sessions coexistantes, puis un registre qui se vide.
"""

from __future__ import annotations

import socket
import threading
import time

from server.server import TLSServer
from shared.configuration import Config
from shared.messages import Message, MessageType, make_request
from shared.protocol import recv_frame, send_frame

AUTH_KEY = "cle-de-lab-tres-secrete"
N_CLIENTS = 10


def _exchange(conn: socket.socket, msg: Message) -> Message:
    send_frame(conn, msg.to_json_bytes())
    return Message.from_json_bytes(recv_frame(conn))


def _wait_until(predicate, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def test_many_concurrent_clients_get_distinct_sessions() -> None:
    server = TLSServer(Config(host="127.0.0.1", port=0, tls_enabled=False, auth_key=AUTH_KEY))
    host, port = server.start()

    start_storm = threading.Barrier(N_CLIENTS)  # tout le monde part en même temps
    release = threading.Event()  # main autorise la fermeture des connexions
    lock = threading.Lock()
    session_ids: dict[int, str] = {}
    errors: list[str] = []

    def worker(i: int) -> None:
        try:
            conn = socket.create_connection((host, port), timeout=5.0)
            conn.settimeout(5.0)
            try:
                start_storm.wait(timeout=5.0)
                hello = _exchange(conn, make_request(MessageType.HELLO, {}, client_id=f"c{i}"))
                assert hello.type is MessageType.HELLO_ACK, hello
                sid = hello.payload["session_id"]

                auth = _exchange(conn, make_request(MessageType.AUTH, {"key": AUTH_KEY}))
                assert auth.type is MessageType.AUTH_RESULT and auth.status == "ok", auth

                pong = _exchange(conn, make_request(MessageType.PING, {"nonce": f"n{i}"}))
                assert pong.type is MessageType.PONG and pong.payload["nonce"] == f"n{i}", pong

                with lock:
                    session_ids[i] = sid
                # On garde la connexion ouverte pour que main compte les sessions coexistantes.
                release.wait(timeout=10.0)
            finally:
                conn.close()
        except Exception as exc:  # noqa: BLE001 - remonter toute erreur de thread au test
            with lock:
                errors.append(f"client {i}: {exc!r}")

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(N_CLIENTS)]
    try:
        for thread in threads:
            thread.start()

        # Tous les clients ont terminé HELLO/AUTH/PING et gardent leur connexion ouverte.
        assert _wait_until(lambda: len(session_ids) + len(errors) == N_CLIENTS, timeout=10.0)
        assert errors == [], errors

        # À cet instant, les N sessions coexistent dans le registre.
        assert _wait_until(lambda: len(server.sessions) == N_CLIENTS)

        # Aucune collision d'identifiant malgré la contention (SessionManager verrouillé).
        ids = set(session_ids.values())
        assert len(ids) == N_CLIENTS, session_ids
        assert ids == {session.session_id for session in server.sessions.list()}

        # Libération : les connexions se ferment, le registre se vide.
        release.set()
        for thread in threads:
            thread.join(timeout=5.0)
        assert _wait_until(lambda: len(server.sessions) == 0)
    finally:
        release.set()
        server.stop()
        for thread in threads:
            thread.join(timeout=5.0)
