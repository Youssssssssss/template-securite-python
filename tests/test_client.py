"""Tests d'intégration du client RAT : connexion et boucle COMMAND → RESULT.

Les tests démarrent un serveur réel (``TLSServer``) puis connectent un ``RATClient``.
Ils vérifient le handshake (HELLO/AUTH), l'exécution d'une commande côté agent et
le transfert de fichiers dans les deux sens.

Le client est exécuté dans un thread daemon (``serve()``) pour qu'il puisse
traiter les messages entrants pendant que le test contrôle le serveur.
"""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path

from client.main import RATClient
from server.cli import InteractiveCLI
from server.server import TLSServer
from shared.configuration import Config
from shared.messages import MessageType

AUTH_KEY = "cle-de-lab-tres-secrete"


def _config(**kw) -> Config:
    base = dict(host="127.0.0.1", port=0, tls_enabled=False, auth_key=AUTH_KEY)
    base.update(kw)
    return Config(**base)


def _wait_for_result(session, timeout: float = 5.0):
    """Attends un résultat dans la file de la session (polling court)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = session.get_result(timeout=0.1)
        if result is not None:
            return result
    return None


def _start_client(client: RATClient) -> None:
    """Lance le client dans un thread daemon."""
    thread = threading.Thread(target=client.serve, daemon=True)
    thread.start()
    # Petite pause pour laisser le thread commencer à boucler.
    time.sleep(0.1)


def test_client_connects_and_authenticates() -> None:
    server = TLSServer(_config())
    host, port = server.start()
    try:
        client = RATClient(_config(host=host, port=port))
        client.connect()
        assert client.session_id is not None
        assert len(server.sessions) == 1
        session = server.sessions.get(client.session_id)
        assert session is not None
        assert session.authenticated is True
        assert session.client_id == client.client_id
        client.close()
    finally:
        server.stop()


def test_client_command_round_trip() -> None:
    """Le serveur envoie une commande, l'agent l'exécute et renvoie le résultat."""
    server = TLSServer(_config())
    host, port = server.start()
    try:
        client = RATClient(_config(host=host, port=port))
        client.connect()
        _start_client(client)
        session = server.sessions.get(client.session_id)
        assert session is not None

        server.send_command_to_session(session.session_id, "shell", {"args": ["echo", "bonjour"]})

        result = _wait_for_result(session)
        assert result is not None
        assert result.type is MessageType.RESULT
        assert result.payload.get("ok") is True
        assert "bonjour" in result.payload.get("output", "")
        client.close()
    finally:
        server.stop()


def test_client_unknown_command_returns_error_result() -> None:
    server = TLSServer(_config())
    host, port = server.start()
    try:
        client = RATClient(_config(host=host, port=port))
        client.connect()
        _start_client(client)
        session = server.sessions.get(client.session_id)
        assert session is not None

        server.send_command_to_session(session.session_id, "commande_inconnue", {"args": []})

        result = _wait_for_result(session)
        assert result is not None
        assert result.type is MessageType.RESULT
        assert result.payload.get("ok") is False
        assert "inconnue" in result.payload.get("error", "")
        client.close()
    finally:
        server.stop()


def test_client_download_sends_file_to_server(tmp_path: Path) -> None:
    """L'agent téléverse un fichier local vers la racine d'upload du serveur."""
    upload_dir = tmp_path / "uploads"
    server = TLSServer(_config(upload_dir=str(upload_dir)))
    host, port = server.start()
    try:
        source = tmp_path / "source.txt"
        source.write_text("bonjour le serveur\n")
        client = RATClient(_config(host=host, port=port))
        client.connect()
        _start_client(client)
        session = server.sessions.get(client.session_id)
        assert session is not None

        server.send_command_to_session(session.session_id, "download", {"args": [str(source)]})

        result = _wait_for_result(session)
        assert result is not None
        assert result.type is MessageType.RESULT
        assert result.payload.get("ok") is True

        stored = upload_dir / "source.txt"
        assert stored.is_file()
        assert stored.read_text() == "bonjour le serveur\n"
        client.close()
    finally:
        server.stop()


def test_client_upload_receives_file_from_server(tmp_path: Path) -> None:
    """Le serveur transmet un fichier local à l'agent (dossier ``downloads``)."""
    server = TLSServer(_config())
    host, port = server.start()
    cwd = os.getcwd()
    try:
        os.chdir(tmp_path)  # le dossier downloads/ de l'agent est relatif au cwd
        source = tmp_path / "uploaded.txt"
        source.write_text("fichier du serveur\n")
        client = RATClient(_config(host=host, port=port), client_id="agent-upload")
        client.connect()
        _start_client(client)
        session = server.sessions.get(client.session_id)
        assert session is not None

        # La console opérateur envoie le fichier via le protocole FILE_*.
        cli = InteractiveCLI(server)
        cli.current = session.session_id
        result = cli.dispatch(f"upload {source}")
        assert result.output.startswith(f"fichier {source.name} envoyé à l'agent")

        received = client.output_dir / "uploaded.txt"
        assert received.is_file()
        assert received.read_text() == "fichier du serveur\n"
        client.close()
    finally:
        os.chdir(cwd)
        server.stop()
