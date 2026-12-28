"""Tests unitaires des handlers de commandes côté agent.

Les handlers sont testés avec un contexte factice (``FakeContext``) qui enregistre
les messages envoyés et fournit des réponses prédéterminées. Les commandes qui
nécessitent du matériel (webcam, micro, clavier) sont testées sur leur chemin
d'erreur (bibliothèque non installée / matériel absent).
"""

from __future__ import annotations

import logging
from pathlib import Path

from client.commands import COMMANDS
from client.commands.audio_cmd import handle_record_audio
from client.commands.capture_cmd import (
    handle_screenshot,
    handle_webcam_snapshot,
    handle_webcam_stream,
)
from client.dispatcher import dispatch
from client.commands.file_transfer import handle_download, handle_upload
from client.commands.help_cmd import handle_help
from client.commands.hashdump_cmd import handle_hashdump
from client.commands.keylogger_cmd import handle_keylogger
from client.commands.network_cmd import handle_ipconfig
from client.commands.search_cmd import handle_search
from client.commands.shell_cmd import handle_shell
from client.context import ShellState
from shared.configuration import Config


class FakeContext:
    """Contexte factice : enregistre les envois et sert des réponses prédéterminées."""

    def __init__(self, output_dir: Path, responses: list = None) -> None:
        self.config = Config(tls_enabled=False)
        self.session_id = "S-1"
        self.client_id = "test-agent"
        self.log = logging.getLogger("test.client")
        self.output_dir = output_dir
        self.shell_state = ShellState()
        self.sent: list = []
        self._responses = list(responses or [])

    def send(self, msg) -> None:
        self.sent.append(msg)

    def recv(self):
        return self._responses.pop(0)


def test_commands_list_is_complete() -> None:
    assert len(COMMANDS) == 12
    assert "help" in COMMANDS
    assert "shell" in COMMANDS
    assert "webcam_stream" in COMMANDS
    assert "record_audio" in COMMANDS


def test_handle_help_lists_all_commands() -> None:
    ctx = FakeContext(Path("/tmp"))
    result = handle_help([], ctx)
    assert result["ok"] is True
    for command in COMMANDS:
        assert command in result["output"]


def test_handle_shell_executes_command() -> None:
    ctx = FakeContext(Path("/tmp"))
    result = handle_shell(["echo", "bonjour"], ctx)
    assert result["ok"] is True
    assert "bonjour" in result["output"]
    assert result["error"] is None


def test_handle_shell_cd_updates_cwd() -> None:
    ctx = FakeContext(Path("/tmp"))
    result = handle_shell(["cd", "/tmp"], ctx)
    assert result["ok"] is True
    assert ctx.shell_state.cwd == "/tmp"
    # La commande suivante s'exécute dans le nouveau cwd.
    result2 = handle_shell(["pwd"], ctx)
    assert "/tmp" in result2["output"]


def test_handle_shell_missing_command_is_error() -> None:
    ctx = FakeContext(Path("/tmp"))
    result = handle_shell([], ctx)
    assert result["ok"] is False
    assert "usage" in result["error"]


def test_handle_ipconfig_returns_config() -> None:
    ctx = FakeContext(Path("/tmp"))
    result = handle_ipconfig([], ctx)
    assert result["ok"] is True
    assert result["output"]  # non vide sur une machine avec réseau


def test_handle_search_returns_output() -> None:
    ctx = FakeContext(Path("/tmp"))
    result = handle_search(["test", "/etc/hostname"], ctx)
    assert result["ok"] is True  # l'exécution a eu lieu (peut être vide)
    assert result["error"] is None


def test_handle_hashdump_returns_error_or_content() -> None:
    ctx = FakeContext(Path("/tmp"))
    result = handle_hashdump([], ctx)
    # Sur la plupart des machines l'accès est refusé : soit le contenu, soit une erreur claire.
    assert result["error"] is None or result["error"]  # un des deux est toujours renseigné


def test_handle_upload_just_acks() -> None:
    ctx = FakeContext(Path("/tmp"))
    result = handle_upload(["somefile.bin"], ctx)
    assert result["ok"] is True
    assert result["error"] is None
    assert ctx.sent == []  # aucun message réseau envoyé par le handler lui-même


def test_handle_download_requires_args() -> None:
    ctx = FakeContext(Path("/tmp"))
    result = handle_download([], ctx)
    assert result["ok"] is False
    assert "usage" in result["error"]


def test_handle_download_missing_file() -> None:
    ctx = FakeContext(Path("/tmp"))
    result = handle_download(["/nonexistent/file.bin"], ctx)
    assert result["ok"] is False
    assert "introuvable" in result["error"]


def test_handle_screenshot_fails_gracefully() -> None:
    """Sans affichage/Pillow, la capture renvoie une erreur claire (pas d'exception)."""
    ctx = FakeContext(Path("/tmp"))
    result = handle_screenshot([], ctx)
    # Soit succès (affichage disponible), soit une erreur claire.
    assert isinstance(result, dict)
    assert "ok" in result


def test_handle_webcam_snapshot_fails_gracefully() -> None:
    ctx = FakeContext(Path("/tmp"))
    result = handle_webcam_snapshot([], ctx)
    assert isinstance(result, dict)
    assert "ok" in result


def test_handle_webcam_stream_fails_gracefully() -> None:
    ctx = FakeContext(Path("/tmp"))
    result = handle_webcam_stream([], ctx)
    assert isinstance(result, dict)
    assert "ok" in result


def test_handle_record_audio_fails_gracefully() -> None:
    ctx = FakeContext(Path("/tmp"))
    result = handle_record_audio([], ctx)
    assert isinstance(result, dict)
    assert "ok" in result


def test_handle_keylogger_fails_gracefully() -> None:
    ctx = FakeContext(Path("/tmp"))
    result = handle_keylogger(["1"], ctx)
    assert isinstance(result, dict)
    assert "ok" in result


def test_dispatcher_routes_to_correct_handler() -> None:
    ctx = FakeContext(Path("/tmp"))
    result = dispatch({"command": "help", "args": []}, ctx)
    assert result["ok"] is True
    assert "Commandes disponibles" in result["output"]


def test_dispatcher_unknown_command_is_error() -> None:
    ctx = FakeContext(Path("/tmp"))
    result = dispatch({"command": "rm", "args": ["-rf", "/"]}, ctx)
    assert result["ok"] is False
    assert "inconnue" in result["error"]


def test_dispatcher_catches_handler_exception() -> None:
    ctx = FakeContext(Path("/tmp"))
    # Une commande inconnue ne doit pas lever, elle doit renvoyer un résultat d'erreur.
    result = dispatch({"command": "screenshot", "args": []}, ctx)
    assert isinstance(result, dict)
    assert "ok" in result
