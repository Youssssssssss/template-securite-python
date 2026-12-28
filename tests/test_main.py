"""Tests du point d'entrée serveur (server.main) : arrêt propre.

On ne manipule ni socket ni vrai signal : les dépendances (``Config``,
``TLSServer``, console) sont remplacées pour vérifier uniquement la logique
d'orchestration — le serveur est toujours arrêté, y compris sur ``Ctrl-C``.
"""

from __future__ import annotations

import server.main as main_module
from shared.configuration import Config


class _FakeServer:
    """Serveur factice qui note les appels start/stop."""

    def __init__(self) -> None:
        self.started = False
        self.stopped = False

    def start(self) -> tuple[str, int]:
        self.started = True
        return ("127.0.0.1", 0)

    def stop(self) -> None:
        self.stopped = True


def _patch_common(monkeypatch, fake: _FakeServer) -> None:
    monkeypatch.setattr(main_module.Config, "from_env", classmethod(lambda cls: Config(tls_enabled=False)))
    monkeypatch.setattr(main_module, "TLSServer", lambda *a, **k: fake)


def test_main_stops_server_on_keyboard_interrupt(monkeypatch) -> None:
    fake = _FakeServer()
    _patch_common(monkeypatch, fake)
    monkeypatch.setattr(main_module, "_stdin_is_interactive", lambda: True)

    class _Console:
        def __init__(self, server) -> None:
            self.server = server

        def run(self) -> None:
            raise KeyboardInterrupt  # simule un Ctrl-C au prompt

    monkeypatch.setattr(main_module, "InteractiveCLI", _Console)

    main_module.main()  # ne doit pas propager l'interruption

    assert fake.started is True
    assert fake.stopped is True


def test_main_headless_stops_server(monkeypatch) -> None:
    fake = _FakeServer()
    _patch_common(monkeypatch, fake)
    monkeypatch.setattr(main_module, "_stdin_is_interactive", lambda: False)
    # On ne veut pas bloquer sur l'attente de signal : retour immédiat.
    monkeypatch.setattr(main_module, "_serve_headless", lambda server, log: None)

    main_module.main()

    assert fake.started is True
    assert fake.stopped is True
