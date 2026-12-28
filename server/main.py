"""Point d'entrée du serveur RAT : démarre le serveur TCP/TLS et la console.

Lancé via ``poetry run rat-server``. La configuration provient de
l'environnement / ``.env`` (voir :class:`shared.configuration.Config`).

Deux modes d'exécution :
  * **interactif** (stdin est un terminal) : la console opérateur
    (:class:`server.cli.InteractiveCLI`) est lancée ; ``Ctrl-C`` ou ``quit``
    arrêtent proprement le serveur ;
  * **headless** (stdin non interactif, p. ex. service en arrière-plan) : aucune
    console, le serveur reste en service jusqu'à un signal d'arrêt
    (``SIGINT`` / ``Ctrl-C``, ou ``SIGTERM`` là où il existe).
"""

from __future__ import annotations

import signal
import ssl
import sys
import threading

from server.cli import InteractiveCLI
from server.server import TLSServer
from shared.configuration import Config
from shared.logging_setup import setup_logging


def _stdin_is_interactive() -> bool:
    """Vrai si stdin est un terminal (une console opérateur a alors du sens)."""
    try:
        return sys.stdin is not None and sys.stdin.isatty()
    except (ValueError, OSError):
        return False


def _serve_headless(server: TLSServer, log) -> None:
    """Garde le serveur en service jusqu'à un signal d'arrêt (sans console).

    Quand stdin n'est pas un terminal, on n'ouvre pas de console : ``input()``
    y renverrait EOF et le serveur s'arrêterait aussitôt. On attend donc
    ``SIGINT`` (Ctrl-C) — et ``SIGTERM`` là où il est géré — pour un arrêt
    propre.
    """
    stop = threading.Event()

    def _on_signal(signum, _frame) -> None:
        log.info("signal %s reçu : arrêt du serveur", signum)
        stop.set()

    signal.signal(signal.SIGINT, _on_signal)
    try:
        signal.signal(signal.SIGTERM, _on_signal)
    except (AttributeError, ValueError, OSError):
        pass  # SIGTERM pas toujours disponible selon la plateforme / le contexte

    log.info("serveur en service (stdin non interactif) — Ctrl-C pour arrêter")
    stop.wait()


def main() -> None:
    """Construit la configuration, démarre le serveur puis sert jusqu'à l'arrêt."""
    log = setup_logging("server")
    config = Config.from_env()
    server = TLSServer(config, logger=log)
    try:
        server.start()
    except (OSError, ssl.SSLError) as exc:
        log.error("démarrage impossible (certificats TLS ou port) : %s", exc)
        raise
    try:
        if _stdin_is_interactive():
            InteractiveCLI(server).run()
        else:
            _serve_headless(server, log)
    except KeyboardInterrupt:
        # Filet de sécurité : Ctrl-C survenu hors de la boucle d'entrée console.
        log.info("arrêt demandé (Ctrl-C)")
    finally:
        server.stop()


if __name__ == "__main__":
    main()
