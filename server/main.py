"""Point d'entrée du serveur RAT : démarre le serveur TCP/TLS et la console.

Lancé via ``poetry run rat-server``. La configuration provient de
l'environnement / ``.env`` (voir :class:`shared.configuration.Config`).
"""

from __future__ import annotations

import ssl

from server.cli import InteractiveCLI
from server.server import TLSServer
from shared.configuration import Config
from shared.logging_setup import setup_logging


def main() -> None:
    """Construit la configuration, démarre le serveur puis lance la console."""
    log = setup_logging("server")
    config = Config.from_env()
    server = TLSServer(config, logger=log)
    try:
        server.start()
    except (OSError, ssl.SSLError) as exc:
        log.error("démarrage impossible (certificats TLS ou port) : %s", exc)
        raise
    try:
        InteractiveCLI(server).run()
    finally:
        server.stop()


if __name__ == "__main__":
    main()
