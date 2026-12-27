"""Configuration centralisée du logging (serveur et client).

On utilise exclusivement le module standard ``logging`` (jamais ``print`` pour la
journalisation). Chaque logger écrit sur la console et, en option, dans
``logs/<name>.log``, avec horodatage et niveaux INFO/WARNING/ERROR/DEBUG.
"""

from __future__ import annotations

import logging
from pathlib import Path

_LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
_LOG_DIR = Path("logs")


def setup_logging(name: str, *, level: int = logging.INFO, to_file: bool = True) -> logging.Logger:
    """Retourne un logger configuré (console + fichier optionnel)."""
    logger = logging.getLogger(name)
    logger.setLevel(level)
    if logger.handlers:  # évite d'ajouter des handlers en double
        return logger

    formatter = logging.Formatter(_LOG_FORMAT)

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)

    if to_file:
        _LOG_DIR.mkdir(exist_ok=True)
        file_handler = logging.FileHandler(_LOG_DIR / f"{name}.log", mode="a", encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    logger.propagate = False
    return logger
