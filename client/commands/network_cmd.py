"""Commande ``ipconfig`` : configuration réseau de la machine."""

from __future__ import annotations

from typing import Any

from client.platform import get_ip_config


def handle_ipconfig(args: list[str], ctx) -> dict[str, Any]:
    """Retourne la configuration réseau (``ipconfig`` sur Windows, ``ip addr`` sur Linux)."""
    output = get_ip_config()
    return {
        "ok": True,
        "output": output.strip() or "(pas de configuration réseau disponible)",
        "error": None,
    }
