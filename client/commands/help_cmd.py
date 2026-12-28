"""Commande ``help`` : liste les commandes disponibles côté agent."""

from __future__ import annotations

from typing import Any

from client.commands import COMMANDS


def handle_help(args: list[str], ctx) -> dict[str, Any]:
    """Retourne la liste des commandes disponibles côté agent."""
    output = "\n".join(f"  {command}" for command in COMMANDS)
    return {
        "ok": True,
        "output": f"Commandes disponibles côté agent :\n{output}",
        "error": None,
    }
