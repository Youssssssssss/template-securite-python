"""Commande ``shell`` : exécution de commande dans le shell persistant.

Le shell est one-shot (chaque commande est un ``subprocess.run``) mais conserve
son état : ``cd`` met à jour le cwd, et les variables d'environnement sont
réutilisées d'une commande à l'autre (voir :class:`client.context.ShellState`).
"""

from __future__ import annotations

from typing import Any


def handle_shell(args: list[str], ctx) -> dict[str, Any]:
    """Exécute une commande dans le shell persistant et retourne sa sortie."""
    if not args:
        return {"ok": False, "output": "", "error": "usage: shell <commande>"}
    command = " ".join(args)
    stdout, stderr, code = ctx.shell_state.execute(command)
    output = stdout
    if stderr:
        output = f"{stdout}\n{stderr}" if stdout else stderr
    if code != 0:
        output = f"{output}\n[exit code {code}]" if output else f"[exit code {code}]"
    return {"ok": True, "output": output.strip() or "(aucune sortie)", "error": None}
