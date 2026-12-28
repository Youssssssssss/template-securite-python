"""Commande ``search`` : recherche d'un motif dans les fichiers d'un répertoire."""

from __future__ import annotations

from typing import Any

from client.platform import is_windows


def handle_search(args: list[str], ctx) -> dict[str, Any]:
    """Recherche un motif dans les fichiers de ``chemin`` (défaut : ``.``).

    Windows : ``findstr``. Linux : ``grep -r -l`` (limité à 50 résultats).
    """
    if not args:
        return {"ok": False, "output": "", "error": "usage: search <motif> [chemin]"}
    pattern = args[0]
    path = args[1] if len(args) > 1 else "."
    if is_windows():
        command = f'findstr /S /I "{pattern}" "{path}\\*"'
    else:
        command = f'grep -r -l -- "{pattern}" "{path}" 2>/dev/null | head -n 50'
    stdout, stderr, _code = ctx.shell_state.execute(command)
    output = (stdout or stderr).strip()
    return {"ok": True, "output": output or "(aucun résultat)", "error": None}
