"""Commande ``hashdump`` : lecture de la base de mots de passe du système.

Windows : ``C:\\Windows\\System32\\config\\SAM``. Linux : ``/etc/shadow``.
L'accès est souvent refusé par les permissions : le handler renvoie alors un
résultat d'erreur clair plutôt que de lever une exception.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from client.platform import get_password_db_path


def handle_hashdump(args: list[str], ctx) -> dict[str, Any]:
    """Lit la base de mots de passe du système et retourne son contenu."""
    path_str = get_password_db_path()
    if path_str is None:
        return {"ok": False, "output": "", "error": "base de mots de passe inconnue sur cet OS"}
    path = Path(path_str)
    try:
        if not path.exists():
            return {"ok": False, "output": "", "error": f"fichier introuvable: {path}"}
        content = path.read_text(errors="replace")
    except PermissionError:
        return {"ok": False, "output": "", "error": f"accès refusé (permissions) : {path}"}
    except OSError as exc:
        return {"ok": False, "output": "", "error": f"lecture impossible (permissions ?): {exc}"}
    if not content.strip():
        return {"ok": False, "output": "", "error": "fichier vide"}
    return {"ok": True, "output": content.rstrip(), "error": None}
