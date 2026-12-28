"""Abstractions OS (Windows / Linux) pour les commandes système.

Fournit des utilitaires cross-platform : exécution de commandes,
récupération d'infos réseau, chemins de fichiers sensibles, etc.
"""

from __future__ import annotations

import os
import platform
import subprocess
from typing import Optional, Tuple

from shared.logging_setup import setup_logging

log = setup_logging("rat.client.platform")


def is_windows() -> bool:
    """Retourne True si on est sous Windows."""
    return platform.system() == "Windows"


def is_linux() -> bool:
    """Retourne True si on est sous Linux."""
    return platform.system() == "Linux"


def run_command(
    cmd: str, cwd: Optional[str] = None, env: Optional[dict] = None, timeout: int = 30
) -> Tuple[str, str, int]:
    """
    Exécute une commande shell et retourne (stdout, stderr, returncode).

    Windows : cmd /c <cmd>
    Linux   : bash -c <cmd>
    """
    if is_windows():
        full_cmd = f"cmd /c {cmd}"
    else:
        full_cmd = f"bash -c '{cmd}'"

    try:
        proc = subprocess.run(
            full_cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=cwd,
            env=env,
        )
        return proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired:
        log.warning("Commande timeout (%ds): %s", timeout, cmd)
        return "", "ERROR: timeout", 124
    except Exception as e:
        log.error("Erreur exécution commande: %s", e)
        return "", f"ERROR: {e}", 1


def get_ip_config() -> str:
    """Récupère la configuration réseau de la machine."""
    if is_windows():
        out, _, _ = run_command("ipconfig")
    else:
        out, _, _ = run_command("ip addr")
    log.info("ipconfig récupéré (%d chars)", len(out))
    return out


def get_os_info() -> dict:
    """Retourne des infos système de base."""
    return {
        "os": platform.platform(),
        "hostname": platform.node(),
        "arch": platform.machine(),
        "python": platform.python_version(),
    }


def get_password_db_path() -> Optional[str]:
    r"""
    Chemin de la base de mots de passe.
    Windows : C:\Windows\System32\config\SAM
    Linux   : /etc/shadow
    """
    if is_windows():
        return r"C:\Windows\System32\config\SAM"
    if is_linux():
        return "/etc/shadow"
    return None


def get_home_dir() -> str:
    """Renvoie le dossier utilisateur."""
    return os.path.expanduser("~")


def get_shell_command() -> str:
    """Commande shell de base selon l'OS."""
    if is_windows():
        return "cmd /c"
    return "bash -c"
