"""Configuration partagée (serveur/client), chargée depuis l'environnement / .env.

Aucune valeur sensible n'est codée en dur : la clé d'authentification de lab et
les chemins TLS proviennent de variables d'environnement (fichier .env local,
non commité).
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from dotenv import load_dotenv

from shared.protocol import MAX_FRAME_SIZE

load_dotenv()


def _get_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _get_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Config:
    """Paramètres réseau, TLS et limites de robustesse."""

    host: str = "127.0.0.1"
    port: int = 9000
    tls_enabled: bool = True
    tls_cert: str = "certs/server.pem"
    tls_key: str = "certs/server.key"
    tls_ca: str | None = None
    auth_key: str = ""  # clé pré-partagée de lab (fournie via .env)
    max_frame_size: int = MAX_FRAME_SIZE
    recv_timeout: float = 30.0
    idle_timeout: float = 300.0
    max_sessions: int = 0  # plafond de sessions concurrentes ; 0 = illimité
    upload_dir: str = "uploads"  # racine autorisée pour les fichiers reçus (anti-traversée)
    audit_enabled: bool = True  # journal d'audit de sécurité (logs/audit.log)
    auth_max_attempts: int = 5  # échecs d'auth avant verrouillage de l'IP (0 = désactivé)
    auth_lockout_seconds: int = 60  # durée du verrouillage anti-brute-force (s)

    @classmethod
    def from_env(cls) -> "Config":
        """Construit la configuration à partir des variables d'environnement."""
        return cls(
            host=os.getenv("RAT_HOST", "127.0.0.1"),
            port=_get_int("RAT_PORT", 9000),
            tls_enabled=_get_bool("RAT_TLS_ENABLED", True),
            tls_cert=os.getenv("RAT_TLS_CERT", "certs/server.pem"),
            tls_key=os.getenv("RAT_TLS_KEY", "certs/server.key"),
            tls_ca=os.getenv("RAT_TLS_CA") or None,
            auth_key=os.getenv("RAT_AUTH_KEY", ""),
            max_frame_size=_get_int("RAT_MAX_FRAME_SIZE", MAX_FRAME_SIZE),
            recv_timeout=float(_get_int("RAT_RECV_TIMEOUT", 30)),
            idle_timeout=float(_get_int("RAT_IDLE_TIMEOUT", 300)),
            max_sessions=_get_int("RAT_MAX_SESSIONS", 0),
            upload_dir=os.getenv("RAT_UPLOAD_DIR", "uploads"),
            audit_enabled=_get_bool("RAT_AUDIT_ENABLED", True),
            auth_max_attempts=_get_int("RAT_AUTH_MAX_ATTEMPTS", 5),
            auth_lockout_seconds=_get_int("RAT_AUTH_LOCKOUT_SECONDS", 60),
        )
