"""Gestion des sessions clientes côté serveur.

Le serveur accepte plusieurs clients simultanément (un thread par connexion).
Chaque connexion authentifiée donne lieu à une :class:`Session` suivie par un
:class:`SessionManager` partagé entre les threads, donc protégé par un verrou.

Les identifiants de session ("S-1", "S-2"…) sont attribués par un compteur
monotone : un identifiant libéré n'est jamais réutilisé, ce qui simplifie la
corrélation des journaux et l'audit du plan de contrôle.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def _utc_now_iso() -> str:
    """Horodatage UTC au format ISO (identique à shared.messages)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Session:
    """État d'une connexion cliente suivie par le serveur."""

    session_id: str
    address: tuple[str, int]
    client_id: str | None = None
    created_at: str = field(default_factory=_utc_now_iso)
    last_activity: str = field(default_factory=_utc_now_iso)
    authenticated: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)
    # Réception de fichier en cours (shared.files.IncomingFile) ; None hors transfert.
    incoming_file: Any = None

    @property
    def peer(self) -> str:
        """Adresse du pair sous la forme ``"ip:port"``."""
        host, port = self.address
        return f"{host}:{port}"

    def touch(self) -> None:
        """Met à jour l'horodatage de dernière activité."""
        self.last_activity = _utc_now_iso()


class SessionManager:
    """Registre thread-safe des sessions actives.

    Toutes les méthodes publiques prennent le verrou interne : le gestionnaire
    peut être partagé sans risque entre le thread d'``accept`` et les threads de
    traitement par connexion.
    """

    def __init__(self, *, id_prefix: str = "S-") -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, Session] = {}
        self._counter = 0
        self._id_prefix = id_prefix

    def create(
        self,
        address: tuple[str, int],
        *,
        client_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        max_sessions: int = 0,
    ) -> Session | None:
        """Crée et enregistre une nouvelle session avec un identifiant unique.

        Si ``max_sessions`` est strictement positif et que le plafond est déjà
        atteint, aucune session n'est créée et ``None`` est renvoyé. Le contrôle
        du plafond et la création ont lieu sous le même verrou : la limite est
        donc exacte même quand plusieurs connexions arrivent simultanément
        (aucun dépassement par course critique).
        """
        with self._lock:
            if max_sessions > 0 and len(self._sessions) >= max_sessions:
                return None
            self._counter += 1
            session_id = f"{self._id_prefix}{self._counter}"
            session = Session(
                session_id=session_id,
                address=address,
                client_id=client_id,
                metadata=dict(metadata or {}),
            )
            self._sessions[session_id] = session
            return session

    def get(self, session_id: str) -> Session | None:
        """Retourne la session correspondante, ou ``None`` si inconnue."""
        with self._lock:
            return self._sessions.get(session_id)

    def remove(self, session_id: str) -> Session | None:
        """Retire une session du registre et la retourne (``None`` si absente)."""
        with self._lock:
            return self._sessions.pop(session_id, None)

    def list(self) -> list[Session]:
        """Retourne la liste (instantanée) des sessions actives."""
        with self._lock:
            return list(self._sessions.values())

    def __len__(self) -> int:
        with self._lock:
            return len(self._sessions)

    def __contains__(self, session_id: object) -> bool:
        with self._lock:
            return session_id in self._sessions
