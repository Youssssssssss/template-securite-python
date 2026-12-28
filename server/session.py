"""Gestion des sessions clientes côté serveur.

Le serveur accepte plusieurs clients simultanément (un thread par connexion).
Chaque connexion authentifiée donne lieu à une :class:`Session` suivie par un
:class:`SessionManager` partagé entre les threads, donc protégé par un verrou.

Les identifiants de session ("S-1", "S-2"…) sont attribués par un compteur
monotone : un identifiant libéré n'est jamais réutilisé, ce qui simplifie la
corrélation des journaux et l'audit du plan de contrôle.
"""

from __future__ import annotations

import queue
import socket
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from shared.messages import Message
from shared.protocol import MAX_FRAME_SIZE, send_frame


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

    # --- supervision (administration à distance) --- #
    commands_executed: int = 0
    bytes_received: int = 0
    bytes_sent: int = 0
    # Dernière activité en horloge monotone (distincte de last_activity ISO, qui
    # reste lisible pour l'audit) : base du calcul de santé et de l'anti-DoS.
    last_seen: float = field(default_factory=time.monotonic, compare=False)
    # Fenêtre glissante des instants des requêtes récentes (anti-DoS par débit).
    _request_times: list[float] = field(default_factory=list, repr=False, compare=False)
    # Verrou des compteurs ci-dessus : la console opérateur les lit pendant que
    # le thread de la connexion les met à jour.
    _lock: Any = field(default_factory=threading.Lock, repr=False, compare=False)
    # Verrou d'écriture sur la socket : le thread de la connexion (acquittements,
    # réponses) et la console opérateur (commandes, envois de fichiers) partagent la
    # même socket ; le verrou serialise les ``sendall`` pour éviter que les trames
    # ne s'entremêlent sur le flux.
    _write_lock: Any = field(default_factory=threading.Lock, repr=False, compare=False)
    # Socket de la connexion vers l'agent : le serveur l'utilise pour lui
    # envoyer des commandes (``write``). None tant qu'elle n'a pas été établie.
    socket: socket.socket | None = None
    # File des résultats : le thread de la connexion y dépose les RESULT reçus
    # de l'agent ; la console opérateur les consomme via ``get_result``.
    result_queue: queue.Queue[Message] = field(default_factory=queue.Queue, repr=False, compare=False)
    # Mode upload : True pendant un transfert fichier serveur -> agent. Pendant
    # ce mode, les messages FILE_* reçus de l'agent sont traités comme des
    # acquittements (voir TLSServer._handle_upload_ack) au lieu d'être reçus.
    uploading: bool = False

    @property
    def peer(self) -> str:
        """Adresse du pair sous la forme ``"ip:port"``."""
        host, port = self.address
        return f"{host}:{port}"

    def touch(self) -> None:
        """Met à jour l'horodatage de dernière activité."""
        self.last_activity = _utc_now_iso()

    def write(self, message: Message, *, max_size: int = MAX_FRAME_SIZE) -> bool:
        """Envoie une trame sur la socket de la session.

        Retourne ``True`` si l'envoi a réussi, ``False`` si la socket est
        indisponible ou si une erreur réseau a survenu (jamais d'exception).
        """
        if self.socket is None:
            return False
        with self._write_lock:
            try:
                send_frame(self.socket, message.to_json_bytes(), max_size=max_size)
            except OSError:
                return False
        return True

    def get_result(self, *, timeout: float = 60.0) -> Message | None:
        """Attend un RESULT reçu de l'agent dans la file (timeout en secondes).

        Retourne le message ``RESULT`` ou ``None`` si le timeout est atteint
        avant que l'agent ne réponde.
        """
        try:
            return self.result_queue.get(timeout=timeout)
        except queue.Empty:
            return None

    def record_activity(
        self,
        *,
        now: float,
        received: int = 0,
        sent: int = 0,
        is_command: bool = False,
    ) -> None:
        """Comptabilise une activité réseau pour la supervision.

        ``now`` est une horloge monotone (``time.monotonic()``), injectable pour
        les tests. Met à jour les compteurs d'octets, l'instant de dernière
        activité et la fenêtre glissante servant à l'anti-DoS ; incrémente le
        compteur de commandes si ``is_command`` est vrai.
        """
        with self._lock:
            self.last_seen = now
            self.bytes_received += received
            self.bytes_sent += sent
            if is_command:
                self.commands_executed += 1
            self._request_times.append(now)
            cutoff = now - 60.0
            # Purge paresseuse : on ne garde que la dernière minute.
            self._request_times = [t for t in self._request_times if t >= cutoff]

    def request_rate(self, *, now: float, window: float = 60.0) -> int:
        """Nombre de requêtes reçues dans les ``window`` dernières secondes."""
        with self._lock:
            cutoff = now - window
            return sum(1 for t in self._request_times if t >= cutoff)

    def idle_seconds(self, *, now: float) -> float:
        """Durée écoulée (secondes) depuis la dernière activité."""
        return max(0.0, now - self.last_seen)

    def health(
        self,
        *,
        now: float,
        inactive_after: float = 300.0,
        dead_after: float = 600.0,
    ) -> str:
        """État de santé déduit de l'inactivité : ``healthy``/``inactive``/``dead``.

        Le seuil ``dead`` est testé avant ``inactive`` (sans quoi ``dead`` serait
        inatteignable), et ``dead_after`` est ramené à ``inactive_after`` s'il lui
        est inférieur, pour garantir un classement cohérent.
        """
        dead_after = max(dead_after, inactive_after)
        idle = self.idle_seconds(now=now)
        if idle >= dead_after:
            return "dead"
        if idle >= inactive_after:
            return "inactive"
        return "healthy"

    def is_flooding(self, *, now: float, max_requests: int, window: float = 60.0) -> bool:
        """Indique si le débit dépasse ``max_requests`` sur ``window`` secondes.

        ``max_requests <= 0`` désactive la limite (retourne toujours ``False``).
        """
        if max_requests <= 0:
            return False
        return self.request_rate(now=now, window=window) > max_requests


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
        socket: socket.socket | None = None,
    ) -> Session | None:
        """Crée et enregistre une nouvelle session avec un identifiant unique.

        Si ``max_sessions`` est strictement positif et que le plafond est déjà
        atteint, aucune session n'est créée et ``None`` est renvoyé. Le contrôle
        du plafond et la création ont lieu sous le même verrou : la limite est
        donc exacte même quand plusieurs connexions arrivent simultanément
        (aucun dépassement par course critique).

        ``socket`` est la socket de la connexion cliente : elle permet au serveur
        d'envoyer des commandes à l'agent pendant la session.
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
                socket=socket,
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
