"""Journal d'audit de sécurité du plan de contrôle.

Événements horodatés (connexions, authentifications, commandes, transferts,
fermetures) écrits dans un journal **dédié** (``logs/audit.log`` par défaut),
séparé du journal applicatif, pour la traçabilité et l'analyse post-incident.

Chaque enregistrement tient sur une seule ligne, au format ``clé=valeur`` :

    event=AUTH session=S-1 peer=127.0.0.1:5000 result=failure

Les valeurs textuelles issues du client (nom de commande, nom de fichier) sont
« nettoyées » (retours à la ligne retirés, longueur bornée, guillemets si besoin)
afin qu'un client malveillant ne puisse pas forger une fausse ligne de journal
(*log injection*). L'audit est réalisé dans la couche I/O du serveur : la fonction
de routage ``_route`` reste pure.
"""

from __future__ import annotations

import logging

from shared.logging_setup import setup_logging

_MAX_VALUE_LEN = 120


def _scrub(value: object) -> str:
    """Neutralise une valeur pour une ligne de journal (anti-injection)."""
    text = str(value)
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    if len(text) > _MAX_VALUE_LEN:
        text = text[: _MAX_VALUE_LEN - 3] + "..."
    if text == "" or " " in text:
        text = f'"{text}"'
    return text


def _format(event: str, fields: dict[str, object]) -> str:
    parts = [f"event={event}"]
    for key, value in fields.items():
        if value is None:
            continue
        parts.append(f"{key}={_scrub(value)}")
    return " ".join(parts)


class AuditLogger:
    """Émet des enregistrements d'audit structurés, sur une seule ligne."""

    def __init__(self, logger: logging.Logger | None = None, *, enabled: bool = True) -> None:
        self.enabled = enabled
        self._log = logger if logger is not None else setup_logging("audit")

    @classmethod
    def from_config(cls, config) -> "AuditLogger":
        """Construit le logger d'audit selon la configuration (activé/désactivé)."""
        if not getattr(config, "audit_enabled", True):
            return cls(logging.getLogger("audit.disabled"), enabled=False)
        return cls(setup_logging("audit"))

    def _emit(self, event: str, **fields: object) -> None:
        if not self.enabled:
            return
        self._log.info(_format(event, fields))

    # --- Événements de sécurité ------------------------------------------------

    def connection(self, peer: str, session_id: str) -> None:
        """Une connexion a été acceptée et une session ouverte."""
        self._emit("CONNECT", session=session_id, peer=peer)

    def connection_refused(self, peer: str, reason: str) -> None:
        """Une connexion a été refusée (par ex. plafond de sessions atteint)."""
        self._emit("CONNECT_REFUSED", peer=peer, reason=reason)

    def tls_failure(self, peer: str) -> None:
        """Le handshake TLS a échoué."""
        self._emit("TLS_FAILURE", peer=peer)

    def auth(self, session, *, success: bool) -> None:
        """Résultat d'une tentative d'authentification."""
        self._emit(
            "AUTH",
            session=session.session_id,
            peer=session.peer,
            result="success" if success else "failure",
        )

    def auth_lockout(self, session, *, retry_after: int) -> None:
        """Le pair vient d'être verrouillé après trop d'échecs d'authentification."""
        self._emit("AUTH_LOCKOUT", session=session.session_id, peer=session.peer, retry_after=retry_after)

    def auth_locked(self, session, *, retry_after: int) -> None:
        """Tentative d'authentification refusée car le pair est verrouillé."""
        self._emit("AUTH_LOCKED", session=session.session_id, peer=session.peer, retry_after=retry_after)

    def command(self, session, command: str, *, allowed: bool) -> None:
        """Une commande du plan de contrôle a été reçue."""
        self._emit(
            "COMMAND",
            session=session.session_id,
            peer=session.peer,
            command=command,
            result="allowed" if allowed else "denied",
        )

    def file_received(self, session, name: str, size: int) -> None:
        """Un fichier a été reçu et stocké."""
        self._emit("FILE_RECEIVED", session=session.session_id, peer=session.peer, name=name, size=size)

    def session_closed(self, session, *, reason: str = "normal") -> None:
        """Une session a été fermée."""
        self._emit("DISCONNECT", session=session.session_id, peer=session.peer, reason=reason)
