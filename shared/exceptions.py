"""Exceptions du protocole RAT (partagées client/serveur).

Chaque exception porte un attribut ``code`` correspondant à un code d'erreur
documenté du protocole (voir docs/protocol.md).
"""

from __future__ import annotations


class ProtocolError(Exception):
    """Erreur de base du protocole."""

    code: str = "ERR_INTERNAL"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code


class FrameTooLargeError(ProtocolError):
    """Trame dont la taille dépasse la limite autorisée."""

    code = "ERR_FRAME_TOO_LARGE"


class IncompleteFrameError(ProtocolError):
    """Le flux s'est fermé avant la réception complète d'une trame."""

    code = "ERR_TIMEOUT"


class InvalidMessageError(ProtocolError):
    """Message JSON invalide ou malformé."""

    code = "ERR_INVALID_JSON"


class MissingFieldError(InvalidMessageError):
    """Un champ obligatoire est absent du message."""

    code = "ERR_MISSING_FIELD"


class UnknownMessageTypeError(InvalidMessageError):
    """Type de message inconnu."""

    code = "ERR_UNKNOWN_TYPE"


class UnsupportedVersionError(ProtocolError):
    """Version de protocole non supportée."""

    code = "ERR_UNSUPPORTED_VERSION"


class AuthenticationError(ProtocolError):
    """Échec de l'authentification d'un client."""

    code = "ERR_AUTH_FAILED"
