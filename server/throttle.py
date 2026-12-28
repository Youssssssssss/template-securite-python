"""Protection anti-brute-force de l'authentification (verrouillage par source).

Après un nombre configurable d'échecs d'authentification pour une même IP
source, celle-ci est verrouillée pendant une durée donnée : les tentatives
suivantes sont rejetées **sans** vérifier la clé, ce qui ralentit fortement une
attaque en ligne sur la clé pré-partagée. L'état est partagé entre les threads de
connexion, donc protégé par un verrou.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable


class LoginThrottle:
    """Compteur d'échecs d'authentification et verrouillage temporaire par clé."""

    def __init__(
        self,
        *,
        max_attempts: int = 5,
        lockout_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_attempts = max_attempts
        self.lockout_seconds = lockout_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._failures: dict[str, int] = {}
        self._locked_until: dict[str, float] = {}

    @property
    def enabled(self) -> bool:
        """Le verrouillage n'est actif que si ``max_attempts`` est positif."""
        return self.max_attempts > 0

    def is_locked(self, key: str) -> bool:
        """Indique si ``key`` est actuellement verrouillée (nettoie si expiré)."""
        if not self.enabled:
            return False
        with self._lock:
            until = self._locked_until.get(key)
            if until is None:
                return False
            if self._clock() >= until:
                self._locked_until.pop(key, None)
                self._failures.pop(key, None)
                return False
            return True

    def record_failure(self, key: str) -> bool:
        """Enregistre un échec ; retourne ``True`` si le verrouillage vient de s'activer."""
        if not self.enabled:
            return False
        with self._lock:
            count = self._failures.get(key, 0) + 1
            self._failures[key] = count
            if count >= self.max_attempts:
                self._locked_until[key] = self._clock() + self.lockout_seconds
                return True
            return False

    def reset(self, key: str) -> None:
        """Réinitialise le compteur d'échecs (après une authentification réussie)."""
        with self._lock:
            self._failures.pop(key, None)
            self._locked_until.pop(key, None)

    def retry_after(self, key: str) -> float:
        """Secondes restantes avant déverrouillage (``0`` si non verrouillée)."""
        with self._lock:
            until = self._locked_until.get(key)
            if until is None:
                return 0.0
            return max(0.0, until - self._clock())
