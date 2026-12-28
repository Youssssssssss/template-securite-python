"""Contexte d'exécution des commandes côté agent.

Définit :class:`ClientContext` (point d'accès aux ressources réseau et disque
du client) et :class:`ShellState` (état persistant du shell, notamment le
chemin de travail courant).
"""

from __future__ import annotations

import logging
import os
import socket
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from shared.configuration import Config
from shared.messages import Message
from shared.protocol import recv_frame, send_frame


@dataclass
class ShellState:
    """État du shell persistant côté agent (cwd partagé entre commandes)."""

    cwd: str = field(default_factory=os.getcwd)

    def execute(self, command: str) -> tuple[str, str, int]:
        """Exécute ``command`` dans le cwd courant.

        ``cd <chemin>`` met à jour le cwd sans s'exécuter. Retourne
        ``(stdout, stderr, returncode)``.
        """
        parts = command.split()
        if parts and parts[0] == "cd":
            self.cwd = " ".join(parts[1:]) if len(parts) > 1 else os.path.expanduser("~")
            return "", "", 0
        try:
            proc = subprocess.run(
                command,
                shell=True,
                capture_output=True,
                text=True,
                timeout=30,
                cwd=self.cwd,
            )
            return proc.stdout, proc.stderr, proc.returncode
        except subprocess.TimeoutExpired:
            return "", "ERROR: timeout", 124
        except Exception as exc:
            return "", f"ERROR: {exc}", 1


@dataclass
class ClientContext:
    """Contexte fourni aux handlers de commandes (réseau + disque)."""

    conn: socket.socket
    session_id: str | None
    client_id: str
    config: Config
    log: logging.Logger
    output_dir: Path
    shell_state: ShellState

    def send(self, msg: Message) -> None:
        """Envoie une trame sur la socket de la session."""
        send_frame(self.conn, msg.to_json_bytes(), max_size=self.config.max_frame_size)

    def recv(self) -> Message:
        """Reçoit une trame et retourne le message désérialisé."""
        raw = recv_frame(self.conn, max_size=self.config.max_frame_size)
        return Message.from_json_bytes(raw)
