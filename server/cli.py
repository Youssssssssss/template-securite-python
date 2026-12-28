"""Console opérateur interactive du serveur.

La CLI permet de superviser les sessions clientes connectées. La logique de
commande (:meth:`InteractiveCLI.dispatch`) est volontairement séparée de la
boucle d'entrées/sorties (:meth:`InteractiveCLI.run`) afin d'être testable sans
clavier ni affichage.

Invite : ``rat >`` à la racine, ``rat (S-1) >`` lorsqu'on interagit avec une
session. Commandes : ``help``, ``sessions``, ``interact <id>``, ``back``,
``info``, ``quit``/``exit``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from server.session import SessionManager

_HELP = (
    "Commandes disponibles :\n"
    "  help            affiche cette aide\n"
    "  sessions        liste les sessions actives\n"
    "  interact <id>   entre dans le contexte d'une session\n"
    "  back            quitte le contexte de session courant\n"
    "  info            informations sur le serveur ou la session courante\n"
    "  quit | exit     arrête la console"
)


@dataclass
class CommandResult:
    """Résultat d'une commande : texte à afficher et demande de sortie."""

    output: str
    should_exit: bool = False


class InteractiveCLI:
    """Interpréteur de commandes de supervision du serveur."""

    def __init__(self, server) -> None:
        self.server = server
        self.sessions: SessionManager = server.sessions
        self.current: str | None = None  # session en cours d'interaction

    @property
    def prompt(self) -> str:
        """Invite affichée à l'opérateur (dépend du contexte courant)."""
        return f"rat ({self.current}) > " if self.current else "rat > "

    def dispatch(self, line: str) -> CommandResult:
        """Interprète une ligne de commande et retourne son résultat (sans I/O)."""
        parts = line.strip().split()
        if not parts:
            return CommandResult("")
        cmd, args = parts[0].lower(), parts[1:]

        if cmd == "help":
            return CommandResult(_HELP)
        if cmd == "sessions":
            return CommandResult(self._list_sessions())
        if cmd == "interact":
            return self._interact(args)
        if cmd == "back":
            return self._back()
        if cmd == "info":
            return CommandResult(self._info())
        if cmd in ("quit", "exit"):
            return CommandResult("au revoir", should_exit=True)
        return CommandResult(f"commande inconnue : {cmd!r} (tapez 'help')")

    # ----- implémentations des commandes ----- #

    def _list_sessions(self) -> str:
        sessions = self.sessions.list()
        if not sessions:
            return "aucune session active"
        lines = [f"{len(sessions)} session(s) active(s) :"]
        for s in sessions:
            auth = "auth" if s.authenticated else "anon"
            client = s.client_id or "?"
            lines.append(f"  {s.session_id:<6} {s.peer:<21} client={client:<12} [{auth}]")
        return "\n".join(lines)

    def _interact(self, args: list[str]) -> CommandResult:
        if not args:
            return CommandResult("usage : interact <id>")
        session_id = args[0]
        if session_id not in self.sessions:
            return CommandResult(f"session inconnue : {session_id}")
        self.current = session_id
        return CommandResult(f"interaction avec {session_id} (tapez 'back' pour revenir)")

    def _back(self) -> CommandResult:
        if self.current is None:
            return CommandResult("aucune session active")
        previous, self.current = self.current, None
        return CommandResult(f"retour (quitte {previous})")

    def _info(self) -> str:
        if self.current is not None:
            session = self.sessions.get(self.current)
            if session is None:
                self.current = None
                return "la session courante a été fermée"
            return (
                f"session {session.session_id}\n"
                f"  pair          : {session.peer}\n"
                f"  client_id     : {session.client_id or '?'}\n"
                f"  authentifiée  : {session.authenticated}\n"
                f"  créée le      : {session.created_at}\n"
                f"  dernière act. : {session.last_activity}"
            )
        address = getattr(self.server, "address", None)
        where = f"{address[0]}:{address[1]}" if address else "non démarré"
        return f"serveur : {where}\nsessions actives : {len(self.sessions)}"

    # ----- boucle interactive ----- #

    def run(
        self,
        *,
        input_fn: Callable[[str], str] = input,
        output_fn: Callable[[str], None] = print,
    ) -> None:
        """Boucle de lecture/exécution (fonctions d'I/O injectables pour les tests)."""
        output_fn("Console serveur RAT — 'help' pour l'aide, 'quit' pour quitter.")
        while True:
            try:
                line = input_fn(self.prompt)
            except (EOFError, KeyboardInterrupt):
                output_fn("\narrêt de la console.")
                break
            result = self.dispatch(line)
            if result.output:
                output_fn(result.output)
            if result.should_exit:
                break
