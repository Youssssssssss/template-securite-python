"""Console opérateur interactive du serveur.

La CLI permet de superviser les sessions clientes connectées. La logique de
commande (:meth:`InteractiveCLI.dispatch`) est volontairement séparée de la
boucle d'entrées/sorties (:meth:`InteractiveCLI.run`) afin d'être testable sans
clavier ni affichage.

Invite : ``rat >`` à la racine, ``rat (S-1) >`` lorsqu'on interagit avec une
session. Commandes locales : ``help``, ``sessions``, ``interact <id>``, ``back``,
``info``, ``quit``/``exit``. En mode interaction, les autres commandes
autorisées par le protocole (``shell``, ``screenshot``, …) sont envoyées à
l'agent, qui les exécute et renvoie le résultat.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from server.server import ALLOWED_COMMANDS
from server.session import SessionManager
from shared.files import DEFAULT_CHUNK_SIZE, MAX_FILE_SIZE, build_offer, read_chunks
from shared.messages import Message, MessageType, make_request

# Commandes non locales : envoyées à l'agent en mode interaction.
AGENT_COMMANDS = [command for command in ALLOWED_COMMANDS if command not in ("help", "info")]

_HELP = (
    "Commandes locales :\n"
    "  help            affiche cette aide\n"
    "  sessions        liste les sessions actives\n"
    "  interact <id>   entre dans le contexte d'une session\n"
    "  back            quitte le contexte de session courant\n"
    "  info            informations sur le serveur ou la session courante\n"
    "  quit | exit     arrête la console\n"
    "Commandes envoyées à l'agent (en mode interaction) :\n"
    "  " + "  ".join(AGENT_COMMANDS)
)


@dataclass
class CommandResult:
    """Résultat d'une commande : texte à afficher et demande de sortie."""

    output: str
    should_exit: bool = False


class InteractiveCLI:
    """Interpréteur de commandes de supervision du serveur."""

    def __init__(self, server, *, result_timeout: float = 60.0) -> None:
        """``result_timeout`` : délai maximal (s) attendu pour un résultat d'agent."""
        self.server = server
        self.sessions: SessionManager = server.sessions
        self.current: str | None = None  # session en cours d'interaction
        self.result_timeout = result_timeout
        self.log = server.log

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
        if cmd == "upload":
            return self._upload_to_agent(args)
        if cmd in AGENT_COMMANDS:
            return self._send_to_agent(cmd, args)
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

    def _send_to_agent(self, cmd: str, args: list[str]) -> CommandResult:
        """Envoie une commande à l'agent et attend son résultat."""
        if self.current is None:
            return CommandResult("aucune session en interaction — tapez 'interact <id>'")
        session = self.sessions.get(self.current)
        if session is None:
            self.current = None
            return CommandResult("session inconnue")
        request = self.server.send_command_to_session(self.current, cmd, {"args": args})
        if request is None:
            return CommandResult("envoi à l'agent impossible (session fermée ou socket indisponible)")
        self.log.info("commande %r envoyée à l'agent %s", cmd, self.current)
        result = session.get_result(timeout=self.result_timeout)
        if result is None:
            return CommandResult(f"timeout après {self.result_timeout}s en attendant le résultat de l'agent")
        return self._format_agent_result(result)

    def _upload_to_agent(self, args: list[str]) -> CommandResult:
        """Envoie un fichier local (serveur) à l'agent via le protocole FILE_*.

        Le transfert est effectué directement par la console (via la socket de
        la session) : l'offre, les chunks et la fin sont envoyés un à un, chaque
        acquittement de l'agent étant consommé dans sa file de résultats.
        """
        if self.current is None:
            return CommandResult("aucune session en interaction — tapez 'interact <id>'")
        if not args:
            return CommandResult("usage: upload <fichier_local>")
        path = Path(args[0])
        if not path.is_file():
            return CommandResult(f"fichier introuvable: {path}")
        size = path.stat().st_size
        if size > MAX_FILE_SIZE:
            return CommandResult(f"fichier trop gros: {size} octets > {MAX_FILE_SIZE}")
        if not self.server.start_file_upload(self.current):
            return CommandResult("session inconnue")
        session = self.sessions.get(self.current)
        if session is None:
            return CommandResult("session inconnue")
        try:
            offer = build_offer(path, name=path.name, chunk_size=DEFAULT_CHUNK_SIZE)
            if not session.write(make_request(MessageType.FILE_OFFER, offer)):
                return CommandResult("échec de l'envoi de l'offre de fichier")
            ack = session.get_result(timeout=self.result_timeout)
            if ack is None or ack.type is not MessageType.FILE_ACK:
                return CommandResult("acquittement inattendu de l'agent (offre de fichier)")
            for chunk_payload in read_chunks(path, chunk_size=DEFAULT_CHUNK_SIZE):
                if not session.write(make_request(MessageType.FILE_CHUNK, chunk_payload)):
                    return CommandResult("échec de l'envoi d'un chunk")
                ack = session.get_result(timeout=self.result_timeout)
                if ack is None or ack.type is not MessageType.FILE_ACK:
                    return CommandResult("acquittement inattendu de l'agent (chunk)")
            if not session.write(make_request(MessageType.FILE_DONE, {})):
                return CommandResult("échec de l'envoi de la fin de transfert")
            done = session.get_result(timeout=self.result_timeout)
            if done is None or done.type is not MessageType.FILE_DONE:
                return CommandResult("fin de transfert inattendue")
        except OSError:
            return CommandResult("erreur réseau pendant le transfert")
        finally:
            # Réinitialise le mode upload en cas d'échec à mi-transfert (sur succès,
            # le thread de connexion l'a déjà réinitialisé au FILE_DONE de l'agent).
            if session is not None and session.uploading:
                session.uploading = False
        self.log.info("upload de %s (%s octets) terminé", path.name, size)
        return CommandResult(f"fichier {path.name} envoyé à l'agent ({size} octets)")

    def _format_agent_result(self, result: Message) -> CommandResult:
        """Formate un RESULT reçu de l'agent en texte à afficher."""
        if result.type is MessageType.ERROR:
            error = result.error or {}
            return CommandResult(
                f"erreur de l'agent [{error.get('code')}] : {error.get('message', 'erreur inconnue')}"
            )
        payload = result.payload
        if not payload.get("ok"):
            return CommandResult(f"l'agent a échoué : {payload.get('error', 'erreur inconnue')}")
        output = str(payload.get("output", ""))
        if not output:
            return CommandResult("l'agent a terminé sans résultat")
        return CommandResult(output)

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
