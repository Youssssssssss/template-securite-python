"""Serveur TCP/TLS multi-sessions et routage du plan de contrôle.

Le serveur :
  * établit un contexte TLS (module standard ``ssl``, TLS 1.2+ — aucune crypto
    maison),
  * accepte les connexions et traite chaque client dans son propre thread,
  * route les messages via :func:`_route`, une fonction **pure** (pas d'I/O
    réseau) donc facilement testable.

Conformément au périmètre du lab, le serveur ne exécute jamais de commande
système : les commandes locales du plan de contrôle (``help``/``info``) sont
traitées directement, les commandes d'agent (``shell``, ``screenshot``, …) sont
relayées vers le client, qui les exécute localement et renvoie le résultat
(``RESULT``) au serveur.
"""

from __future__ import annotations

import hmac
import socket
import ssl
import threading
from typing import Any

from shared.audit import AuditLogger
from shared.configuration import Config
from shared.exceptions import FrameTooLargeError, IncompleteFrameError, ProtocolError
from shared.files import FileReceiver, FileTransferError
from shared.logging_setup import setup_logging
from shared.messages import Message, MessageType, make_error, make_request, make_response
from shared.protocol import PROTOCOL_VERSION, recv_frame, send_frame
from server.session import Session, SessionManager
from server.throttle import LoginThrottle

# Codes d'erreur spécifiques au routage serveur (en complément de shared.exceptions).
ERR_AUTH_FAILED = "ERR_AUTH_FAILED"
ERR_UNAUTHENTICATED = "ERR_UNAUTHENTICATED"
ERR_UNKNOWN_COMMAND = "ERR_UNKNOWN_COMMAND"
ERR_UNEXPECTED_TYPE = "ERR_UNEXPECTED_TYPE"
ERR_NO_TRANSFER = "ERR_NO_TRANSFER"
ERR_SERVER_BUSY = "ERR_SERVER_BUSY"
ERR_AUTH_LOCKED = "ERR_AUTH_LOCKED"
ERR_AGENT_COMMAND = "ERR_AGENT_COMMAND"

# Commandes du plan de contrôle autorisées. Le serveur n'exécute jamais de
# commande système : les commandes locales (``help``/``info``) sont traitées
# directement, les autres sont relayées vers l'agent qui les exécute.
ALLOWED_COMMANDS = (
    "help",
    "info",
    "download",
    "upload",
    "shell",
    "ipconfig",
    "screenshot",
    "search",
    "hashdump",
    "keylogger",
    "webcam_snapshot",
    "webcam_stream",
    "record_audio",
)

# Commandes traitées directement par le serveur (les autres sont relayées agent).
LOCAL_COMMANDS = ("help", "info")

# Messages de transfert de fichiers : traités hors _route (ils impliquent une I/O disque).
# FILE_ACK est inclus : pendant un upload (serveur→agent) l'agent renvoie FILE_ACK
# comme acquittement de chaque offre/chunk, tandis que en download (agent→serveur)
# l'agent n'envoie jamais de FILE_ACK (il envoie OFFER/CHUNK/DONE).
_FILE_MESSAGE_TYPES = (
    MessageType.FILE_OFFER,
    MessageType.FILE_CHUNK,
    MessageType.FILE_DONE,
    MessageType.FILE_ACK,
)


def build_tls_context(config: Config) -> ssl.SSLContext:
    """Construit le contexte TLS côté serveur (TLS 1.2 minimum).

    Si ``config.tls_ca`` est défini, l'authentification mutuelle est activée
    (le certificat client devient obligatoire).
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=config.tls_cert, keyfile=config.tls_key)
    if config.tls_ca:
        context.load_verify_locations(cafile=config.tls_ca)
        context.verify_mode = ssl.CERT_REQUIRED
    return context


def _run_control_command(command: str, session: Session, config: Config) -> dict:
    """Exécute une commande du plan de contrôle et retourne sa charge utile."""
    if command == "help":
        return {
            "commands": list(ALLOWED_COMMANDS),
            "description": "plan de contrôle : les commandes locales sont traitées par le serveur, les autres par l'agent",
        }
    # command == "info"
    return {
        "server_version": PROTOCOL_VERSION,
        "session_id": session.session_id,
        "client_id": session.client_id,
        "authenticated": session.authenticated,
        "peer": session.peer,
        "created_at": session.created_at,
    }


def _route(msg: Message, session: Session, config: Config) -> Message:
    """Détermine la réponse à un message (fonction pure, sans I/O réseau).

    Peut muter l'état de ``session`` (par exemple ``authenticated``), ce qui est
    l'effet de bord documenté et attendu du routage.
    """
    rid = msg.request_id
    sid = session.session_id

    if msg.type is MessageType.HELLO:
        session.client_id = msg.client_id or msg.payload.get("client_id") or session.client_id
        if "platform" in msg.payload:
            session.metadata["platform"] = msg.payload["platform"]
        return make_response(
            MessageType.HELLO_ACK,
            in_reply_to=rid,
            session_id=sid,
            payload={"server_version": PROTOCOL_VERSION, "session_id": sid},
        )

    if msg.type is MessageType.AUTH:
        provided = str(msg.payload.get("key", ""))
        expected = config.auth_key
        ok = bool(expected) and hmac.compare_digest(provided, expected)
        session.authenticated = ok
        if ok:
            return make_response(
                MessageType.AUTH_RESULT,
                in_reply_to=rid,
                status="ok",
                session_id=sid,
                payload={"authenticated": True},
            )
        return make_error(in_reply_to=rid, code=ERR_AUTH_FAILED, message="clé invalide", session_id=sid)

    if msg.type is MessageType.PING:
        payload = {"nonce": msg.payload["nonce"]} if "nonce" in msg.payload else {}
        return make_response(MessageType.PONG, in_reply_to=rid, session_id=sid, payload=payload)

    if msg.type is MessageType.COMMAND:
        if not session.authenticated:
            return make_error(
                in_reply_to=rid, code=ERR_UNAUTHENTICATED, message="authentification requise", session_id=sid
            )
        command = str(msg.payload.get("command", "")).strip().lower()
        if command not in ALLOWED_COMMANDS:
            return make_error(
                in_reply_to=rid,
                code=ERR_UNKNOWN_COMMAND,
                message=f"commande non autorisée: {command!r}",
                session_id=sid,
            )
        if command in LOCAL_COMMANDS:
            return make_response(
                MessageType.RESULT,
                in_reply_to=rid,
                session_id=sid,
                payload=_run_control_command(command, session, config),
            )
        # Les commandes d'agent sont émises par le serveur vers le client : un
        # client qui les envoie lui-même émet un message malformé.
        return make_error(
            in_reply_to=rid,
            code=ERR_AGENT_COMMAND,
            message=f"commande à exécuter côté agent, non supportée côté serveur: {command!r}",
            session_id=sid,
        )

    if msg.type is MessageType.BYE:
        return make_response(MessageType.BYE, in_reply_to=rid, session_id=sid, payload={"bye": True})

    return make_error(
        in_reply_to=rid,
        code=ERR_UNEXPECTED_TYPE,
        message=f"type inattendu côté serveur: {msg.type.value}",
        session_id=sid,
    )


def _safe_close(sock: socket.socket) -> None:
    try:
        sock.close()
    except OSError:
        pass


class TLSServer:
    """Serveur TCP/TLS multi-sessions (un thread par connexion)."""

    def __init__(
        self,
        config: Config,
        *,
        sessions: SessionManager | None = None,
        logger=None,
        audit: AuditLogger | None = None,
        throttle: LoginThrottle | None = None,
    ) -> None:
        self.config = config
        self.sessions = sessions if sessions is not None else SessionManager()
        self.log = logger if logger is not None else setup_logging("server")
        self.audit = audit if audit is not None else AuditLogger.from_config(config)
        self.throttle = (
            throttle
            if throttle is not None
            else LoginThrottle(
                max_attempts=config.auth_max_attempts,
                lockout_seconds=config.auth_lockout_seconds,
            )
        )
        self._tls_context: ssl.SSLContext | None = build_tls_context(config) if config.tls_enabled else None
        self._server_sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.address: tuple[str, int] | None = None
        # Racine autorisée des fichiers reçus (confinement + taille max + SHA-256).
        self._receiver = FileReceiver(config.upload_dir)

    @property
    def port(self) -> int | None:
        """Port effectif d'écoute (connu après ``start``)."""
        return self.address[1] if self.address is not None else None

    def start(self) -> tuple[str, int]:
        """Lie la socket, démarre la boucle d'acceptation et retourne l'adresse."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.config.host, self.config.port))
        sock.listen(16)
        sock.settimeout(0.5)  # réveil périodique pour tester l'arrêt
        self._server_sock = sock
        self.address = sock.getsockname()
        self._stop.clear()
        self._accept_thread = threading.Thread(target=self._accept_loop, name="accept", daemon=True)
        self._accept_thread.start()
        self.log.info(
            "serveur à l'écoute sur %s:%s (TLS=%s)",
            self.address[0],
            self.address[1],
            self._tls_context is not None,
        )
        return self.address

    def _accept_loop(self) -> None:
        assert self._server_sock is not None
        while not self._stop.is_set():
            try:
                raw_sock, addr = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            thread = threading.Thread(target=self.handle_client, args=(raw_sock, addr), daemon=True)
            thread.start()

    def handle_client(self, raw_sock: socket.socket, addr: tuple[str, int]) -> None:
        """Gère une connexion : handshake TLS, session, boucle de messages."""
        # Borne le handshake TLS (et la mise en place en clair) : un client qui
        # ouvre la socket sans jamais finir la poignée de main n'immobilise pas
        # un thread indéfiniment.
        raw_sock.settimeout(self.config.recv_timeout)
        try:
            if self._tls_context is not None:
                conn: socket.socket = self._tls_context.wrap_socket(raw_sock, server_side=True)
            else:
                conn = raw_sock
        except (ssl.SSLError, OSError) as exc:
            self.log.warning("échec du handshake TLS depuis %s: %s", addr, exc)
            self.audit.tls_failure(f"{addr[0]}:{addr[1]}")
            _safe_close(raw_sock)
            return

        # En régime établi, la socket expire après `idle_timeout` d'inactivité :
        # une session silencieuse est fermée au lieu de retenir son thread.
        conn.settimeout(self.config.idle_timeout)
        session = self.sessions.create(addr, socket=conn, max_sessions=self.config.max_sessions)
        if session is None:
            self.log.warning(
                "connexion %s refusée : plafond de sessions atteint (%s)",
                addr,
                self.config.max_sessions,
            )
            self.audit.connection_refused(f"{addr[0]}:{addr[1]}", reason="server_busy")
            self._send(
                conn,
                make_error(
                    in_reply_to="",
                    code=ERR_SERVER_BUSY,
                    message="serveur saturé : nombre maximal de sessions atteint",
                ),
            )
            self._drain_and_close(conn)
            return
        self.log.info("connexion %s -> %s", session.peer, session.session_id)
        self.audit.connection(session.peer, session.session_id)
        try:
            self._serve_session(conn, session)
        finally:
            self.sessions.remove(session.session_id)
            _safe_close(conn)
            self.log.info("session %s fermée", session.session_id)
            self.audit.session_closed(session, reason=session.metadata.get("close_reason", "normal"))

    def _send(self, conn: socket.socket, message: Message, *, session: Session | None = None) -> None:
        """Envoie une trame (sécrialisée par le verrou d'écriture de la session s'il y a)."""
        lock = session._write_lock if session is not None else None
        try:
            if lock is not None:
                with lock:
                    send_frame(conn, message.to_json_bytes(), max_size=self.config.max_frame_size)
            else:
                send_frame(conn, message.to_json_bytes(), max_size=self.config.max_frame_size)
        except OSError:
            pass

    def _drain_and_close(self, conn: socket.socket) -> None:
        """Ferme une connexion refusée après avoir vidé ce que le client a pu
        envoyer (par ex. un HELLO parti avant le refus) : on évite ainsi un RST
        qui priverait le client du message d'erreur déjà émis."""
        try:
            conn.settimeout(0.5)
            while conn.recv(4096):
                pass
        except OSError:
            pass
        _safe_close(conn)

    def _handle_file_message(self, msg: Message, session: Session) -> Message:
        """Traite FILE_OFFER / FILE_CHUNK / FILE_DONE (état porté par la session).

        L'écriture disque (effet de bord) a lieu ici, dans la couche serveur, ce qui
        laisse ``_route`` sans I/O. Le fichier reçu est confiné sous la racine
        autorisée (anti-traversée, taille max et SHA-256 assurés par FileReceiver).
        Le transfert exige une session authentifiée.
        """
        rid = msg.request_id
        sid = session.session_id
        if not session.authenticated:
            return make_error(
                in_reply_to=rid, code=ERR_UNAUTHENTICATED, message="authentification requise", session_id=sid
            )
        try:
            if msg.type is MessageType.FILE_OFFER:
                session.incoming_file = self._receiver.begin(msg.payload)
                return make_response(
                    MessageType.FILE_ACK,
                    in_reply_to=rid,
                    session_id=sid,
                    payload={"ready": True, "chunk_size": session.incoming_file.chunk_size},
                )
            if session.incoming_file is None:
                return make_error(
                    in_reply_to=rid, code=ERR_NO_TRANSFER, message="aucun transfert en cours", session_id=sid
                )
            if msg.type is MessageType.FILE_CHUNK:
                self._receiver.accept_chunk(session.incoming_file, msg.payload)
                return make_response(
                    MessageType.FILE_ACK,
                    in_reply_to=rid,
                    session_id=sid,
                    payload={
                        "index": msg.payload.get("index"),
                        "received": session.incoming_file.received_chunks,
                    },
                )
            # msg.type is MessageType.FILE_DONE
            path = self._receiver.finish(session.incoming_file, write=True)
            size = session.incoming_file.expected_size
            session.incoming_file = None
            return make_response(
                MessageType.FILE_DONE,
                in_reply_to=rid,
                session_id=sid,
                payload={"stored": True, "name": path.name, "size": size},
            )
        except FileTransferError as exc:
            session.incoming_file = None
            return make_error(in_reply_to=rid, code=exc.code, message=str(exc), session_id=sid)

    def _handle_upload_ack(self, msg: Message, session: Session) -> Message:
        """Traite un acquittement d'upload (fichier serveur -> agent).

        Pendant un upload, l'agent renvoie FILE_ACK (après l'offre et chaque
        chunk) et FILE_DONE (à la fin). Ces messages sont mis dans la file de la
        session (consommée par la console opérateur) et un accusé est renvoyé à
        l'agent pour clore chaque échange. Le FILE_DONE sort du mode upload.
        """
        if msg.type is MessageType.FILE_DONE:
            session.uploading = False
        session.result_queue.put(msg)
        return make_response(
            MessageType.FILE_ACK, in_reply_to=msg.request_id, session_id=session.session_id, payload={}
        )

    def start_file_upload(self, session_id: str) -> bool:
        """Met la session en mode upload (transfert fichier serveur -> agent).

        Pendant ce mode, les messages FILE_* reçus de l'agent sont traités comme
        des acquittements (voir :meth:`_handle_upload_ack`) et non plus comme un
        transfert destiné au serveur.
        """
        session = self.sessions.get(session_id)
        if session is None:
            return False
        session.uploading = True
        return True

    def _handle_result(self, msg: Message, session: Session) -> Message:
        """Traite un RESULT renvoyé par l'agent après une commande.

        Le résultat est mis dans la file de la session (consommé par la console
        opérateur via ``Session.get_result``) et un accusé est renvoyé à l'agent
        pour clore l'échange. L'authentification est exigée : seul un agent qui
        a reçu une commande du serveur peut renvoyer un résultat.
        """
        if not session.authenticated:
            return make_error(
                in_reply_to=msg.request_id,
                code=ERR_UNAUTHENTICATED,
                message="authentification requise",
                session_id=session.session_id,
            )
        session.result_queue.put(msg)
        return make_response(
            MessageType.RESULT, in_reply_to=msg.request_id, session_id=session.session_id, payload={}
        )

    def send_command_to_session(
        self, session_id: str, command: str, data: dict[str, Any] | None = None
    ) -> Message | None:
        """Envoie une COMMAND à l'agent de la session et retourne le message envoyé.

        ``data`` est la charge utile supplémentaire du payload (par exemple
        ``{"args": ["ls"]}``). Retourne ``None`` si la session est inconnue ou si
        son socket est indisponible. Le résultat de l'agent sera disponible via
        ``Session.get_result``.
        """
        session = self.sessions.get(session_id)
        if session is None or session.socket is None:
            return None
        msg = make_request(
            MessageType.COMMAND,
            {"command": command, **(data or {})},
            session_id=session.session_id,
        )
        if not session.write(msg):
            self.log.warning("échec de l'envoi de la commande %s vers %s", command, session.session_id)
            return None
        self.audit.command(session, command, allowed=True)
        return msg

    def _serve_session(self, conn: socket.socket, session: Session) -> None:
        while not self._stop.is_set():
            try:
                raw_frame = recv_frame(conn, max_size=self.config.max_frame_size)
            except IncompleteFrameError:
                break
            except (TimeoutError, socket.timeout):
                self.log.info(
                    "session %s fermée pour inactivité (idle_timeout=%ss)",
                    session.session_id,
                    self.config.idle_timeout,
                )
                session.metadata["close_reason"] = "idle_timeout"
                break
            except FrameTooLargeError as exc:
                self._send(conn, make_error(in_reply_to="", code=exc.code, message=str(exc)), session=session)
                break
            except OSError:
                break

            try:
                msg = Message.from_json_bytes(raw_frame)
            except ProtocolError as exc:
                self._send(conn, make_error(in_reply_to="", code=exc.code, message=str(exc)), session=session)
                continue

            session.touch()
            if msg.type in _FILE_MESSAGE_TYPES:
                if session.uploading:
                    response = self._handle_upload_ack(msg, session)
                else:
                    response = self._handle_file_message(msg, session)
            elif msg.type is MessageType.AUTH:
                response = self._route_auth(msg, session)
            elif msg.type is MessageType.RESULT:
                response = self._handle_result(msg, session)
            else:
                response = _route(msg, session, self.config)
            self._audit_message(msg, response, session)
            self._send(conn, response, session=session)
            if msg.type is MessageType.BYE:
                break

    def _route_auth(self, msg: Message, session: Session) -> Message:
        """Route un message AUTH avec protection anti-brute-force (par IP source).

        Si l'IP source est verrouillée (trop d'échecs récents), la requête est
        rejetée **sans** vérifier la clé. Sinon le routage pur traite l'AUTH : un
        succès réinitialise le compteur, un échec l'incrémente (et peut verrouiller).
        """
        key = session.address[0]
        rid, sid = msg.request_id, session.session_id
        if self.throttle.is_locked(key):
            retry = int(self.throttle.retry_after(key)) + 1
            self.audit.auth_locked(session, retry_after=retry)
            return make_error(
                in_reply_to=rid,
                code=ERR_AUTH_LOCKED,
                message=f"trop de tentatives échouées ; réessayez dans {retry}s",
                session_id=sid,
            )
        response = _route(msg, session, self.config)
        success = response.type is MessageType.AUTH_RESULT
        self.audit.auth(session, success=success)
        if success:
            self.throttle.reset(key)
        elif self.throttle.record_failure(key):
            retry = int(self.throttle.retry_after(key)) + 1
            self.audit.auth_lockout(session, retry_after=retry)
        return response

    def _audit_message(self, msg: Message, response: Message, session: Session) -> None:
        """Journalise les événements de sécurité d'un échange (commande, fichier).

        L'authentification est auditée dans :meth:`_route_auth`. Appelé dans la
        couche I/O après le routage : ``_route`` reste une fonction pure.
        """
        if msg.type is MessageType.COMMAND:
            command = str(msg.payload.get("command", "")).strip().lower()
            self.audit.command(session, command, allowed=response.type is MessageType.RESULT)
        elif msg.type is MessageType.FILE_DONE and response.type is MessageType.FILE_DONE:
            self.audit.file_received(
                session,
                str(response.payload.get("name", "")),
                int(response.payload.get("size", 0) or 0),
            )

    def stop(self) -> None:
        """Arrête la boucle d'acceptation et ferme la socket d'écoute."""
        self._stop.set()
        if self._server_sock is not None:
            _safe_close(self._server_sock)
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)
        self.log.info("serveur arrêté")
