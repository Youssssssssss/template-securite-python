#!/usr/bin/env python3
"""LABCONSOLE — serveur de télésupport pour laboratoire.

Serveur TCP asynchrone (TLS 1.3 + mTLS + jeton) gérant plusieurs agents.
À utiliser uniquement dans un réseau de laboratoire de confiance.

L'interface reste dans l'esprit demandé :
    lab > sessions
    lab > interact 1
    lab agent 1 > help

Le serveur n'exécute aucune commande locale, ne capture rien et ne stocke
que les fichiers explicitement reçus dans received/.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import posixpath
import re
import secrets
import shlex
import ssl
import sys
import threading
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import protocol
from protocol import (
    CHUNK_SIZE,
    MAX_FRAME,
    MAX_TRANSFER_BYTES,
    PROTOCOL_VERSION,
    AuthError,
    ProtocolError,
    RemoteError,
    human_size,
    is_agent_id,
    is_hex64,
    make_proof,
)

AUTH_TIMEOUT = 10.0
CONTROL_TIMEOUT = 20.0
TRANSFER_TIMEOUT = 180.0
MIN_TOKEN_LENGTH = 16
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


class ConfigError(Exception):
    """Erreur de configuration ou de démarrage du serveur."""


class CommandError(Exception):
    """Erreur locale d'une commande console (le message est montré à l'admin)."""


# --------------------------------------------------------------------------
# Affichage et chemins
# --------------------------------------------------------------------------
def _setup_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def _clean_single(value: Any, limit: int = 160) -> str:
    """Rend une valeur affichable sur une ligne, sans séquence de terminal."""

    text = str(value)
    out: list[str] = []
    for char in text[:limit]:
        if char == "\n":
            out.append("\\n")
        elif char == "\r":
            out.append("\\r")
        elif char == "\t":
            out.append("\\t")
        elif char.isprintable():
            out.append(char)
        elif ord(char) < 0x100:
            out.append(f"\\x{ord(char):02x}")
        else:
            out.append(f"\\u{ord(char):04x}")
    if len(text) > limit:
        out.append("...")
    return "".join(out)


def _clean_output(value: Any, limit: int = 20_000) -> str:
    """Nettoie un bloc multiligne : les contrôles autres que LF/TAB sont échappés."""

    text = str(value).replace("\r\n", "\n").replace("\r", "\n")
    out: list[str] = []
    truncated = False
    for char in text:
        if len(out) >= limit:
            truncated = True
            break
        if char in "\n\t" or char.isprintable():
            out.append(char)
        elif ord(char) < 0x100:
            out.append(f"\\x{ord(char):02x}")
        else:
            out.append(f"\\u{ord(char):04x}")
    cleaned = "".join(out)
    if truncated:
        cleaned += "\n[... sortie tronquée ...]"
    return cleaned


def _safe_local_name(name: Any, fallback: str = "fichier") -> str:
    raw = str(name).replace("\\", "/").rstrip("/")
    base = posixpath.basename(raw) or fallback
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", base)
    cleaned = cleaned.strip("._")
    if not cleaned:
        cleaned = fallback
    return cleaned[:80]


def _unique_path(directory: Path, name: str) -> Path:
    stem, suffix = os.path.splitext(name)
    candidate = directory / name
    counter = 1
    while candidate.exists() or candidate.with_name(candidate.name + ".part").exists():
        candidate = directory / f"{stem}_{counter}{suffix}"
        counter += 1
    return candidate


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _is_loopback_host(host: str) -> bool:
    if host.strip().lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip()).is_loopback
    except ValueError:
        return False


def _peer_label(writer: asyncio.StreamWriter) -> str:
    try:
        peer = writer.get_extra_info("peername")
        if isinstance(peer, tuple) and len(peer) >= 2:
            return f"{peer[0]}:{peer[1]}"
        if peer:
            return str(peer)
    except Exception:
        pass
    return "inconnu"


def _summarize_args(args: list[str]) -> str:
    return " ".join(_clean_single(arg, 120) for arg in args)[:300]


def _text_field(data: dict[str, Any], key: str, default: str = "?", limit: int = 120) -> str:
    value = data.get(key, default)
    if not isinstance(value, str):
        value = str(value)
    return _clean_single(value, limit)


# --------------------------------------------------------------------------
# Journal d'audit
# --------------------------------------------------------------------------
class AuditLog:
    """Journal JSONL des actions d'administration + tampon mémoire pour 'journal'."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.recent: deque[dict[str, Any]] = deque(maxlen=500)
        self._write_failed = False
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, action: str, **fields: Any) -> None:
        entry: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "action": action,
            **fields,
        }
        self.recent.append(entry)
        line = json.dumps(entry, ensure_ascii=False, default=str)
        try:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError as exc:
            if not self._write_failed:
                self._write_failed = True
                print(
                    f"[avertissement] journal d'audit non inscriptible : {_clean_single(exc, 160)}",
                    flush=True,
                )


# --------------------------------------------------------------------------
# Entrée console (thread lecteur démon, sans bloquer la boucle asyncio)
# --------------------------------------------------------------------------
class ConsoleInput:
    def __init__(self) -> None:
        self.loop = asyncio.get_running_loop()
        self.queue: asyncio.Queue[str | None] = asyncio.Queue()
        threading.Thread(target=self._worker, name="labconsole-stdin", daemon=True).start()

    def _post(self, item: str | None) -> None:
        try:
            self.loop.call_soon_threadsafe(self.queue.put_nowait, item)
        except RuntimeError:
            # La boucle est déjà fermée pendant l'arrêt du processus.
            pass

    def _worker(self) -> None:
        while True:
            try:
                line = sys.stdin.readline()
            except Exception:
                line = ""
            if line == "":
                self._post(None)
                return
            self._post(line.rstrip("\r\n"))

    async def read(self, prompt: str) -> str | None:
        print(prompt, end="", flush=True)
        return await self.queue.get()


# --------------------------------------------------------------------------
# Connexion à un agent
# --------------------------------------------------------------------------
@dataclass
class _Pending:
    future: asyncio.Future[Any]
    on_chunk: Callable[[bytes], None] | None = None


class AgentConnection:
    def __init__(
        self,
        server: "LabServer",
        session: int,
        agent_id: str,
        hostname: str,
        platform_name: str,
        remote: str,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        self.server = server
        self.session = session
        self.agent_id = agent_id
        self.hostname = hostname
        self.platform = platform_name
        self.remote = remote
        self.reader = reader
        self.writer = writer
        self.pending: dict[int, _Pending] = {}
        self.next_req_id = 1
        self.alive = True
        self.detached = False
        self.reader_task: asyncio.Task[None] | None = None

    def _register(self, on_chunk: Callable[[bytes], None] | None) -> tuple[int, asyncio.Future[Any]]:
        req_id = self.next_req_id
        self.next_req_id += 1
        future: asyncio.Future[Any] = asyncio.get_running_loop().create_future()

        def consume_exception(fut: asyncio.Future[Any]) -> None:
            # Marque l'exception comme lue pour éviter les avertissements
            # "Future exception was never retrieved" en cas de coupure.
            if not fut.cancelled():
                fut.exception()

        future.add_done_callback(consume_exception)
        self.pending[req_id] = _Pending(future, on_chunk)
        return req_id, future

    def _release_pending(self, req_id: int, future: asyncio.Future[Any]) -> None:
        self.pending.pop(req_id, None)
        if not future.done():
            future.cancel()

    def _fail_pending(self, error: BaseException) -> None:
        for pending in list(self.pending.values()):
            if not pending.future.done():
                pending.future.set_exception(error)

    async def request(
        self,
        cmd: str,
        args: dict[str, Any] | None = None,
        *,
        on_chunk: Callable[[bytes], None] | None = None,
        timeout: float = CONTROL_TIMEOUT,
    ) -> dict[str, Any]:
        if not self.alive:
            raise ConnectionError(f"agent {self.session} déconnecté")
        req_id, future = self._register(on_chunk)
        try:
            await protocol.async_write_frame(
                self.writer,
                {"type": "req", "id": req_id, "cmd": cmd, "args": args or {}},
            )
            return await asyncio.wait_for(future, timeout=timeout)
        finally:
            self._release_pending(req_id, future)

    async def upload_bytes(
        self, remote_path: str, data: bytes, digest: str, *, timeout: float = TRANSFER_TIMEOUT
    ) -> dict[str, Any]:
        if not self.alive:
            raise ConnectionError(f"agent {self.session} déconnecté")
        req_id, future = self._register(None)
        try:
            await protocol.async_write_frame(
                self.writer,
                {
                    "type": "req",
                    "id": req_id,
                    "cmd": "upload",
                    "args": {"path": remote_path, "size": len(data), "sha256": digest},
                },
            )
            for offset in range(0, len(data), CHUNK_SIZE):
                chunk = data[offset : offset + CHUNK_SIZE]
                await protocol.async_write_frame(
                    self.writer, {"type": "up_chunk", "id": req_id, "data": protocol.b64encode(chunk)}
                )
            await protocol.async_write_frame(self.writer, {"type": "up_end", "id": req_id})
            return await asyncio.wait_for(future, timeout=timeout)
        finally:
            self._release_pending(req_id, future)

    def _dispatch_frame(self, frame: dict[str, Any]) -> None:
        ftype = frame.get("type")
        req_id = frame.get("id")
        if isinstance(req_id, bool) or not isinstance(req_id, int):
            raise ProtocolError("identifiant de trame invalide")
        pending = self.pending.get(req_id)
        if ftype == "res":
            if pending is None or pending.future.done():
                return
            if frame.get("ok") is True:
                data = frame.get("data", {})
                if not isinstance(data, dict):
                    exc = ProtocolError("réponse agent invalide")
                    pending.future.set_exception(exc)
                    raise exc
                pending.future.set_result(data)
            else:
                error = frame.get("error")
                if not isinstance(error, str) or not error:
                    error = "erreur inconnue de l'agent"
                pending.future.set_exception(RemoteError(error))
            return
        if ftype == "chunk":
            if pending is None or pending.future.done():
                return
            if pending.on_chunk is None:
                exc = ProtocolError("morceau de fichier inattendu")
                pending.future.set_exception(exc)
                raise exc
            try:
                raw = protocol.b64decode_strict(frame.get("data"))
            except ProtocolError as exc:
                pending.future.set_exception(exc)
                raise
            try:
                pending.on_chunk(raw)
            except Exception as exc:  # erreur locale (disque, etc.) : la réponse sera ignorée
                pending.future.set_exception(exc)
            return
        raise ProtocolError("type de trame inconnu")

    async def reader_loop(self) -> None:
        failure: BaseException | None = None
        try:
            while True:
                frame = await protocol.async_read_frame(self.reader)
                self._dispatch_frame(frame)
        except asyncio.CancelledError:
            failure = ConnectionError("arrêt du serveur")
            raise
        except (ConnectionError, ProtocolError) as exc:
            failure = exc
        except Exception as exc:
            failure = exc
        finally:
            self.alive = False
            self._fail_pending(failure or ConnectionError("agent déconnecté"))
            self.server._on_connection_closed(self, failure)
            try:
                self.writer.close()
            except Exception:
                pass


# --------------------------------------------------------------------------
# Serveur
# --------------------------------------------------------------------------
@dataclass
class ServerConfig:
    bind_host: str
    port: int
    certs_dir: Path
    token: str
    received_dir: Path
    shared_dir: Path
    log_file: Path
    max_agents: int = 16
    allow_lan: bool = False


def create_server_ssl_context(certs_dir: Path) -> ssl.SSLContext:
    ca = certs_dir / "ca.crt"
    cert = certs_dir / "server.crt"
    key = certs_dir / "server.key"
    missing = [str(path) for path in (ca, cert, key) if not path.is_file()]
    if missing:
        raise ConfigError(
            "fichiers TLS manquants : "
            + ", ".join(missing)
            + ". Générez-les avec : python tools/make_certs.py --out "
            + str(certs_dir)
        )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    try:
        context.load_cert_chain(certfile=str(cert), keyfile=str(key))
        context.load_verify_locations(cafile=str(ca))
    except (OSError, ssl.SSLError) as exc:
        raise ConfigError(f"chargement des certificats TLS impossible : {exc}") from exc
    return context


class LabServer:
    def __init__(self, config: ServerConfig) -> None:
        self.config = config
        self.agents: dict[int, AgentConnection] = {}
        self.agents_by_id: dict[str, AgentConnection] = {}
        self.next_session = 1
        self.server: asyncio.AbstractServer | None = None
        self.port = config.port
        self.closing = False
        self.audit: AuditLog | None = None
        self._console_input: ConsoleInput | None = None

    # ------------------------------------------------------------- lifecycle
    async def start(self) -> None:
        config = self.config
        try:
            config.received_dir.mkdir(parents=True, exist_ok=True)
            (config.received_dir / "screenshots").mkdir(parents=True, exist_ok=True)
            config.shared_dir.mkdir(parents=True, exist_ok=True)
            self.audit = AuditLog(config.log_file)
        except OSError as exc:
            raise ConfigError(f"préparation des dossiers de travail impossible : {exc}") from exc

        context = create_server_ssl_context(config.certs_dir)
        try:
            self.server = await asyncio.start_server(
                self._handle_client,
                host=config.bind_host,
                port=config.port,
                ssl=context,
                ssl_handshake_timeout=AUTH_TIMEOUT,
                start_serving=True,
                limit=MAX_FRAME + 1024,
            )
        except OSError as exc:
            raise ConfigError(
                f"impossible d'écouter sur {config.bind_host}:{config.port} : "
                f"{getattr(exc, 'strerror', None) or exc}"
            ) from exc
        if self.server.sockets:
            self.port = int(self.server.sockets[0].getsockname()[1])
        print(
            f"[serveur] LABCONSOLE — écoute sur {config.bind_host}:{self.port} "
            "(TLS 1.3, mTLS, authentification par jeton)",
            flush=True,
        )
        if config.allow_lan:
            print(
                "[serveur] AVERTISSEMENT : écoute LAN activée. "
                "N'utilisez ce serveur que sur un réseau de laboratoire de confiance.",
                flush=True,
            )
        if self.audit is not None:
            self.audit.record(
                "server_started",
                bind=config.bind_host,
                port=self.port,
                max_agents=config.max_agents,
            )

    async def shutdown(self) -> None:
        if self.closing:
            return
        self.closing = True
        connections = list(self.agents.values())
        for conn in connections:
            try:
                conn.writer.close()
            except Exception:
                pass
        tasks = [conn.reader_task for conn in connections if conn.reader_task is not None]
        if tasks:
            _, pending = await asyncio.wait(tasks, timeout=3)
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
        if self.server is not None:
            self.server.close()
            try:
                await asyncio.wait_for(self.server.wait_closed(), timeout=3)
            except (asyncio.TimeoutError, OSError):
                pass
            self.server = None
        if self.audit is not None:
            self.audit.record("server_stopped")

    # --------------------------------------------------------- authentification
    async def _send_auth_error(self, writer: asyncio.StreamWriter, reason: str) -> None:
        try:
            await protocol.async_write_frame(
                writer, {"type": "auth_error", "version": PROTOCOL_VERSION, "reason": reason[:200]}
            )
        except Exception:
            pass

    def _record_auth_failure(self, remote: str, reason: str) -> None:
        if self.audit is not None:
            self.audit.record(
                "auth_failed", remote=_clean_single(remote, 80), reason=_clean_single(reason, 160)
            )

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        remote = _peer_label(writer)
        registered = False
        try:
            server_nonce = secrets.token_hex(32)
            await protocol.async_write_frame(
                writer, {"type": "hello", "version": PROTOCOL_VERSION, "nonce": server_nonce}
            )
            auth = await asyncio.wait_for(protocol.async_read_frame(reader), timeout=AUTH_TIMEOUT)
            if auth.get("type") != "auth":
                raise AuthError("requête d'authentification attendue")
            if auth.get("version") != PROTOCOL_VERSION:
                raise AuthError("version de protocole non prise en charge")
            agent_id = auth.get("agent_id")
            agent_nonce = auth.get("agent_nonce")
            proof = auth.get("proof")
            if not is_agent_id(agent_id) or not is_hex64(agent_nonce) or not is_hex64(proof):
                raise AuthError("requête d'authentification invalide")
            expected = make_proof(self.config.token, "agent", server_nonce, agent_nonce, agent_id)
            if not hmac.compare_digest(expected, proof):
                raise AuthError("authentification refusée")
            if len(self.agents) >= self.config.max_agents:
                raise AuthError("nombre maximal d'agents atteint")
            if agent_id in self.agents_by_id:
                raise AuthError("identifiant d'agent déjà connecté")

            hostname_raw = auth.get("hostname", "?")
            platform_raw = auth.get("platform", "?")
            hostname = _clean_single(hostname_raw, 80) if isinstance(hostname_raw, str) else "?"
            platform_name = _clean_single(platform_raw, 40) if isinstance(platform_raw, str) else "?"

            session = self.next_session
            self.next_session += 1
            server_proof = make_proof(self.config.token, "server", server_nonce, agent_nonce, agent_id)
            await protocol.async_write_frame(
                writer,
                {
                    "type": "auth_ok",
                    "version": PROTOCOL_VERSION,
                    "session": session,
                    "agent_id": agent_id,
                    "proof": server_proof,
                },
            )
            conn = AgentConnection(
                self,
                session=session,
                agent_id=agent_id,
                hostname=hostname,
                platform_name=platform_name,
                remote=_clean_single(remote, 80),
                reader=reader,
                writer=writer,
            )
            self.agents[session] = conn
            self.agents_by_id[agent_id] = conn
            conn.reader_task = asyncio.create_task(conn.reader_loop(), name=f"labconsole-agent-{session}")
            registered = True
            if self.audit is not None:
                self.audit.record(
                    "agent_connected",
                    session=session,
                    agent=agent_id,
                    host=hostname,
                    platform=platform_name,
                    remote=_clean_single(remote, 80),
                )
        except AuthError as exc:
            self._record_auth_failure(remote, str(exc))
            await self._send_auth_error(writer, str(exc))
        except asyncio.CancelledError:
            raise
        except ProtocolError as exc:
            self._record_auth_failure(remote, f"protocole invalide : {exc}")
            await self._send_auth_error(writer, "requête d'authentification invalide")
        except (asyncio.TimeoutError, ConnectionError) as exc:
            self._record_auth_failure(remote, type(exc).__name__)
        except Exception as exc:
            self._record_auth_failure(remote, f"erreur interne : {type(exc).__name__}")
        finally:
            if not registered:
                try:
                    writer.close()
                except Exception:
                    pass

    # ------------------------------------------------------------- déconnexion
    def _on_connection_closed(self, conn: AgentConnection, failure: BaseException | None) -> None:
        if failure is None:
            reason = "déconnexion"
        elif isinstance(failure, ProtocolError):
            reason = f"protocole invalide : {failure}"
        else:
            reason = str(failure) or type(failure).__name__
        self._detach_agent(conn, reason)

    def _detach_agent(self, conn: AgentConnection, reason: str) -> None:
        if conn.detached:
            return
        conn.detached = True
        conn.alive = False
        if self.agents.get(conn.session) is conn:
            self.agents.pop(conn.session, None)
        if self.agents_by_id.get(conn.agent_id) is conn:
            self.agents_by_id.pop(conn.agent_id, None)
        if self.audit is not None:
            self.audit.record(
                "agent_disconnected",
                session=conn.session,
                agent=conn.agent_id,
                reason=_clean_single(reason, 180),
            )

    def _abort_connection(self, conn: AgentConnection, reason: str) -> None:
        self._detach_agent(conn, reason)
        try:
            conn.writer.close()
        except Exception:
            pass

    # ------------------------------------------------------------ aide console
    @staticmethod
    def _print_root_help() -> None:
        print("Commandes du serveur :")
        print("  sessions                 liste les agents connectés")
        print("  interact <id>            ouvre une session avec un agent")
        print("  journal [n]              affiche les n dernières entrées d'audit (défaut : 10)")
        print("  help                     affiche cette aide")
        print("  quit                     ferme le serveur et déconnecte les agents")

    @staticmethod
    def _print_agent_help() -> None:
        print("Commandes disponibles dans une session agent :")
        print("  help                          cette aide")
        print("  ipconfig                      informations système et réseau de l'agent")
        print("  search <motif>                recherche de fichiers dans la sandbox (ex. *.txt)")
        print("  download <chemin>             copie un fichier de l'agent vers received/")
        print("  upload <source> [destination] envoie un fichier de shared/ vers la sandbox")
        print("  screenshot                    capture d'écran (si activée par --allow-screenshot)")
        print("  shell                         shell virtuel en lecture seule limité à la sandbox")
        print("  logout                        ferme la session et arrête l'agent")
        print("  exit                          revient au menu principal")
        print("Les chemins sont relatifs à la sandbox de l'agent ; utilisez '/' comme séparateur.")

    def _print_sessions(self) -> None:
        active = [self.agents[key] for key in sorted(self.agents) if self.agents[key].alive]
        if not active:
            print("Aucun agent connecté.")
            return
        print(f"Sessions actives ({len(active)}) :")
        for conn in active:
            print(
                f"  {conn.session:>2}  Agent {conn.session} - {conn.platform:<10}  "
                f"hôte={conn.hostname}  adresse={conn.remote}"
            )

    def _cmd_journal(self, args: list[str]) -> None:
        if len(args) > 1:
            print("Usage : journal [n]")
            return
        count = 10
        if args:
            try:
                count = int(args[0])
            except ValueError:
                print("Usage : journal [n]  (n entre 1 et 100)")
                return
            if not 1 <= count <= 100:
                print("Le nombre d'entrées doit être compris entre 1 et 100.")
                return
        if self.audit is None:
            print("Journal d'audit indisponible.")
            return
        entries = list(self.audit.recent)[-count:]
        if not entries:
            print("Journal vide.")
            return
        print(f"Dernières entrées d'audit ({len(entries)}) :")
        for entry in entries:
            stamp = str(entry.get("ts", ""))
            time_part = stamp[11:19] if len(stamp) >= 19 else stamp
            action = str(entry.get("action", "?"))
            parts: list[str] = []
            for key, value in entry.items():
                if key in ("ts", "action"):
                    continue
                parts.append(f"{key}={_clean_single(value, 120)}")
            print(f"  {time_part}  {action:<18} {' '.join(parts)}")

    # ----------------------------------------------------- commandes distantes
    def _resolve_shared_file(self, raw: Any) -> Path:
        shared_root = self.config.shared_dir.resolve()
        if not isinstance(raw, str) or not raw.strip():
            raise CommandError("Chemin source vide.")
        if "\x00" in raw:
            raise CommandError("Caractère interdit dans le chemin source.")
        text = raw.strip().replace("\\", "/")
        if text.startswith("/") or re.match(r"^[A-Za-z]:", text):
            raise CommandError("Chemin source absolu interdit : utilisez un chemin relatif à shared/.")
        parts: list[str] = []
        for part in text.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                raise CommandError("Remontée '..' interdite dans le chemin source.")
            if ":" in part or any(ord(char) < 32 for char in part):
                raise CommandError("Caractère interdit dans le chemin source.")
            parts.append(part)
        if not parts:
            raise CommandError("Chemin de fichier source attendu.")
        try:
            candidate = shared_root.joinpath(*parts).resolve(strict=False)
        except OSError as exc:
            raise CommandError(f"Chemin source invalide : {exc.strerror or exc}") from exc
        try:
            candidate.relative_to(shared_root)
        except ValueError as exc:
            raise CommandError("Accès refusé : la source doit être dans shared/.") from exc
        if not candidate.exists():
            raise CommandError("Fichier source introuvable dans shared/.")
        if not candidate.is_file():
            raise CommandError("La source n'est pas un fichier.")
        return candidate

    def _print_sysinfo(self, data: dict[str, Any]) -> None:
        hostname = _text_field(data, "hostname", limit=80)
        platform_name = _text_field(data, "platform", limit=40)
        release = _text_field(data, "release", limit=80)
        machine = _text_field(data, "machine", limit=40)
        python_version = _text_field(data, "python", limit=40)
        primary_ip = _text_field(data, "primary_ip", limit=80)
        print(f"Poste         : {hostname}")
        print(f"Système       : {platform_name} {release} ({machine})")
        print(f"Python        : {python_version}")
        print(f"IP principale : {primary_ip}")
        ips = data.get("ips")
        if isinstance(ips, list) and ips:
            shown = ", ".join(_clean_single(ip, 64) for ip in ips[:12])
            print(f"Adresses IP   : {shown}")
        network_output = data.get("network_output")
        if isinstance(network_output, str) and network_output.strip():
            print("\n--- Informations réseau (commande système fixe, sans shell) ---")
            print(_clean_output(network_output, 18_000))
        else:
            print("(sortie réseau détaillée indisponible ; adresses obtenues via socket)")

    def _print_search(self, pattern: str, data: dict[str, Any]) -> None:
        results = data.get("results")
        if not isinstance(results, list):
            raise CommandError("Réponse de recherche invalide.")
        print(
            f"{len(results)} résultat(s) pour {_clean_single(pattern, 120)!r} "
            "dans la sandbox de l'agent :"
        )
        for item in results[:500]:
            if not isinstance(item, dict):
                continue
            rel = _clean_single(item.get("path", "?"), 300)
            size = item.get("size")
            try:
                size_text = human_size(size)
            except Exception:
                size_text = "?"
            print(f"  {rel}  ({size_text})")
        if data.get("truncated") is True:
            print("  [... résultats tronqués ...]")

    async def _cmd_download(self, conn: AgentConnection, remote_arg: str) -> None:
        if not remote_arg.strip():
            raise CommandError("Chemin distant vide.")
        safe_name = _safe_local_name(remote_arg, "fichier")
        dest = _unique_path(
            self.config.received_dir, f"{_utc_stamp()}_agent{conn.session}_{safe_name}"
        )
        part = dest.with_name(dest.name + ".part")
        hasher = hashlib.sha256()
        count = 0
        handle: Any = None
        try:
            try:
                handle = part.open("wb")
            except OSError as exc:
                raise CommandError(
                    f"Impossible d'écrire dans received/ : {exc.strerror or exc}"
                ) from exc

            def on_chunk(raw: bytes) -> None:
                nonlocal count
                if count + len(raw) > MAX_TRANSFER_BYTES:
                    raise CommandError(
                        f"Fichier trop volumineux (limite {human_size(MAX_TRANSFER_BYTES)})."
                    )
                try:
                    handle.write(raw)
                except OSError as exc:
                    raise CommandError(f"Écriture locale impossible : {exc.strerror or exc}") from exc
                hasher.update(raw)
                count += len(raw)

            result = await conn.request(
                "download", {"path": remote_arg}, on_chunk=on_chunk, timeout=TRANSFER_TIMEOUT
            )
            try:
                handle.flush()
                handle.close()
            except OSError as exc:
                raise CommandError(f"Écriture locale impossible : {exc.strerror or exc}") from exc
            handle = None
            expected_size = result.get("size")
            expected_hash = result.get("sha256")
            if isinstance(expected_size, bool) or not isinstance(expected_size, int) or expected_size != count:
                raise CommandError("Intégrité : taille reçue incohérente, fichier refusé.")
            actual_hash = hasher.hexdigest()
            if not is_hex64(expected_hash) or not hmac.compare_digest(expected_hash, actual_hash):
                raise CommandError("Intégrité : empreinte SHA-256 incorrecte, fichier refusé.")
            try:
                os.replace(part, dest)
            except OSError as exc:
                raise CommandError(f"Enregistrement impossible : {exc.strerror or exc}") from exc
            print(
                f"Téléchargé : {_clean_single(remote_arg, 200)} -> {dest} "
                f"({human_size(count)}, SHA-256 vérifié)"
            )
        except BaseException:
            if handle is not None:
                try:
                    handle.close()
                except OSError:
                    pass
            try:
                part.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    async def _cmd_screenshot(self, conn: AgentConnection) -> None:
        shot_dir = self.config.received_dir / "screenshots"
        try:
            shot_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise CommandError(f"Dossier screenshots inaccessible : {exc.strerror or exc}") from exc
        dest = _unique_path(shot_dir, f"capture_{_utc_stamp()}_agent{conn.session}.png")
        part = dest.with_name(dest.name + ".part")
        hasher = hashlib.sha256()
        count = 0
        handle: Any = None
        try:
            try:
                handle = part.open("wb")
            except OSError as exc:
                raise CommandError(f"Impossible d'écrire la capture : {exc.strerror or exc}") from exc

            def on_chunk(raw: bytes) -> None:
                nonlocal count
                if count + len(raw) > MAX_TRANSFER_BYTES:
                    raise CommandError("Capture trop volumineuse.")
                try:
                    handle.write(raw)
                except OSError as exc:
                    raise CommandError(f"Écriture locale impossible : {exc.strerror or exc}") from exc
                hasher.update(raw)
                count += len(raw)

            result = await conn.request(
                "screenshot", {}, on_chunk=on_chunk, timeout=TRANSFER_TIMEOUT
            )
            try:
                handle.flush()
                handle.close()
            except OSError as exc:
                raise CommandError(f"Écriture locale impossible : {exc.strerror or exc}") from exc
            handle = None
            expected_size = result.get("size")
            expected_hash = result.get("sha256")
            if isinstance(expected_size, bool) or not isinstance(expected_size, int) or expected_size != count:
                raise CommandError("Intégrité : taille de capture incohérente, fichier refusé.")
            actual_hash = hasher.hexdigest()
            if not is_hex64(expected_hash) or not hmac.compare_digest(expected_hash, actual_hash):
                raise CommandError("Intégrité : empreinte de capture incorrecte, fichier refusé.")
            try:
                with part.open("rb") as check:
                    signature = check.read(len(PNG_MAGIC))
            except OSError as exc:
                raise CommandError(f"Vérification de la capture impossible : {exc.strerror or exc}") from exc
            if signature != PNG_MAGIC:
                raise CommandError("Le fichier reçu n'est pas un PNG valide.")
            try:
                os.replace(part, dest)
            except OSError as exc:
                raise CommandError(f"Enregistrement impossible : {exc.strerror or exc}") from exc
            width = result.get("width")
            height = result.get("height")
            dims = (
                f"{width}x{height}"
                if isinstance(width, int) and isinstance(height, int) and not isinstance(width, bool)
                else "dimensions inconnues"
            )
            print(
                f"Capture d'écran enregistrée : {dest} ({dims}, {human_size(count)}, SHA-256 vérifié)"
            )
        except BaseException:
            if handle is not None:
                try:
                    handle.close()
                except OSError:
                    pass
            try:
                part.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    async def _cmd_upload(
        self, conn: AgentConnection, source_arg: str, dest_arg: str | None
    ) -> None:
        source = self._resolve_shared_file(source_arg)
        try:
            data = source.read_bytes()
        except OSError as exc:
            raise CommandError(f"Lecture de la source impossible : {exc.strerror or exc}") from exc
        if len(data) > MAX_TRANSFER_BYTES:
            raise CommandError(
                f"Fichier trop volumineux ({human_size(len(data))}), "
                f"limite {human_size(MAX_TRANSFER_BYTES)}."
            )
        remote = dest_arg if dest_arg is not None else source.name
        if not remote.strip():
            raise CommandError("Destination distante vide.")
        digest = hashlib.sha256(data).hexdigest()
        result = await conn.upload_bytes(remote, data, digest, timeout=TRANSFER_TIMEOUT)
        returned_size = result.get("size")
        returned_hash = result.get("sha256")
        if (
            isinstance(returned_size, bool)
            or not isinstance(returned_size, int)
            or returned_size != len(data)
            or not isinstance(returned_hash, str)
            or not hmac.compare_digest(returned_hash, digest)
        ):
            raise CommandError("Intégrité : la réponse de l'agent est incohérente.")
        print(
            f"Envoyé : {_clean_single(source.name, 120)} -> agent {conn.session}:"
            f"{_clean_single(remote, 200)} ({human_size(len(data))}, SHA-256 vérifié)"
        )

    async def _run_agent_command(self, conn: AgentConnection, cmd: str, args: list[str]) -> bool:
        """Exécute une commande distante. Renvoie False pour quitter la session."""

        audit_args = _summarize_args(args)

        def record(ok: bool, error: str | None = None) -> None:
            if self.audit is None:
                return
            fields: dict[str, Any] = {
                "session": conn.session,
                "agent": conn.agent_id,
                "command": cmd,
                "args": audit_args,
                "ok": ok,
            }
            if error:
                fields["error"] = _clean_single(error, 160)
            self.audit.record("command", **fields)

        try:
            if cmd == "ipconfig":
                if args:
                    raise CommandError("Usage : ipconfig")
                data = await conn.request("sysinfo", timeout=CONTROL_TIMEOUT)
                self._print_sysinfo(data)
            elif cmd == "search":
                if len(args) != 1:
                    raise CommandError("Usage : search <motif>")
                data = await conn.request("search", {"pattern": args[0]}, timeout=CONTROL_TIMEOUT)
                self._print_search(args[0], data)
            elif cmd == "download":
                if len(args) != 1:
                    raise CommandError("Usage : download <chemin>")
                await self._cmd_download(conn, args[0])
            elif cmd == "upload":
                if len(args) not in (1, 2):
                    raise CommandError("Usage : upload <source> [destination]")
                await self._cmd_upload(conn, args[0], args[1] if len(args) == 2 else None)
            elif cmd == "screenshot":
                if args:
                    raise CommandError("Usage : screenshot")
                await self._cmd_screenshot(conn)
            elif cmd == "logout":
                if args:
                    raise CommandError("Usage : logout")
                await conn.request("bye", timeout=5)
                self._detach_agent(conn, "logout demandé par le serveur")
                try:
                    conn.writer.close()
                except Exception:
                    pass
                record(True)
                print(f"[info] Agent {conn.session} déconnecté (logout).")
                return False
            else:
                raise CommandError(f"Commande inconnue : {_clean_single(cmd, 40)}")
        except CommandError as exc:
            record(False, str(exc))
            print(f"[erreur] {_clean_single(exc, 400)}")
            return True
        except RemoteError as exc:
            record(False, str(exc))
            print(f"[agent] Erreur : {_clean_single(exc, 500)}")
            return True
        except asyncio.TimeoutError:
            record(False, "délai dépassé")
            print(f"[erreur] Délai dépassé : l'agent {conn.session} ne répond pas. Session fermée.")
            self._abort_connection(conn, "délai de commande dépassé")
            return False
        except ProtocolError as exc:
            record(False, "protocole invalide")
            print(
                f"[erreur] Réponse invalide de l'agent : {_clean_single(exc, 200)}. Session fermée."
            )
            self._abort_connection(conn, "protocole invalide")
            return False
        except (ConnectionError, OSError) as exc:
            record(False, "connexion perdue")
            print(f"[info] Connexion perdue avec l'agent {conn.session}.")
            self._detach_agent(conn, f"connexion perdue : {_clean_single(exc, 120)}")
            try:
                conn.writer.close()
            except Exception:
                pass
            return False
        else:
            record(True)
            return True

    async def _shell_loop(self, conn: AgentConnection, inp: ConsoleInput) -> str:
        """Shell virtuel : seules des requêtes 'shell' en lecture seule sont envoyées."""

        print(
            "Mode shell bac à sable (lecture seule). Tapez 'help' pour les commandes, "
            "'exit' pour revenir à la session agent."
        )
        while True:
            if not conn.alive or self.agents.get(conn.session) is not conn:
                print(f"[info] Agent {conn.session} déconnecté.")
                return "gone"
            line = await inp.read(f"lab agent {conn.session} (shell) > ")
            if line is None:
                print()
                return "quit"
            if not line.strip():
                continue
            try:
                parts = shlex.split(line, posix=True)
            except ValueError as exc:
                print(f"[erreur] Syntaxe invalide : {_clean_single(exc, 160)}")
                continue
            if not parts:
                continue
            sub = parts[0].lower()
            if sub in ("exit", "back"):
                if len(parts) != 1:
                    print(f"Usage : {sub}")
                    continue
                return "back"

            def record(ok: bool, error: str | None = None) -> None:
                if self.audit is None:
                    return
                fields: dict[str, Any] = {
                    "session": conn.session,
                    "agent": conn.agent_id,
                    "command": "shell",
                    "args": _summarize_args(parts),
                    "ok": ok,
                }
                if error:
                    fields["error"] = _clean_single(error, 160)
                self.audit.record("command", **fields)

            try:
                data = await conn.request("shell", {"argv": parts}, timeout=CONTROL_TIMEOUT)
                output = data.get("output")
                if not isinstance(output, str):
                    raise CommandError("Réponse de shell invalide.")
                cleaned = _clean_output(output, 20_000)
                print(cleaned, end="" if cleaned.endswith("\n") else "\n", flush=True)
            except CommandError as exc:
                record(False, str(exc))
                print(f"[erreur] {_clean_single(exc, 300)}")
                continue
            except RemoteError as exc:
                record(False, str(exc))
                print(f"[agent] Erreur : {_clean_single(exc, 500)}")
                continue
            except asyncio.TimeoutError:
                record(False, "délai dépassé")
                print(f"[erreur] Délai dépassé : l'agent {conn.session} ne répond pas. Session fermée.")
                self._abort_connection(conn, "délai de commande shell dépassé")
                return "gone"
            except ProtocolError as exc:
                record(False, "protocole invalide")
                print(f"[erreur] Réponse invalide de l'agent : {_clean_single(exc, 200)}. Session fermée.")
                self._abort_connection(conn, "protocole invalide")
                return "gone"
            except (ConnectionError, OSError) as exc:
                record(False, "connexion perdue")
                print(f"[info] Connexion perdue avec l'agent {conn.session}.")
                self._detach_agent(conn, f"connexion perdue : {_clean_single(exc, 120)}")
                try:
                    conn.writer.close()
                except Exception:
                    pass
                return "gone"
            else:
                record(True)

    async def _interact_loop(self, conn: AgentConnection, inp: ConsoleInput) -> str:
        print(
            f"Session avec l'agent {conn.session} ({conn.platform}, hôte {conn.hostname}). "
            "Tapez 'help' pour l'aide, 'exit' pour revenir."
        )
        while True:
            if not conn.alive or self.agents.get(conn.session) is not conn:
                print(f"[info] Agent {conn.session} déconnecté.")
                return "back"
            line = await inp.read(f"lab agent {conn.session} > ")
            if line is None:
                print()
                return "quit"
            if not line.strip():
                continue
            try:
                parts = shlex.split(line, posix=True)
            except ValueError as exc:
                print(f"[erreur] Syntaxe invalide : {_clean_single(exc, 160)}")
                continue
            if not parts:
                continue
            cmd = parts[0].lower()
            args = parts[1:]
            if cmd in ("exit", "back"):
                if args:
                    print(f"Usage : {cmd}")
                    continue
                return "back"
            if cmd in ("help", "?"):
                if args:
                    print("Usage : help")
                    continue
                self._print_agent_help()
                continue
            if cmd == "shell":
                if args:
                    print("Usage : shell (puis 'help' dans le shell)")
                    continue
                state = await self._shell_loop(conn, inp)
                if state == "quit":
                    return "quit"
                if state == "gone":
                    return "back"
                continue
            if cmd in ("ipconfig", "search", "download", "upload", "screenshot", "logout"):
                keep_going = await self._run_agent_command(conn, cmd, args)
                if not keep_going:
                    return "back"
                continue
            print(f"Commande inconnue : {_clean_single(cmd, 40)}. Tapez 'help'.")

    # ---------------------------------------------------------------- console
    async def console(self) -> None:
        inp = ConsoleInput()
        self._console_input = inp
        while True:
            line = await inp.read("lab > ")
            if line is None:
                print()
                break
            if not line.strip():
                continue
            try:
                parts = shlex.split(line, posix=True)
            except ValueError as exc:
                print(f"[erreur] Syntaxe invalide : {_clean_single(exc, 160)}")
                continue
            if not parts:
                continue
            cmd = parts[0].lower()
            args = parts[1:]
            if cmd in ("quit", "exit"):
                if args:
                    print(f"Usage : {cmd}")
                    continue
                break
            if cmd in ("help", "?"):
                if args:
                    print("Usage : help")
                    continue
                self._print_root_help()
                continue
            if cmd in ("sessions", "list"):
                if args:
                    print("Usage : sessions")
                    continue
                self._print_sessions()
                continue
            if cmd == "journal":
                self._cmd_journal(args)
                continue
            if cmd == "interact":
                if len(args) != 1:
                    print("Usage : interact <id>")
                    continue
                try:
                    session = int(args[0])
                except ValueError:
                    print("[erreur] Identifiant de session invalide.")
                    continue
                conn = self.agents.get(session)
                if conn is None or not conn.alive:
                    print(f"Agent {session} introuvable ou déconnecté.")
                    continue
                state = await self._interact_loop(conn, inp)
                if state == "quit":
                    break
                continue
            print(f"Commande inconnue : {_clean_single(cmd, 40)}. Tapez 'help'.")


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Serveur LABCONSOLE de télésupport pour laboratoire (TLS 1.3 + mTLS)."
    )
    parser.add_argument("--bind", default="127.0.0.1", help="Adresse d'écoute (défaut : 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8443, help="Port TCP (défaut : 8443)")
    parser.add_argument("--certs", default="certs", help="Dossier des certificats (ca.crt, server.crt, server.key)")
    parser.add_argument("--received", default="received", help="Dossier de réception des fichiers de l'agent")
    parser.add_argument("--shared", default="shared", help="Dossier des fichiers autorisés à l'upload")
    parser.add_argument("--log", default="logs/audit.jsonl", help="Fichier du journal d'audit JSONL")
    parser.add_argument("--max-agents", type=int, default=16, help="Nombre maximal d'agents simultanés (défaut : 16)")
    parser.add_argument(
        "--allow-lan",
        action="store_true",
        help="Autorise une écoute non locale (réseau de laboratoire uniquement)",
    )
    parser.add_argument(
        "--token-env",
        default="LAB_AGENT_TOKEN",
        help="Nom de la variable d'environnement contenant le jeton partagé",
    )
    return parser


async def _async_main(config: ServerConfig) -> int:
    server = LabServer(config)
    try:
        await server.start()
    except ConfigError as exc:
        print(f"[erreur] {_clean_single(exc, 500)}", file=sys.stderr)
        return 2
    try:
        await server.console()
    finally:
        print("[serveur] Fermeture...", flush=True)
        await server.shutdown()
    return 0


def main(argv: list[str] | None = None) -> int:
    _setup_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("--port doit être compris entre 1 et 65535")
    if not 1 <= args.max_agents <= 128:
        parser.error("--max-agents doit être compris entre 1 et 128")
    if not _is_loopback_host(args.bind) and not args.allow_lan:
        print(
            f"[erreur] --bind {args.bind} n'est pas une adresse locale. "
            "Ajoutez --allow-lan uniquement dans un réseau de laboratoire de confiance.",
            file=sys.stderr,
        )
        return 2
    token = os.environ.get(args.token_env, "")
    if len(token) < MIN_TOKEN_LENGTH:
        print(
            f"[erreur] la variable d'environnement {args.token_env} est absente ou trop courte "
            f"({MIN_TOKEN_LENGTH} caractères minimum).",
            file=sys.stderr,
        )
        return 2
    config = ServerConfig(
        bind_host=args.bind,
        port=args.port,
        certs_dir=Path(args.certs).expanduser().resolve(),
        token=token,
        received_dir=Path(args.received).expanduser().resolve(),
        shared_dir=Path(args.shared).expanduser().resolve(),
        log_file=Path(args.log).expanduser().resolve(),
        max_agents=args.max_agents,
        allow_lan=bool(args.allow_lan),
    )
    try:
        return asyncio.run(_async_main(config))
    except KeyboardInterrupt:
        print("\n[serveur] Arrêt demandé (Ctrl+C).", flush=True)
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
