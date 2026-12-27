"""Client de fumée : vérifie le serveur RAT de bout en bout.

Enchaîne HELLO → AUTH → PING → COMMAND(info) → BYE sur une connexion TLS, et
affiche la réponse de chaque étape. La configuration (hôte, port, certificat,
clé d'auth) est lue depuis le fichier `.env` via `shared.configuration.Config`.

Usage (serveur démarré par ailleurs avec `poetry run rat-server`) :
    poetry run python tools/smoke_client.py
"""

from __future__ import annotations

import socket
import ssl
import sys

from shared.configuration import Config
from shared.exceptions import IncompleteFrameError
from shared.messages import Message, MessageType, make_request
from shared.protocol import recv_frame, send_frame


def _client_context(cafile: str) -> ssl.SSLContext:
    """Contexte TLS client : TLS 1.2+, cert serveur de lab comme autorité."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cafile=cafile)
    ctx.check_hostname = False  # certificat auto-signé de lab
    return ctx


def _exchange(conn: socket.socket, msg: Message) -> Message:
    """Envoie une requête et retourne la réponse (une trame)."""
    send_frame(conn, msg.to_json_bytes())
    return Message.from_json_bytes(recv_frame(conn))


def _show(step: str, resp: Message) -> None:
    status = resp.status or "-"
    detail = resp.error if resp.error else resp.payload
    print(f"  {step:<9} -> {resp.type.value:<12} [{status}] {detail}")


def main() -> int:
    config = Config.from_env()
    print(f"Connexion TLS à {config.host}:{config.port} …")
    context = _client_context(config.tls_cert)
    raw = socket.create_connection((config.host, config.port), timeout=5.0)
    conn = context.wrap_socket(raw, server_hostname="localhost")
    conn.settimeout(5.0)
    try:
        _show("HELLO", _exchange(conn, make_request(MessageType.HELLO, {"platform": "smoke-test"})))
        _show("AUTH", _exchange(conn, make_request(MessageType.AUTH, {"key": config.auth_key})))
        _show("PING", _exchange(conn, make_request(MessageType.PING, {"nonce": "ping-1"})))
        _show("COMMAND", _exchange(conn, make_request(MessageType.COMMAND, {"command": "info"})))
        _show("BYE", _exchange(conn, make_request(MessageType.BYE)))
        print("OK — le serveur a répondu à toutes les étapes.")
        return 0
    except IncompleteFrameError:
        print("Connexion fermée par le serveur avant la fin.")
        return 1
    except (OSError, ssl.SSLError) as exc:
        print(f"Échec réseau/TLS : {exc}", file=sys.stderr)
        return 1
    finally:
        try:
            conn.close()
        except OSError:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
