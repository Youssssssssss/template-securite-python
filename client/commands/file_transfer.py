"""Commandes de transfert de fichiers : ``download`` et ``upload``.

- ``download <chemin> [nom_surServeur]`` : le client lit un fichier local et le
  transmet au serveur via le protocole FILE_OFFER / FILE_CHUNK / FILE_DONE. Le
  serveur le stocke sous sa racine d'upload (anti-traversée, taille max,
  SHA-256). Le second argument (optionnel) est le nom du fichier côté serveur.
- ``upload <fichier>`` : le fichier part du serveur vers l'agent. Les données
  arrivent sous forme de messages FILE_* traités par la boucle principale du
  client (écrits dans le dossier ``downloads/``) : le handler répond simplement
  que le transfert est en cours.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from shared.exceptions import ProtocolError
from shared.files import (
    DEFAULT_CHUNK_SIZE,
    FileTransferError,
    MAX_FILE_SIZE,
    build_offer,
    read_chunks,
)
from shared.messages import MessageType, make_request


def handle_download(args: list[str], ctx) -> dict[str, Any]:
    """Envoie un fichier local au serveur (transfert client -> serveur)."""
    if not args:
        return {"ok": False, "output": "", "error": "usage: download <chemin> [nom_sur_serveur]"}
    source = Path(args[0])
    if not source.is_file():
        return {"ok": False, "output": "", "error": f"fichier introuvable: {source}"}
    size = source.stat().st_size
    if size > MAX_FILE_SIZE:
        return {"ok": False, "output": "", "error": f"fichier trop gros: {size} octets > {MAX_FILE_SIZE}"}
    name = args[1] if len(args) > 1 else source.name
    try:
        offer = build_offer(source, name=name, chunk_size=DEFAULT_CHUNK_SIZE)
        ctx.send(
            make_request(MessageType.FILE_OFFER, offer, client_id=ctx.client_id, session_id=ctx.session_id)
        )
        ack = ctx.recv()
        if ack.type is not MessageType.FILE_ACK:
            return {"ok": False, "output": "", "error": f"acquittement inattendu: {ack.type.value}"}
        for chunk_payload in read_chunks(source, chunk_size=DEFAULT_CHUNK_SIZE):
            ctx.send(
                make_request(
                    MessageType.FILE_CHUNK,
                    chunk_payload,
                    client_id=ctx.client_id,
                    session_id=ctx.session_id,
                )
            )
            ack = ctx.recv()
            if ack.type is not MessageType.FILE_ACK:
                return {"ok": False, "output": "", "error": f"acquittement inattendu: {ack.type.value}"}
        ctx.send(make_request(MessageType.FILE_DONE, {}, client_id=ctx.client_id, session_id=ctx.session_id))
        done = ctx.recv()
        if done.type is not MessageType.FILE_DONE:
            return {"ok": False, "output": "", "error": f"fin de transfert inattendue: {done.type.value}"}
    except (FileTransferError, ProtocolError, OSError) as exc:
        return {"ok": False, "output": "", "error": f"erreur réseau: {exc}"}
    return {"ok": True, "output": f"fichier {source.name} envoyé au serveur ({size} octets)", "error": None}


def handle_upload(args: list[str], ctx) -> dict[str, Any]:
    """Le fichier arrive du serveur via les messages FILE_* (boucle principale)."""
    return {
        "ok": True,
        "output": "upload en cours : réception du fichier du serveur",
        "error": None,
    }
