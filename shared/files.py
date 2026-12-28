"""Transfert de fichiers sécurisé (FILE_OFFER / FILE_CHUNK / FILE_ACK / FILE_DONE).

Module partagé client/serveur. Il reste **agnostique du transport** : il
manipule des octets et des charges utiles (dictionnaires de ``payload``), pas des
sockets. Trois garde-fous de sécurité :

  * **racine autorisée + anti-traversée** (:func:`resolve_safe_path`) : un nom de
    fichier fourni par le pair ne peut jamais sortir du dossier autorisé ;
  * **taille maximale** : refus avant et pendant la réception ;
  * **intégrité SHA-256** : le contenu reçu est comparé à l'empreinte annoncée.

Chaque chunk est encodé en base64 dans le ``payload`` d'un message ; la taille de
chunk par défaut laisse la trame bien en dessous de ``MAX_FRAME_SIZE`` (1 MiB).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import Any, Iterator

from shared.exceptions import ProtocolError

DEFAULT_CHUNK_SIZE = 64 * 1024  # 64 KiB (base64 ~ 85 KiB, << trame 1 MiB)
MAX_FILE_SIZE = 50 * 1024 * 1024  # 50 MiB par défaut


class FileTransferError(ProtocolError):
    """Erreur générique de transfert de fichier."""

    code = "ERR_FILE_TRANSFER"


class PathTraversalError(FileTransferError):
    """Tentative d'écriture hors de la racine autorisée."""

    code = "ERR_PATH_TRAVERSAL"


class FileTooLargeError(FileTransferError):
    """Fichier dont la taille dépasse la limite autorisée."""

    code = "ERR_FILE_TOO_LARGE"


class ChecksumMismatchError(FileTransferError):
    """Empreinte SHA-256 reçue différente de l'empreinte annoncée."""

    code = "ERR_CHECKSUM_MISMATCH"


# --------------------------------------------------------------------------- #
# Sécurité : racine autorisée et intégrité                                     #
# --------------------------------------------------------------------------- #


def resolve_safe_path(root: str | Path, user_path: str) -> Path:
    """Résout ``user_path`` sous ``root`` en interdisant toute sortie de ``root``.

    Neutralise la traversée de répertoire (``..``), les chemins absolus et les
    lettres de lecteur : lève :class:`PathTraversalError` si le chemin résolu
    n'est pas strictement contenu dans la racine.

    Le rejet des chemins absolus et des lettres de lecteur est **multiplateforme**
    (via ``PureWindowsPath``) : un chemin avec lettre de lecteur (``C:``) ou racine
    est refusé même sur un OS POSIX, où il ne serait pas « absolu » nativement (un
    payload forgé pour Windows ne doit pas passer sur un serveur Linux).
    """
    windows_view = PureWindowsPath(user_path)
    if windows_view.is_absolute() or windows_view.drive or windows_view.root:
        raise PathTraversalError(f"chemin hors de la racine autorisée : {user_path!r}")

    root_resolved = Path(root).resolve()
    candidate = (root_resolved / user_path).resolve()
    if candidate != root_resolved and root_resolved not in candidate.parents:
        raise PathTraversalError(f"chemin hors de la racine autorisée : {user_path!r}")
    return candidate


def sha256_bytes(data: bytes) -> str:
    """Empreinte SHA-256 hexadécimale d'un bloc d'octets."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path, *, chunk_size: int = DEFAULT_CHUNK_SIZE) -> str:
    """Empreinte SHA-256 hexadécimale d'un fichier (lecture par blocs)."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(chunk_size), b""):
            digest.update(block)
    return digest.hexdigest()


# --------------------------------------------------------------------------- #
# Découpage / encodage des chunks                                              #
# --------------------------------------------------------------------------- #


def split_bytes(data: bytes, chunk_size: int = DEFAULT_CHUNK_SIZE) -> list[bytes]:
    """Découpe ``data`` en blocs d'au plus ``chunk_size`` octets."""
    if chunk_size <= 0:
        raise ValueError("chunk_size doit être positif")
    return [data[i : i + chunk_size] for i in range(0, len(data), chunk_size)] or [b""]


def encode_chunk(index: int, data: bytes) -> dict[str, Any]:
    """Construit le payload d'un FILE_CHUNK (données en base64)."""
    return {"index": index, "data": base64.b64encode(data).decode("ascii")}


def decode_chunk(payload: dict[str, Any]) -> tuple[int, bytes]:
    """Extrait ``(index, données)`` d'un payload FILE_CHUNK."""
    try:
        index = int(payload["index"])
        data = base64.b64decode(payload["data"], validate=True)
    except (KeyError, ValueError, TypeError) as exc:
        raise FileTransferError(f"chunk invalide : {exc}") from exc
    return index, data


def build_offer(
    path: str | Path, *, name: str | None = None, chunk_size: int = DEFAULT_CHUNK_SIZE
) -> dict[str, Any]:
    """Construit le payload d'un FILE_OFFER pour un fichier local."""
    p = Path(path)
    data = p.read_bytes()
    return {
        "name": name or p.name,
        "size": len(data),
        "sha256": sha256_bytes(data),
        "chunk_size": chunk_size,
    }


def read_chunks(path: str | Path, chunk_size: int = DEFAULT_CHUNK_SIZE) -> Iterator[dict[str, Any]]:
    """Itère les payloads FILE_CHUNK d'un fichier local."""
    data = Path(path).read_bytes()
    for index, block in enumerate(split_bytes(data, chunk_size)):
        yield encode_chunk(index, block)


# --------------------------------------------------------------------------- #
# Réception : machine à états OFFER -> CHUNK* -> DONE                           #
# --------------------------------------------------------------------------- #


@dataclass
class IncomingFile:
    """État d'un fichier en cours de réception."""

    path: Path
    expected_size: int
    expected_sha256: str
    chunk_size: int
    buffer: bytearray = field(default_factory=bytearray)
    received_chunks: int = 0


class FileReceiver:
    """Réceptionne un fichier sous une racine autorisée, taille et SHA-256 contrôlés."""

    def __init__(self, root: str | Path, *, max_size: int = MAX_FILE_SIZE) -> None:
        self.root = Path(root).resolve()
        self.max_size = max_size

    def begin(self, offer: dict[str, Any]) -> IncomingFile:
        """Valide un FILE_OFFER et prépare la réception (chemin sûr, taille max)."""
        name = str(offer.get("name", "")).strip()
        if not name:
            raise FileTransferError("nom de fichier manquant dans l'offre")
        try:
            size = int(offer.get("size", -1))
        except (TypeError, ValueError) as exc:
            raise FileTransferError(f"taille invalide : {exc}") from exc
        if size < 0:
            raise FileTransferError("taille annoncée invalide")
        if size > self.max_size:
            raise FileTooLargeError(f"fichier de {size} octets > max {self.max_size}")
        chunk_size = int(offer.get("chunk_size", DEFAULT_CHUNK_SIZE))
        path = resolve_safe_path(self.root, name)
        return IncomingFile(
            path=path,
            expected_size=size,
            expected_sha256=str(offer.get("sha256", "")),
            chunk_size=chunk_size,
        )

    def accept_chunk(self, incoming: IncomingFile, payload: dict[str, Any]) -> None:
        """Ajoute un FILE_CHUNK au tampon en vérifiant qu'il ne dépasse pas la taille."""
        _, data = decode_chunk(payload)
        new_size = len(incoming.buffer) + len(data)
        if new_size > self.max_size or new_size > incoming.expected_size:
            raise FileTooLargeError("dépassement de la taille annoncée")
        incoming.buffer.extend(data)
        incoming.received_chunks += 1

    def finish(self, incoming: IncomingFile, *, write: bool = True) -> Path:
        """Vérifie taille et SHA-256, puis écrit le fichier sous la racine autorisée."""
        if len(incoming.buffer) != incoming.expected_size:
            raise FileTransferError(
                f"taille reçue {len(incoming.buffer)} != annoncée {incoming.expected_size}"
            )
        actual = sha256_bytes(bytes(incoming.buffer))
        if incoming.expected_sha256 and not hmac.compare_digest(actual, incoming.expected_sha256):
            raise ChecksumMismatchError("empreinte SHA-256 non concordante")
        if write:
            incoming.path.parent.mkdir(parents=True, exist_ok=True)
            incoming.path.write_bytes(bytes(incoming.buffer))
        return incoming.path
