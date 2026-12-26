#!/usr/bin/env python3
"""LABCONSOLE — agent de télésupport consenti.

À exécuter uniquement sur une machine de laboratoire dont vous êtes
propriétaire ou pour laquelle vous disposez d'une autorisation explicite.

L'agent :
  * reste visible dans un terminal et demande un consentement au démarrage ;
  * ne s'installe pas, ne persiste pas et ne se relance pas automatiquement ;
  * limite TOUTES les opérations de fichiers à une sandbox ;
  * n'exécute aucune commande shell système (bash/cmd) ;
  * n'enregistre jamais les frappes clavier ;
  * n'active la capture d'écran que si --allow-screenshot est fourni.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import hmac
import io
import locale
import os
import platform
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import protocol
from protocol import (
    CHUNK_SIZE,
    MAX_TRANSFER_BYTES,
    PROTOCOL_VERSION,
    SyncTransport,
    b64decode_strict,
    b64encode,
    human_size,
    is_hex64,
    make_proof,
)

SHELL_HELP = """Commandes du shell bac à sable (lecture seule) :
  pwd                          affiche le répertoire virtuel courant
  ls [chemin]                  liste un répertoire
  cd <répertoire>              change de répertoire (reste dans la sandbox)
  cat <fichier>                affiche un fichier texte (max 32 Ko)
  stat <chemin>                métadonnées d'un fichier ou dossier
  sha256 <fichier>             empreinte SHA-256 d'un fichier
  tree [chemin] [profondeur]   arborescence (profondeur 1 à 4, défaut 2)
  exit                         revient à la session agent

Aucune commande système (bash/cmd) n'est exécutée par ce shell.
"""

SANDBOX_CAT_LIMIT = 32 * 1024
SEARCH_LIMIT = 200
SEARCH_MAX_VISITED = 50_000
LS_LIMIT = 500
TREE_LIMIT = 200
MIN_TOKEN_LENGTH = 16


class AgentError(Exception):
    """Erreur destinée à l'utilisateur (message sûr à renvoyer au serveur)."""


class SandboxError(AgentError):
    """Chemin refusé ou opération impossible dans la sandbox."""


def _setup_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def _one_line(value: Any, limit: int = 300) -> str:
    text = str(value)
    out: list[str] = []
    for char in text[:limit]:
        if char == "\n":
            out.append("\\n")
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


def _os_error_text(exc: OSError) -> str:
    return str(exc.strerror or exc)


def platform_label() -> str:
    system = platform.system()
    if system == "Darwin":
        return "macOS"
    return system or "Inconnu"


class Sandbox:
    """Empêche toute sortie du dossier de laboratoire, y compris par symlink."""

    def __init__(self, root: str | os.PathLike[str]) -> None:
        self.root = Path(root).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def vpath(rel: str) -> str:
        return "/" if not rel else "/" + rel

    def resolve(self, raw: Any, base: str = "") -> tuple[Path, str]:
        """Résout un chemin relatif sous la racine.

        Les chemins absolus, les lecteurs Windows (C:), les deux-points et les
        caractères de contrôle sont refusés. Les « .. » sont acceptés seulement
        s'ils ne font pas sortir de la sandbox. Le résultat réel est vérifié
        après résolution des liens symboliques.
        """

        if not isinstance(raw, str):
            raise SandboxError("chemin invalide")
        text = raw.strip()
        if "\x00" in text:
            raise SandboxError("caractère interdit dans le chemin")
        text = text.replace("\\", "/")
        if text.startswith("/") or re.match(r"^[A-Za-z]:", text):
            raise SandboxError("chemin absolu interdit : utilisez un chemin relatif à la sandbox")

        parts = [part for part in base.split("/") if part]
        for part in text.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                if not parts:
                    raise SandboxError("sortie de la sandbox refusée")
                parts.pop()
                continue
            if ":" in part or any(ord(char) < 32 for char in part):
                raise SandboxError("nom de fichier interdit (':' ou caractère de contrôle)")
            parts.append(part)

        rel = "/".join(parts)
        candidate = self.root.joinpath(*parts) if parts else self.root
        try:
            real = candidate.resolve(strict=False)
        except OSError as exc:
            raise SandboxError(f"chemin invalide : {_os_error_text(exc)}") from exc
        try:
            real.relative_to(self.root)
        except ValueError as exc:
            raise SandboxError("accès refusé : le chemin sort de la sandbox") from exc
        return real, rel

    def resolve_file(self, raw: Any, base: str = "") -> tuple[Path, str]:
        real, rel = self.resolve(raw, base=base)
        if not real.exists():
            raise SandboxError(f"fichier introuvable : {raw}")
        if not real.is_file():
            raise SandboxError(f"n'est pas un fichier : {raw}")
        return real, rel

    def resolve_dir(self, raw: Any, base: str = "") -> tuple[Path, str]:
        real, rel = self.resolve(raw, base=base)
        if not real.exists():
            raise SandboxError(f"introuvable : {raw}")
        if not real.is_dir():
            raise SandboxError(f"n'est pas un dossier : {raw}")
        return real, rel


def capture_screenshot_png() -> tuple[bytes, int, int]:
    """Capture l'écran courant avec Pillow et renvoie (png, largeur, hauteur).

    Sur Linux, une session graphique (X11/XCB, ou Wayland avec les outils
    compatibles Pillow) est nécessaire. En environnement sans affichage,
    l'erreur est renvoyée proprement au serveur.
    """

    try:
        from PIL import ImageGrab
    except Exception as exc:  # Pillow absent ou cassé
        raise AgentError(
            "Pillow est requis pour la capture d'écran (pip install Pillow)."
        ) from exc
    try:
        kwargs: dict[str, Any] = {}
        if platform.system() == "Windows":
            kwargs["all_screens"] = True
        image = ImageGrab.grab(**kwargs)
        if image is None:
            raise AgentError("aucune image n'a pu être capturée")
        buffer = io.BytesIO()
        image.save(buffer, format="PNG")
        return buffer.getvalue(), int(image.width), int(image.height)
    except AgentError:
        raise
    except Exception as exc:
        raise AgentError(
            f"capture d'écran impossible sur cet agent ({type(exc).__name__}) : {_one_line(exc, 160)}"
        ) from exc


class LabAgent:
    """Logique de l'agent, indépendante du transport pour faciliter les tests."""

    def __init__(
        self,
        sandbox_root: str | os.PathLike[str],
        *,
        allow_screenshot: bool = False,
        screenshot_capture: Callable[[], tuple[bytes, int, int]] | None = None,
    ) -> None:
        self.sandbox = Sandbox(sandbox_root)
        self.allow_screenshot = allow_screenshot
        self._screenshot_capture = screenshot_capture or capture_screenshot_png
        self.shell_cwd = ""

    # ------------------------------------------------------------------ serve
    def serve(self, transport: SyncTransport) -> str:
        """Boucle de réception des requêtes. Renvoie 'bye' sur demande d'arrêt."""

        while True:
            frame = transport.recv()
            ftype = frame.get("type")
            if ftype != "req":
                raise protocol.ProtocolError("trame inattendue : requête attendue")
            req_id = frame.get("id")
            if isinstance(req_id, bool) or not isinstance(req_id, int) or req_id < 0:
                raise protocol.ProtocolError("identifiant de requête invalide")
            cmd = frame.get("cmd")
            if not isinstance(cmd, str) or len(cmd) > 64:
                raise protocol.ProtocolError("commande invalide")
            args = frame.get("args", {})
            if args is None:
                args = {}
            if not isinstance(args, dict):
                raise protocol.ProtocolError("arguments invalides")

            if cmd == "bye":
                transport.send(self._response(req_id, True, data={"message": "Au revoir"}))
                return "bye"

            if cmd == "upload":
                try:
                    data = self._handle_upload(req_id, args, transport)
                except AgentError as exc:
                    transport.send(self._response(req_id, False, error=str(exc)))
                except (ConnectionError, protocol.ProtocolError):
                    raise
                except Exception as exc:
                    traceback.print_exc()
                    transport.send(
                        self._response(req_id, False, error=f"erreur interne de l'agent ({type(exc).__name__})")
                    )
                else:
                    transport.send(self._response(req_id, True, data=data))
                continue

            try:
                data = self._dispatch(req_id, cmd, args, transport)
            except AgentError as exc:
                transport.send(self._response(req_id, False, error=str(exc)))
            except (ConnectionError, protocol.ProtocolError):
                raise
            except Exception as exc:
                traceback.print_exc()
                transport.send(
                    self._response(req_id, False, error=f"erreur interne de l'agent ({type(exc).__name__})")
                )
            else:
                transport.send(self._response(req_id, True, data=data))

    @staticmethod
    def _response(req_id: int, ok: bool, *, data: dict[str, Any] | None = None, error: str = "") -> dict[str, Any]:
        if ok:
            return {"type": "res", "id": req_id, "ok": True, "data": data or {}}
        return {"type": "res", "id": req_id, "ok": False, "error": _one_line(error or "erreur", 600)}

    def _dispatch(
        self, req_id: int, cmd: str, args: dict[str, Any], transport: SyncTransport
    ) -> dict[str, Any]:
        if cmd == "sysinfo":
            if args:
                raise AgentError("arguments inattendus pour sysinfo")
            return self._cmd_sysinfo()
        if cmd == "search":
            return self._cmd_search(args)
        if cmd == "download":
            return self._cmd_download(req_id, args, transport)
        if cmd == "screenshot":
            if args:
                raise AgentError("arguments inattendus pour screenshot")
            return self._cmd_screenshot(req_id, transport)
        if cmd == "shell":
            argv = args.get("argv")
            if (
                not isinstance(argv, list)
                or not argv
                or len(argv) > 8
                or not all(isinstance(item, str) and len(item) <= 300 for item in argv)
            ):
                raise AgentError("commande shell invalide")
            return {"output": self._run_shell(argv)}
        raise AgentError(f"commande inconnue : {_one_line(cmd, 40)}")

    # ---------------------------------------------------------------- system
    def _cmd_sysinfo(self) -> dict[str, Any]:
        ips: list[str] = []

        def add_ip(value: str) -> None:
            address = value.split("%", 1)[0].strip()
            if address and address not in ips and len(address) <= 64:
                ips.append(address)

        primary = self._primary_ip(socket.AF_INET) or self._primary_ip(socket.AF_INET6)
        if primary:
            add_ip(primary)
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None):
                try:
                    add_ip(str(info[4][0]))
                except (IndexError, TypeError):
                    continue
                if len(ips) >= 12:
                    break
        except OSError:
            pass
        return {
            "hostname": socket.gethostname(),
            "platform": platform_label(),
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "primary_ip": primary or "indisponible",
            "ips": ips,
            "network_output": self._network_output(),
        }

    @staticmethod
    def _primary_ip(family: int) -> str | None:
        target: tuple[str, int] = ("192.0.2.1", 9) if family == socket.AF_INET else ("2001:db8::1", 9)
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.connect(target)
                return str(sock.getsockname()[0])
        except OSError:
            return None

    @staticmethod
    def _network_output() -> str | None:
        """Sortie d'une commande réseau FIXE, sans shell ni entrée utilisateur."""

        system = platform.system()
        cmd: list[str] | None = None
        if system == "Windows":
            exe = shutil.which("ipconfig")
            if exe:
                cmd = [exe, "/all"]
        elif system == "Linux":
            exe = shutil.which("ip")
            if exe:
                cmd = [exe, "-brief", "address"]
            else:
                exe = shutil.which("ifconfig")
                if exe:
                    cmd = [exe, "-a"]
        elif system == "Darwin":
            exe = shutil.which("ifconfig")
            if exe:
                cmd = [exe, "-a"]
        if not cmd:
            return None
        try:
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        raw = proc.stdout or b""
        if not raw.strip():
            return None
        encodings: list[str] = []
        if system == "Windows":
            preferred = locale.getpreferredencoding(False)
            for enc in (preferred, "utf-8", "cp850", "cp437"):
                if enc and enc not in encodings:
                    encodings.append(enc)
        else:
            encodings = ["utf-8", locale.getpreferredencoding(False) or "utf-8"]
        text: str | None = None
        for enc in encodings:
            try:
                text = raw.decode(enc)
                break
            except (UnicodeDecodeError, LookupError):
                continue
        if text is None:
            text = raw.decode("utf-8", errors="replace")
        text = text.replace("\r\n", "\n").replace("\r", "\n").strip()
        if not text:
            return None
        if len(text) > 20_000:
            return text[:20_000] + "\n[... sortie tronquée ...]"
        return text

    # ---------------------------------------------------------------- search
    def _cmd_search(self, args: dict[str, Any]) -> dict[str, Any]:
        pattern = args.get("pattern")
        if not isinstance(pattern, str):
            raise AgentError("motif de recherche invalide")
        pattern = pattern.strip()
        if not pattern:
            raise AgentError("motif de recherche vide")
        if len(pattern) > 128:
            raise AgentError("motif de recherche trop long (128 caractères maximum)")
        if any(sep in pattern for sep in ("/", "\\", "\x00")):
            raise AgentError("le motif ne doit pas contenir de séparateur de chemin")
        if any(ord(char) < 32 for char in pattern):
            raise AgentError("caractère de contrôle interdit dans le motif")

        folded = pattern.casefold()
        results: list[dict[str, Any]] = []
        visited = 0
        truncated = False
        root = self.sandbox.root

        for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
            real_dir = Path(dirpath)
            kept: list[str] = []
            for name in sorted(dirnames, key=str.casefold):
                child = real_dir / name
                try:
                    if child.is_symlink():
                        continue
                except OSError:
                    continue
                kept.append(name)
            dirnames[:] = kept
            for name in sorted(filenames, key=str.casefold):
                full = real_dir / name
                try:
                    if full.is_symlink() or not full.is_file():
                        continue
                except OSError:
                    continue
                visited += 1
                if visited > SEARCH_MAX_VISITED:
                    truncated = True
                    break
                if not fnmatch.fnmatchcase(name.casefold(), folded):
                    continue
                try:
                    size = full.stat().st_size
                except OSError:
                    continue
                rel = full.relative_to(root).as_posix()
                results.append({"path": rel, "size": size})
                if len(results) >= SEARCH_LIMIT:
                    truncated = True
                    break
            if truncated:
                break

        return {"pattern": pattern, "results": results, "truncated": truncated}

    # ---------------------------------------------------- download/screenshot
    def _cmd_download(
        self, req_id: int, args: dict[str, Any], transport: SyncTransport
    ) -> dict[str, Any]:
        real, rel = self.sandbox.resolve_file(args.get("path"))
        try:
            size_on_disk = real.stat().st_size
        except OSError as exc:
            raise AgentError(f"fichier inaccessible : {_os_error_text(exc)}") from exc
        if size_on_disk > MAX_TRANSFER_BYTES:
            raise AgentError(
                f"fichier trop volumineux ({human_size(size_on_disk)}), limite {human_size(MAX_TRANSFER_BYTES)}"
            )
        try:
            handle = real.open("rb")
        except OSError as exc:
            raise AgentError(f"lecture impossible : {_os_error_text(exc)}") from exc
        hasher = hashlib.sha256()
        total = 0
        with handle:
            while True:
                try:
                    chunk = handle.read(CHUNK_SIZE)
                except OSError as exc:
                    raise AgentError(f"lecture impossible : {_os_error_text(exc)}") from exc
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_TRANSFER_BYTES:
                    raise AgentError("fichier trop volumineux : transfert interrompu")
                hasher.update(chunk)
                transport.send({"type": "chunk", "id": req_id, "data": b64encode(chunk)})
        return {"size": total, "sha256": hasher.hexdigest(), "path": rel}

    def _cmd_screenshot(self, req_id: int, transport: SyncTransport) -> dict[str, Any]:
        if not self.allow_screenshot:
            raise AgentError(
                "capture d'écran désactivée sur cet agent (relancez-le avec --allow-screenshot)"
            )
        try:
            raw, width, height = self._screenshot_capture()
        except AgentError:
            raise
        except Exception as exc:
            raise AgentError(
                f"capture d'écran impossible ({type(exc).__name__}) : {_one_line(exc, 160)}"
            ) from exc
        if not isinstance(raw, (bytes, bytearray)):
            raise AgentError("capture d'écran invalide (données binaires attendues)")
        raw = bytes(raw)
        if not raw:
            raise AgentError("capture d'écran vide")
        if len(raw) > MAX_TRANSFER_BYTES:
            raise AgentError("capture d'écran trop volumineuse")
        if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
            raise AgentError("format de capture inattendu (PNG attendu)")
        for offset in range(0, len(raw), CHUNK_SIZE):
            transport.send(
                {"type": "chunk", "id": req_id, "data": b64encode(raw[offset : offset + CHUNK_SIZE])}
            )
        return {
            "size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "width": int(width),
            "height": int(height),
            "format": "PNG",
        }

    # ---------------------------------------------------------------- upload
    def _handle_upload(
        self, req_id: int, args: dict[str, Any], transport: SyncTransport
    ) -> dict[str, Any]:
        error: str | None = None
        fh: Any = None
        tmp: Path | None = None
        dest: Path | None = None
        rel = ""
        expected_size = -1
        expected_hash = ""
        try:
            size = args.get("size")
            digest = args.get("sha256")
            if isinstance(size, bool) or not isinstance(size, int) or size < 0 or size > MAX_TRANSFER_BYTES:
                raise AgentError("taille de fichier invalide")
            if not isinstance(digest, str) or not is_hex64(digest):
                raise AgentError("empreinte SHA-256 invalide")
            expected_size = size
            expected_hash = digest
            real, rel = self.sandbox.resolve(args.get("path"))
            dest = real
            if not real.parent.exists():
                raise AgentError("le dossier de destination n'existe pas dans la sandbox")
            if not real.parent.is_dir():
                raise AgentError("le parent de la destination n'est pas un dossier")
            if real.exists() and not real.is_file():
                raise AgentError("la destination existe et n'est pas un fichier")
            fd, tmp_name = tempfile.mkstemp(prefix=".upload-", suffix=".part", dir=str(real.parent))
            tmp = Path(tmp_name)
            try:
                fh = os.fdopen(fd, "wb")
            except OSError:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
        except AgentError as exc:
            error = str(exc)
        except OSError as exc:
            error = f"préparation de l'upload impossible : {_os_error_text(exc)}"

        if error is not None:
            self._discard_upload(fh, tmp)
            fh = None
            tmp = None

        # Il faut toujours consommer le flux jusqu'à up_end pour garder le
        # protocole synchronisé, même si l'écriture a échoué.
        total = 0
        hasher = hashlib.sha256()
        try:
            while True:
                frame = transport.recv()
                if frame.get("id") != req_id:
                    raise protocol.ProtocolError("identifiant de trame incohérent pendant l'upload")
                ftype = frame.get("type")
                if ftype == "up_end":
                    break
                if ftype != "up_chunk":
                    raise protocol.ProtocolError("type de trame inattendu pendant l'upload")
                if error is not None:
                    continue
                try:
                    raw = b64decode_strict(frame.get("data"))
                except protocol.ProtocolError:
                    error = "flux d'upload invalide"
                    self._discard_upload(fh, tmp)
                    fh = None
                    tmp = None
                    continue
                total += len(raw)
                if total > expected_size:
                    error = f"taille d'upload dépassée (maximum annoncé : {expected_size} octets)"
                    self._discard_upload(fh, tmp)
                    fh = None
                    tmp = None
                    continue
                try:
                    if fh is None:
                        raise OSError("fichier temporaire indisponible")
                    fh.write(raw)
                except OSError as exc:
                    error = f"écriture impossible : {_os_error_text(exc)}"
                    self._discard_upload(fh, tmp)
                    fh = None
                    tmp = None
                    continue
                hasher.update(raw)
        except BaseException:
            # Connexion coupée ou trame incohérente : ne pas laisser de .part.
            self._discard_upload(fh, tmp)
            raise

        if error is not None:
            self._discard_upload(fh, tmp)
            raise AgentError(error)
        try:
            if fh is None or tmp is None or dest is None:
                raise AgentError("flux d'upload invalide")
            fh.flush()
            fh.close()
            fh = None
            if total != expected_size:
                raise AgentError(f"taille reçue incorrecte ({total} au lieu de {expected_size})")
            if hasher.hexdigest() != expected_hash:
                raise AgentError("empreinte SHA-256 incorrecte : fichier refusé")
            os.replace(tmp, dest)
            tmp = None
        except AgentError:
            self._discard_upload(fh, tmp)
            raise
        except OSError as exc:
            self._discard_upload(fh, tmp)
            raise AgentError(f"enregistrement impossible : {_os_error_text(exc)}") from exc

        return {"path": rel, "size": total, "sha256": expected_hash}

    @staticmethod
    def _discard_upload(fh: Any, tmp: Path | None) -> None:
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass
        if tmp is not None:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass

    # ----------------------------------------------------------- virtual shell
    def _run_shell(self, argv: list[str]) -> str:
        name = argv[0].strip().lower()
        args = argv[1:]
        if name == "help":
            if args:
                raise AgentError("usage : help")
            return SHELL_HELP
        if name == "pwd":
            if args:
                raise AgentError("usage : pwd")
            return self.sandbox.vpath(self.shell_cwd) + "\n"
        if name == "ls":
            if len(args) > 1:
                raise AgentError("usage : ls [chemin]")
            return self._shell_ls(args[0] if args else ".")
        if name == "cd":
            if len(args) != 1:
                raise AgentError("usage : cd <répertoire>")
            real, rel = self.sandbox.resolve(args[0], base=self.shell_cwd)
            if not real.exists():
                raise AgentError(f"répertoire introuvable : {args[0]}")
            if not real.is_dir():
                raise AgentError(f"n'est pas un répertoire : {args[0]}")
            self.shell_cwd = rel
            return f"Répertoire courant : {self.sandbox.vpath(rel)}\n"
        if name == "cat":
            if len(args) != 1:
                raise AgentError("usage : cat <fichier>")
            return self._shell_cat(args[0])
        if name == "stat":
            if len(args) != 1:
                raise AgentError("usage : stat <chemin>")
            return self._shell_stat(args[0])
        if name == "sha256":
            if len(args) != 1:
                raise AgentError("usage : sha256 <fichier>")
            return self._shell_sha256(args[0])
        if name == "tree":
            if len(args) > 2:
                raise AgentError("usage : tree [chemin] [profondeur]")
            target = args[0] if args else "."
            depth = 2
            if len(args) == 2:
                if not re.fullmatch(r"[1-4]", args[1]):
                    raise AgentError("profondeur invalide (entier de 1 à 4)")
                depth = int(args[1])
            return self._shell_tree(target, depth)
        raise AgentError(
            f"commande shell non autorisée : {_one_line(name, 40)}. Tapez 'help' pour la liste."
        )

    def _shell_ls(self, raw_path: str) -> str:
        real, rel = self.sandbox.resolve(raw_path, base=self.shell_cwd)
        if not real.exists():
            raise AgentError(f"introuvable : {raw_path}")
        if real.is_file():
            try:
                size = real.stat().st_size
            except OSError:
                size = None
            label = real.name
            return f"[F] {human_size(size) if size is not None else '?'}  {label}\n"
        if not real.is_dir():
            raise AgentError(f"n'est ni un fichier ni un dossier : {raw_path}")
        entries: list[tuple[str, str, int | None]] = []
        try:
            with os.scandir(real) as iterator:
                for entry in iterator:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            kind, size = "D", None
                        elif entry.is_symlink():
                            kind, size = "L", None
                        elif entry.is_file(follow_symlinks=False):
                            kind, size = "F", entry.stat(follow_symlinks=False).st_size
                        else:
                            kind, size = "?", None
                    except OSError:
                        kind, size = "?", None
                    entries.append((entry.name, kind, size))
        except OSError as exc:
            raise AgentError(f"lecture du dossier impossible : {_os_error_text(exc)}") from exc
        entries.sort(key=lambda item: (item[1] != "D", item[0].casefold()))
        truncated = len(entries) > LS_LIMIT
        entries = entries[:LS_LIMIT]
        lines = [f"Contenu de {self.sandbox.vpath(rel)} :"]
        if not entries:
            lines.append("  (vide)")
        for entry_name, kind, size in entries:
            if kind == "F":
                lines.append(f"  [F] {human_size(size) if size is not None else '?':>9}  {entry_name}")
            elif kind == "D":
                lines.append(f"  [D] {'':>9}  {entry_name}/")
            elif kind == "L":
                lines.append(f"  [L] {'':>9}  {entry_name} (lien non suivi)")
            else:
                lines.append(f"  [?] {'':>9}  {entry_name}")
        if truncated:
            lines.append(f"  [... liste tronquée à {LS_LIMIT} entrées ...]")
        return "\n".join(lines) + "\n"

    def _shell_cat(self, raw_path: str) -> str:
        real, _ = self.sandbox.resolve_file(raw_path, base=self.shell_cwd)
        try:
            with real.open("rb") as handle:
                raw = handle.read(SANDBOX_CAT_LIMIT + 1)
        except OSError as exc:
            raise AgentError(f"lecture impossible : {_os_error_text(exc)}") from exc
        if len(raw) > SANDBOX_CAT_LIMIT:
            raise AgentError("fichier trop volumineux pour cat (limite 32 Ko) ; utilisez download")
        if not raw:
            return "(fichier vide)\n"
        text = raw.decode("utf-8", errors="replace")
        return text if text.endswith("\n") else text + "\n"

    def _shell_stat(self, raw_path: str) -> str:
        real, rel = self.sandbox.resolve(raw_path, base=self.shell_cwd)
        if not real.exists():
            raise AgentError(f"introuvable : {raw_path}")
        try:
            stat_result = real.stat()
        except OSError as exc:
            raise AgentError(f"statistiques indisponibles : {_os_error_text(exc)}") from exc
        if real.is_dir():
            kind = "dossier"
        elif real.is_file():
            kind = "fichier"
        else:
            kind = "autre"
        modified = datetime.fromtimestamp(stat_result.st_mtime, tz=timezone.utc).isoformat(timespec="seconds")
        return (
            f"chemin : {self.sandbox.vpath(rel)}\n"
            f"type   : {kind}\n"
            f"taille : {stat_result.st_size} octets\n"
            f"modifié: {modified}\n"
        )

    def _shell_sha256(self, raw_path: str) -> str:
        real, rel = self.sandbox.resolve_file(raw_path, base=self.shell_cwd)
        try:
            size = real.stat().st_size
        except OSError as exc:
            raise AgentError(f"fichier inaccessible : {_os_error_text(exc)}") from exc
        if size > MAX_TRANSFER_BYTES:
            raise AgentError("fichier trop volumineux pour sha256")
        hasher = hashlib.sha256()
        total = 0
        try:
            with real.open("rb") as handle:
                while True:
                    chunk = handle.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_TRANSFER_BYTES:
                        raise AgentError("fichier trop volumineux pour sha256")
                    hasher.update(chunk)
        except OSError as exc:
            raise AgentError(f"lecture impossible : {_os_error_text(exc)}") from exc
        return f"{hasher.hexdigest()}  {self.sandbox.vpath(rel)}\n"

    def _shell_tree(self, raw_path: str, depth: int) -> str:
        real, rel = self.sandbox.resolve(raw_path, base=self.shell_cwd)
        if not real.exists():
            raise AgentError(f"introuvable : {raw_path}")
        if real.is_file():
            return self.sandbox.vpath(rel) + "\n"
        if not real.is_dir():
            raise AgentError(f"n'est ni un fichier ni un dossier : {raw_path}")
        label = self.sandbox.vpath(rel)
        lines = [label if label == "/" else label + "/"]
        state = {"count": 0, "truncated": False}

        def walk(directory: Path, prefix: str, level: int) -> None:
            if state["truncated"] or level > depth:
                return
            try:
                with os.scandir(directory) as iterator:
                    entries = list(iterator)
            except OSError:
                lines.append(prefix + "[illisible]")
                return

            def sort_key(entry: os.DirEntry[str]) -> tuple[bool, str]:
                try:
                    is_dir = entry.is_dir(follow_symlinks=False)
                except OSError:
                    is_dir = False
                return (not is_dir, entry.name.casefold())

            entries.sort(key=sort_key)
            for index, entry in enumerate(entries):
                if state["count"] >= TREE_LIMIT:
                    state["truncated"] = True
                    return
                last = index == len(entries) - 1
                connector = "`-- " if last else "|-- "
                try:
                    is_dir = entry.is_dir(follow_symlinks=False)
                except OSError:
                    is_dir = False
                try:
                    is_link = entry.is_symlink()
                except OSError:
                    is_link = False
                suffix = "/" if is_dir else ("@" if is_link else "")
                lines.append(prefix + connector + entry.name + suffix)
                state["count"] += 1
                if is_dir and not is_link and level < depth:
                    walk(Path(entry.path), prefix + ("    " if last else "|   "), level + 1)
                    if state["truncated"]:
                        return

        walk(real, "", 1)
        if state["truncated"]:
            lines.append(f"[... arborescence tronquée à {TREE_LIMIT} entrées ...]")
        return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Connexion TLS + authentification mutuelle
# --------------------------------------------------------------------------
def _client_ssl_context(certs_dir: Path) -> ssl.SSLContext:
    ca = certs_dir / "ca.crt"
    cert = certs_dir / "agent.crt"
    key = certs_dir / "agent.key"
    missing = [str(path) for path in (ca, cert, key) if not path.is_file()]
    if missing:
        raise AgentError("fichiers TLS manquants : " + ", ".join(missing))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    try:
        context.load_verify_locations(cafile=str(ca))
        context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    except (OSError, ssl.SSLError) as exc:
        raise AgentError(f"chargement des certificats impossible : {exc}") from exc
    return context


def _connect_and_auth(
    host: str, port: int, certs_dir: Path, token: str
) -> tuple[SyncTransport, str]:
    context = _client_ssl_context(certs_dir)
    raw_sock: socket.socket | None = None
    tls_sock: ssl.SSLSocket | None = None
    try:
        raw_sock = socket.create_connection((host, port), timeout=10)
        try:
            raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except OSError:
            pass
        tls_sock = context.wrap_socket(raw_sock, server_hostname=host)
        raw_sock = None  # le SSLSocket possède maintenant la socket sous-jacente
        tls_sock.settimeout(12)
        transport = SyncTransport(tls_sock)

        hello = transport.recv()
        if (
            hello.get("type") != "hello"
            or hello.get("version") != PROTOCOL_VERSION
            or not is_hex64(hello.get("nonce"))
        ):
            raise AgentError("réponse d'accueil du serveur invalide (version ou nonce)")
        server_nonce = hello["nonce"]

        agent_nonce = secrets.token_hex(32)
        agent_id = "agent-" + secrets.token_hex(4)
        proof = make_proof(token, "agent", server_nonce, agent_nonce, agent_id)
        transport.send(
            {
                "type": "auth",
                "version": PROTOCOL_VERSION,
                "agent_id": agent_id,
                "agent_nonce": agent_nonce,
                "hostname": socket.gethostname(),
                "platform": platform_label(),
                "proof": proof,
            }
        )
        reply = transport.recv()
        if reply.get("type") == "auth_error":
            reason = reply.get("reason")
            suffix = f" : {_one_line(reason, 160)}" if isinstance(reason, str) and reason else "."
            raise AgentError(f"authentification refusée par le serveur{suffix}")
        if (
            reply.get("type") != "auth_ok"
            or reply.get("version") != PROTOCOL_VERSION
            or reply.get("agent_id") != agent_id
        ):
            raise AgentError("réponse d'authentification invalide")
        server_proof = reply.get("proof")
        expected = make_proof(token, "server", server_nonce, agent_nonce, agent_id)
        if not is_hex64(server_proof) or not hmac.compare_digest(server_proof, expected):
            raise AgentError("le serveur n'a pas prouvé qu'il connaissait le jeton ; connexion refusée")

        tls_sock.settimeout(None)
        return transport, agent_id
    except ssl.SSLCertVerificationError as exc:
        _close_quietly(tls_sock, raw_sock)
        reason = exc.verify_message or str(exc)
        raise AgentError(
            f"certificat serveur refusé (nom d'hôte ou autorité de certification) : {reason}"
        ) from exc
    except AgentError:
        _close_quietly(tls_sock, raw_sock)
        raise
    except ssl.SSLError as exc:
        _close_quietly(tls_sock, raw_sock)
        raise AgentError(f"échec de la négociation TLS : {_one_line(exc, 200)}") from exc
    except socket.timeout as exc:
        _close_quietly(tls_sock, raw_sock)
        raise AgentError("délai dépassé lors de la connexion ou de l'authentification") from exc
    except ConnectionError as exc:
        _close_quietly(tls_sock, raw_sock)
        raise AgentError(f"connexion interrompue : {_one_line(exc, 200)}") from exc
    except OSError as exc:
        _close_quietly(tls_sock, raw_sock)
        raise AgentError(f"connexion impossible à {host}:{port} : {_one_line(exc, 200)}") from exc
    except protocol.ProtocolError as exc:
        _close_quietly(tls_sock, raw_sock)
        raise AgentError(f"protocole invalide : {_one_line(exc, 200)}") from exc


def _close_quietly(*sockets: socket.socket | None) -> None:
    for sock in sockets:
        if sock is None:
            continue
        try:
            sock.close()
        except OSError:
            pass


def _banner(sandbox_path: Path, allow_screenshot: bool) -> None:
    shot = (
        "activée (uniquement si le serveur la demande)"
        if allow_screenshot
        else "désactivée (option --allow-screenshot absente)"
    )
    print("=" * 68)
    print(" LABCONSOLE - Agent de télésupport consenti")
    print("-" * 68)
    print(" Cet agent n'est PAS furtif : sa fenêtre reste visible.")
    print(" Aucune persistance, aucun démarrage automatique, aucun keylogger.")
    print(" Toutes les opérations de fichiers restent dans la sandbox :")
    print(f"   {sandbox_path}")
    print(" Fonctions : infos système/réseau, recherche, download/upload,")
    print("             shell virtuel en lecture seule, capture d'écran.")
    print(f" Capture d'écran : {shot}.")
    print(" Quittez à tout moment avec Ctrl+C ; 'logout' est aussi disponible.")
    print(" N'utilisez cet outil que sur des machines que vous contrôlez ou")
    print(" pour lesquelles vous avez une autorisation écrite explicite.")
    print("=" * 68)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Agent LABCONSOLE de télésupport consenti (Windows/Linux)."
    )
    parser.add_argument("--host", required=True, help="Nom ou IP du serveur (doit correspondre au certificat)")
    parser.add_argument("--port", type=int, default=8443, help="Port TCP du serveur (défaut : 8443)")
    parser.add_argument("--certs", default="certs", help="Dossier contenant ca.crt, agent.crt, agent.key")
    parser.add_argument("--sandbox", default="agent_sandbox", help="Dossier de travail autorisé de l'agent")
    parser.add_argument(
        "--allow-screenshot",
        action="store_true",
        help="Autorise la capture d'écran à la demande du serveur (désactivée par défaut)",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Accepte le consentement sans invite (démonstration automatique en laboratoire)",
    )
    parser.add_argument(
        "--token-env",
        default="LAB_AGENT_TOKEN",
        help="Nom de la variable d'environnement contenant le jeton partagé",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    _setup_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("--port doit être compris entre 1 et 65535")

    token = os.environ.get(args.token_env, "")
    if len(token) < MIN_TOKEN_LENGTH:
        print(
            f"[agent] ERREUR : la variable d'environnement {args.token_env} est absente "
            f"ou trop courte ({MIN_TOKEN_LENGTH} caractères minimum).",
            file=sys.stderr,
        )
        return 2

    sandbox_path = Path(args.sandbox).expanduser().resolve()
    _banner(sandbox_path, bool(args.allow_screenshot))
    if not args.yes:
        try:
            answer = input("Taper OUI pour accepter et continuer : ")
        except (EOFError, KeyboardInterrupt):
            answer = ""
        if answer.strip().upper() != "OUI":
            print("[agent] Consentement refusé. Arrêt.")
            return 2

    certs_dir = Path(args.certs).expanduser().resolve()
    try:
        agent = LabAgent(sandbox_path, allow_screenshot=bool(args.allow_screenshot))
    except (AgentError, OSError) as exc:
        print(f"[agent] ERREUR : préparation de la sandbox impossible : {_one_line(exc, 300)}", file=sys.stderr)
        return 2

    print(f"[agent] Connexion à {args.host}:{args.port} (TLS 1.3, mTLS, jeton) ...", flush=True)
    transport: SyncTransport | None = None
    try:
        transport, agent_id = _connect_and_auth(args.host, args.port, certs_dir, token)
        print(
            f"[agent] Connecté. Identifiant technique : {agent_id}. "
            "En attente de demandes ; Ctrl+C pour arrêter.",
            flush=True,
        )
        reason = agent.serve(transport)
        if reason == "bye":
            print("[agent] Session terminée par le serveur. Arrêt.", flush=True)
            return 0
        return 0
    except AgentError as exc:
        print(f"[agent] ERREUR : {_one_line(exc, 500)}", file=sys.stderr)
        return 1
    except (ConnectionError, protocol.ProtocolError) as exc:
        print(f"[agent] Connexion interrompue : {_one_line(exc, 300)}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n[agent] Arrêt manuel demandé (Ctrl+C).", flush=True)
        return 130
    finally:
        if transport is not None:
            _close_quietly(transport.sock)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\n[agent] Arrêt manuel demandé.")
        raise SystemExit(130)
