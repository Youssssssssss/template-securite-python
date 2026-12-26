#!/usr/bin/env python3
"""Génère une petite autorité de certification locale pour LABCONSOLE.

Produit dans le dossier choisi :
  ca.crt / ca.key       autorité de certification (à garder secrète)
  server.crt / .key     certificat serveur (SAN : localhost, 127.0.0.1 + --san)
  agent.crt / .key      certificat client signé par la même CA

Le script utilise la commande `openssl` (OpenSSL 1.1.1+ ou 3.x).
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

KEY_BITS = "3072"
CA_DAYS = "3650"
LEAF_DAYS = "365"
DEFAULT_SANS = ["DNS:localhost", "IP:127.0.0.1"]


class CertError(Exception):
    """Erreur de génération des certificats."""


def _setup_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def find_openssl() -> str | None:
    exe = shutil.which("openssl")
    if exe:
        return exe
    candidates = [
        Path(r"C:\Program Files\Git\usr\bin\openssl.exe"),
        Path(r"C:\Program Files\Git\mingw64\bin\openssl.exe"),
        Path(r"C:\Program Files\Git\usr\local\bin\openssl.exe"),
        Path("/usr/bin/openssl"),
        Path("/usr/local/bin/openssl"),
        Path("/opt/homebrew/bin/openssl"),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return None


def _validate_san(value: str) -> str:
    if not isinstance(value, str) or ":" not in value:
        raise CertError(f"SAN invalide « {value} » : utiliser DNS:nom ou IP:adresse")
    kind, _, body = value.partition(":")
    kind = kind.strip().upper()
    body = body.strip()
    if not body or any(ch in body for ch in (",", " ", "\t", "\n", "\r")):
        raise CertError(f"SAN invalide « {value} »")
    if kind == "DNS":
        if not re.fullmatch(r"(?:\*\.)?[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", body):
            raise CertError(f"Nom DNS invalide dans « {value} »")
        return "DNS:" + body
    if kind == "IP":
        try:
            ip = ipaddress.ip_address(body)
        except ValueError as exc:
            raise CertError(f"Adresse IP invalide dans « {value} »") from exc
        return "IP:" + str(ip)
    raise CertError(f"Type de SAN inconnu dans « {value} » (attendu DNS ou IP)")


def _run(openssl: str, args: list[str], cwd: Path) -> str:
    try:
        proc = subprocess.run(
            [openssl, *args],
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise CertError(f"Impossible d'exécuter OpenSSL : {exc}") from exc
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        stdout = proc.stdout.decode("utf-8", errors="replace").strip()
        detail = stderr or stdout or f"code de sortie {proc.returncode}"
        raise CertError(f"OpenSSL a échoué ({' '.join(args[:2])}) : {detail}")
    return proc.stdout.decode("utf-8", errors="replace")


def generate_certificates(
    out_dir: str | os.PathLike[str],
    extra_sans: list[str] | None = None,
    *,
    force: bool = False,
    quiet: bool = False,
) -> Path:
    """Crée CA, certificat serveur et certificat agent dans `out_dir`."""

    openssl = find_openssl()
    if not openssl:
        raise CertError(
            "commande 'openssl' introuvable. Installez OpenSSL ou Git for Windows, "
            "ou ajoutez openssl au PATH."
        )

    out = Path(out_dir).expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)
    existing = [
        name for name in ("ca.key", "ca.crt", "server.key", "server.crt", "agent.key", "agent.crt")
        if (out / name).exists()
    ]
    if existing and not force:
        raise CertError(
            f"des certificats existent déjà dans {out} ({', '.join(existing)}). "
            "Utilisez --force pour les régénérer."
        )

    sans: list[str] = []
    for raw in [*DEFAULT_SANS, *(extra_sans or [])]:
        san = _validate_san(raw)
        if san not in sans:
            sans.append(san)
    san_line = ",".join(sans)

    server_cnf = (
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        f"subjectAltName={san_line}\n"
    )
    agent_cnf = (
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=clientAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
    )

    cleanup = ("server.ext", "agent.ext", "server.csr", "agent.csr", "ca.srl")
    try:
        for name in ("ca.key", "ca.crt", "server.key", "server.crt", "agent.key", "agent.crt", "ca.srl"):
            target = out / name
            if target.exists():
                target.unlink()
        (out / "server.ext").write_text(server_cnf, encoding="utf-8")
        (out / "agent.ext").write_text(agent_cnf, encoding="utf-8")

        _run(
            openssl,
            [
                "req", "-x509", "-newkey", f"rsa:{KEY_BITS}", "-sha256", "-nodes",
                "-days", CA_DAYS, "-keyout", "ca.key", "-out", "ca.crt",
                "-subj", "/CN=LABCONSOLE Root CA/O=LABCONSOLE",
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-addext", "subjectKeyIdentifier=hash",
            ],
            out,
        )
        _run(
            openssl,
            [
                "req", "-new", "-newkey", f"rsa:{KEY_BITS}", "-sha256", "-nodes",
                "-keyout", "server.key", "-out", "server.csr",
                "-subj", "/CN=labconsole-server/O=LABCONSOLE",
            ],
            out,
        )
        _run(
            openssl,
            [
                "x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
                "-CAcreateserial", "-out", "server.crt", "-days", LEAF_DAYS, "-sha256",
                "-extfile", "server.ext",
            ],
            out,
        )
        _run(
            openssl,
            [
                "req", "-new", "-newkey", f"rsa:{KEY_BITS}", "-sha256", "-nodes",
                "-keyout", "agent.key", "-out", "agent.csr",
                "-subj", "/CN=labconsole-agent/O=LABCONSOLE",
            ],
            out,
        )
        _run(
            openssl,
            [
                "x509", "-req", "-in", "agent.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
                "-CAserial", "ca.srl", "-out", "agent.crt", "-days", LEAF_DAYS, "-sha256",
                "-extfile", "agent.ext",
            ],
            out,
        )
        for leaf in ("server.crt", "agent.crt"):
            _run(openssl, ["verify", "-CAfile", "ca.crt", leaf], out)
    except Exception:
        raise
    finally:
        for name in cleanup:
            try:
                (out / name).unlink(missing_ok=True)
            except OSError:
                pass

    for key_name in ("ca.key", "server.key", "agent.key"):
        try:
            os.chmod(out / key_name, 0o600)
        except OSError:
            pass

    if not quiet:
        print(f"Certificats générés dans : {out}")
        print(f"SAN du certificat serveur : {san_line}")
        print("À copier sur le serveur : ca.crt, server.crt, server.key")
        print("À copier sur chaque agent : ca.crt, agent.crt, agent.key")
        print("ATTENTION : ne copiez jamais ca.key sur un poste agent.")
        print("Les clés privées doivent rester en dehors de tout dépôt Git.")
    return out


def main(argv: list[str] | None = None) -> int:
    _setup_stdio()
    parser = argparse.ArgumentParser(
        description="Génère les certificats TLS de LABCONSOLE (CA locale, serveur, agent)."
    )
    parser.add_argument("--out", default="certs", help="Dossier de sortie (défaut : certs)")
    parser.add_argument(
        "--san",
        action="append",
        default=[],
        metavar="TYPE:VALEUR",
        help="SAN supplémentaire du serveur, ex. --san IP:192.168.56.10 ou --san DNS:lab.local",
    )
    parser.add_argument("--force", action="store_true", help="Écrase des certificats existants")
    args = parser.parse_args(argv)
    try:
        generate_certificates(args.out, args.san, force=args.force)
    except CertError as exc:
        print(f"[erreur] {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
