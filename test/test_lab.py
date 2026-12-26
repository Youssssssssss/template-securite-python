"""Tests de LABCONSOLE.

Exécution depuis le dossier labconsole :
    python -m unittest discover -s tests -v

Les tests de bout en bout génèrent des certificats temporaires avec OpenSSL et
n'utilisent que la boucle locale. Aucune capture de l'écran réel n'est faite :
la capture est testée avec une image PNG synthétique injectée.
"""

from __future__ import annotations

import asyncio
import base64
import codecs
import contextlib
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import unittest
from collections import deque
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import make_certs  # noqa: E402
import protocol  # noqa: E402
from agent import AgentError, LabAgent, Sandbox, SandboxError  # noqa: E402
from protocol import CHUNK_SIZE, SyncTransport  # noqa: E402
from server import CommandError, LabServer, ServerConfig  # noqa: E402


# --------------------------------------------------------------------------
# Utilitaires
# --------------------------------------------------------------------------
def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


TEST_TMP_ROOT = ROOT / ".test-tmp"


def make_test_dir(prefix: str) -> Path:
    """Crée un dossier de test sous le projet (pas dans %TEMP%, parfois restreint)."""

    TEST_TMP_ROOT.mkdir(parents=True, exist_ok=True)
    # On évite tempfile.mkdtemp : sur Windows, son mode 0700 peut produire une
    # DACL plus restrictive que celle du dossier parent (utile en sandbox).
    for _ in range(20):
        candidate = TEST_TMP_ROOT / f"{prefix}{secrets.token_hex(6)}"
        try:
            candidate.mkdir()
            return candidate
        except FileExistsError:
            continue
    raise RuntimeError("impossible de créer un dossier de test unique")


def remove_test_dir(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)


def req(req_id: int, cmd: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"type": "req", "id": req_id, "cmd": cmd, "args": args or {}}


class FakeTransport(SyncTransport):
    """Transport en mémoire pour tester l'agent sans socket."""

    def __init__(self, frames: list[dict[str, Any]]) -> None:
        self.incoming = deque(frames)
        self.sent: list[dict[str, Any]] = []

    def recv(self) -> dict[str, Any]:
        return self.incoming.popleft()

    def send(self, obj: dict[str, Any]) -> None:
        self.sent.append(obj)


class Proc:
    """Processus interactif avec lecture continue de stdout/stderr fusionnés."""

    def __init__(self, args: list[str], cwd: Path, env: dict[str, str]) -> None:
        self.proc = subprocess.Popen(
            args,
            cwd=str(cwd),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        self._buf = ""
        self._cursor = 0
        self._cv = threading.Condition()
        self._eof = False
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self._thread = threading.Thread(target=self._reader, daemon=True)
        self._thread.start()

    def _reader(self) -> None:
        try:
            if self.proc.stdout is None:
                return
            fd = self.proc.stdout.fileno()
            while True:
                data = os.read(fd, 4096)
                if not data:
                    break
                text = self._decoder.decode(data)
                if text:
                    with self._cv:
                        self._buf += text
                        self._cv.notify_all()
        finally:
            tail = self._decoder.decode(b"", final=True)
            with self._cv:
                if tail:
                    self._buf += tail
                self._eof = True
                self._cv.notify_all()

    def send(self, line: str) -> None:
        if self.proc.stdin is None:
            raise AssertionError("stdin indisponible")
        try:
            self.proc.stdin.write((line + "\n").encode("utf-8"))
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise AssertionError(f"Impossible d'écrire sur stdin : {exc}") from exc

    def expect(self, pattern: str | re.Pattern[str], timeout: float = 12.0) -> str:
        rx = re.compile(pattern) if isinstance(pattern, str) else pattern
        deadline = time.monotonic() + timeout
        with self._cv:
            while True:
                match = rx.search(self._buf, self._cursor)
                if match:
                    segment = self._buf[self._cursor : match.start()]
                    self._cursor = match.end()
                    return segment
                if self._eof:
                    segment = self._buf[self._cursor :]
                    self._cursor = len(self._buf)
                    raise AssertionError(
                        f"Flux terminé avant {rx.pattern!r}. Dernière sortie :\n{segment}"
                    )
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    segment = self._buf[self._cursor :]
                    raise AssertionError(
                        f"Délai dépassé en attendant {rx.pattern!r}. Dernière sortie :\n{segment}"
                    )
                self._cv.wait(min(remaining, 0.1))

    def command(self, line: str, prompt: str, timeout: float = 15.0) -> str:
        self.send(line)
        return self.expect(re.escape(prompt), timeout=timeout)

    def tail(self) -> str:
        with self._cv:
            return self._buf[self._cursor :]

    def wait_exit(self, timeout: float = 10.0) -> int:
        self.proc.wait(timeout=timeout)
        self._thread.join(timeout=3)
        return int(self.proc.returncode)

    def close(self) -> None:
        if self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except Exception:
                try:
                    self.proc.kill()
                    self.proc.wait(timeout=5)
                except Exception:
                    pass
        for stream in (self.proc.stdin, self.proc.stdout):
            try:
                if stream is not None:
                    stream.close()
            except Exception:
                pass
        self._thread.join(timeout=2)


# --------------------------------------------------------------------------
# Tests unitaires
# --------------------------------------------------------------------------
class ProtocolTests(unittest.TestCase):
    def test_proof_is_bound_to_role_and_nonces(self) -> None:
        token = "jeton-de-test-tres-solide-0123456789"
        agent_nonce = "a" * 64
        server_nonce = "b" * 64
        proof_agent = protocol.make_proof(token, "agent", server_nonce, agent_nonce, "agent-1")
        proof_server = protocol.make_proof(token, "server", server_nonce, agent_nonce, "agent-1")
        self.assertEqual(len(proof_agent), 64)
        self.assertNotEqual(proof_agent, proof_server)
        self.assertNotEqual(
            proof_agent,
            protocol.make_proof("autre-jeton-0123456789", "agent", server_nonce, agent_nonce, "agent-1"),
        )
        self.assertNotEqual(
            proof_agent,
            protocol.make_proof(token, "agent", server_nonce, "c" * 64, "agent-1"),
        )

    def test_frame_roundtrip_and_limits(self) -> None:
        obj = {"type": "res", "id": 3, "ok": True, "data": {"texte": "éàü"}}
        raw = protocol.encode_frame(obj)
        self.assertEqual(protocol.decode_frame(raw[4:]), obj)
        with self.assertRaises(protocol.ProtocolError):
            protocol.encode_frame({"type": "chunk", "data": "x" * protocol.MAX_FRAME})
        with self.assertRaises(protocol.ProtocolError):
            protocol.b64decode_strict("!!!pas-du-base64!!!")


class SandboxTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = make_test_dir("sandbox-")
        self.root = self.base / "sandbox"
        (self.root / "docs").mkdir(parents=True)
        (self.root / "hello.txt").write_text("bonjour\n", encoding="utf-8")
        (self.root / "docs" / "notes.txt").write_text("notes\n", encoding="utf-8")
        self.outside = self.base / "outside.txt"
        self.outside.write_text("secret hors sandbox\n", encoding="utf-8")
        self.sandbox = Sandbox(self.root)

    def tearDown(self) -> None:
        remove_test_dir(self.base)

    def test_relative_path_and_internal_parent_are_allowed(self) -> None:
        real, rel = self.sandbox.resolve("docs/../hello.txt")
        self.assertEqual(rel, "hello.txt")
        self.assertEqual(real, (self.root / "hello.txt").resolve())
        real_docs, rel_docs = self.sandbox.resolve(".", base="docs")
        self.assertEqual(rel_docs, "docs")
        self.assertEqual(real_docs, (self.root / "docs").resolve())
        real_parent, rel_parent = self.sandbox.resolve("../hello.txt", base="docs")
        self.assertEqual(rel_parent, "hello.txt")
        self.assertEqual(real_parent, (self.root / "hello.txt").resolve())

    def test_escapes_are_rejected(self) -> None:
        bad_paths = [
            "../outside.txt",
            "..",
            "docs/../../outside.txt",
            "/etc/passwd",
            r"C:\Windows\win.ini",
            "C:outside.txt",
            r"\\serveur\partage\fichier",
            "docs/a:b.txt",
            "docs/a\nb.txt",
            "docs/\x00x",
        ]
        for bad in bad_paths:
            with self.subTest(path=bad):
                with self.assertRaises(SandboxError):
                    self.sandbox.resolve(bad)

    def test_symlink_escape_is_rejected(self) -> None:
        link = self.root / "lien"
        try:
            link.symlink_to(self.outside)
        except (OSError, NotImplementedError):
            self.skipTest("création de lien symbolique non autorisée sur cette machine")
        with self.assertRaises(SandboxError):
            self.sandbox.resolve_file("lien")


class AgentUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = make_test_dir("agent-")
        self.root = self.base / "sandbox"
        (self.root / "docs").mkdir(parents=True)

    def tearDown(self) -> None:
        remove_test_dir(self.base)

    def test_screenshot_disabled_then_fake_capture_is_chunked(self) -> None:
        fake_png = b"\x89PNG\r\n\x1a\n" + b"fausse-image-" * 80
        disabled = LabAgent(self.root)
        transport = FakeTransport([req(1, "screenshot"), req(2, "bye")])
        disabled.serve(transport)
        first = transport.sent[0]
        self.assertFalse(first["ok"])
        self.assertIn("désactivée", first["error"])

        enabled = LabAgent(
            self.root,
            allow_screenshot=True,
            screenshot_capture=lambda: (fake_png, 800, 600),
        )
        transport = FakeTransport([req(1, "screenshot"), req(2, "bye")])
        enabled.serve(transport)
        chunks = [frame for frame in transport.sent if frame["type"] == "chunk"]
        self.assertEqual(len(chunks), 1)
        assembled = b"".join(base64.b64decode(frame["data"]) for frame in chunks)
        self.assertEqual(assembled, fake_png)
        result = next(frame for frame in transport.sent if frame["type"] == "res" and frame["id"] == 1)
        self.assertTrue(result["ok"])
        self.assertEqual(result["data"]["size"], len(fake_png))
        self.assertEqual(result["data"]["sha256"], hashlib.sha256(fake_png).hexdigest())
        self.assertEqual(result["data"]["width"], 800)
        self.assertEqual(result["data"]["height"], 600)

    def _upload_frames(self, data: bytes, *, digest: str | None = None, declared_size: int | None = None) -> list[dict[str, Any]]:
        actual_digest = digest if digest is not None else hashlib.sha256(data).hexdigest()
        frames: list[dict[str, Any]] = [
            req(
                7,
                "upload",
                {
                    "path": "docs/recu.bin",
                    "size": len(data) if declared_size is None else declared_size,
                    "sha256": actual_digest,
                },
            )
        ]
        for offset in range(0, len(data), CHUNK_SIZE):
            frames.append(
                {"type": "up_chunk", "id": 7, "data": base64.b64encode(data[offset : offset + CHUNK_SIZE]).decode("ascii")}
            )
        frames.append({"type": "up_end", "id": 7})
        frames.append(req(8, "bye"))
        return frames

    def test_upload_multichunk_success(self) -> None:
        data = bytes((index * 37) % 256 for index in range(CHUNK_SIZE * 2 + 123))
        agent = LabAgent(self.root)
        transport = FakeTransport(self._upload_frames(data))
        agent.serve(transport)
        result = next(frame for frame in transport.sent if frame["type"] == "res" and frame["id"] == 7)
        self.assertTrue(result["ok"], result)
        self.assertEqual((self.root / "docs" / "recu.bin").read_bytes(), data)
        leftovers = list((self.root / "docs").glob(".upload-*"))
        self.assertEqual(leftovers, [])

    def test_upload_bad_hash_is_rejected_without_leftovers(self) -> None:
        data = b"contenu refuse" * 100
        agent = LabAgent(self.root)
        transport = FakeTransport(self._upload_frames(data, digest="0" * 64))
        agent.serve(transport)
        result = next(frame for frame in transport.sent if frame["type"] == "res" and frame["id"] == 7)
        self.assertFalse(result["ok"])
        self.assertIn("empreinte", result["error"].lower())
        self.assertFalse((self.root / "docs" / "recu.bin").exists())
        self.assertEqual(list(self.root.rglob(".upload-*")), [])

    def test_upload_oversize_is_rejected_and_stream_stays_usable(self) -> None:
        data = b"trop-long-" * 50
        agent = LabAgent(self.root)
        transport = FakeTransport(self._upload_frames(data, declared_size=len(data) - 10))
        agent.serve(transport)
        result = next(frame for frame in transport.sent if frame["type"] == "res" and frame["id"] == 7)
        self.assertFalse(result["ok"])
        self.assertIn("dépassée", result["error"])
        self.assertFalse((self.root / "docs" / "recu.bin").exists())
        bye = next(frame for frame in transport.sent if frame["type"] == "res" and frame["id"] == 8)
        self.assertTrue(bye["ok"], "le flux doit rester synchronisé après le rejet")

    def test_search_stays_inside_sandbox(self) -> None:
        (self.root / "docs" / "a.txt").write_text("a", encoding="utf-8")
        (self.base / "dehors.txt").write_text("dehors", encoding="utf-8")
        agent = LabAgent(self.root)
        transport = FakeTransport([req(1, "search", {"pattern": "*.txt"}), req(2, "bye")])
        agent.serve(transport)
        result = next(frame for frame in transport.sent if frame["type"] == "res" and frame["id"] == 1)
        self.assertTrue(result["ok"])
        paths = {item["path"] for item in result["data"]["results"]}
        self.assertEqual(paths, {"docs/a.txt"})


class _ScreenshotConn:
    """Fausse connexion agent : fournit une capture synthétique au serveur."""

    def __init__(self, png: bytes, *, corrupt_hash: bool = False) -> None:
        self.png = png
        self.corrupt_hash = corrupt_hash
        self.session = 9

    async def request(self, cmd: str, args: dict[str, Any] | None = None, *, on_chunk: Any = None, timeout: float = 0) -> dict[str, Any]:
        if cmd != "screenshot" or on_chunk is None:
            raise AssertionError("requête screenshot attendue avec un callback de morceaux")
        for offset in range(0, len(self.png), CHUNK_SIZE):
            on_chunk(self.png[offset : offset + CHUNK_SIZE])
        digest = "0" * 64 if self.corrupt_hash else hashlib.sha256(self.png).hexdigest()
        return {
            "size": len(self.png),
            "sha256": digest,
            "width": 640,
            "height": 480,
            "format": "PNG",
        }


class ServerUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = make_test_dir("server-")
        self.config = ServerConfig(
            bind_host="127.0.0.1",
            port=1,
            certs_dir=self.base / "certs",
            token="jeton-de-test-0123456789-0123456789",
            received_dir=self.base / "received",
            shared_dir=self.base / "shared",
            log_file=self.base / "logs" / "audit.jsonl",
        )
        self.server = LabServer(self.config)

    def tearDown(self) -> None:
        remove_test_dir(self.base)

    def test_screenshot_pipeline_with_synthetic_png(self) -> None:
        png = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 10
        with contextlib.redirect_stdout(io.StringIO()) as output:
            asyncio.run(self.server._cmd_screenshot(_ScreenshotConn(png)))
        shot_dir = self.base / "received" / "screenshots"
        files = list(shot_dir.glob("*.png"))
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].read_bytes(), png)
        self.assertIn("Capture d'écran enregistrée", output.getvalue())
        self.assertIn("640x480", output.getvalue())
        self.assertIn("SHA-256 vérifié", output.getvalue())
        self.assertEqual(list(shot_dir.glob("*.part")), [])

        # Une empreinte incorrecte est refusée et ne publie rien.
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(CommandError):
                asyncio.run(self.server._cmd_screenshot(_ScreenshotConn(png, corrupt_hash=True)))
        self.assertEqual(len(list(shot_dir.glob("*.png"))), 1)
        self.assertEqual(list(shot_dir.glob("*.part")), [])

        # Un fichier qui n'est pas un PNG est refusé et son .part est supprimé.
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(CommandError):
                asyncio.run(self.server._cmd_screenshot(_ScreenshotConn(b"pas-un-png")))
        self.assertEqual(len(list(shot_dir.glob("*.png"))), 1)
        self.assertEqual(list(shot_dir.glob("*.part")), [])


# --------------------------------------------------------------------------
# Tests de bout en bout (processus réels, boucle locale uniquement)
# --------------------------------------------------------------------------
class E2EBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._cert_tmp = make_test_dir("certs-")
        cls.certs = cls._cert_tmp / "certs"
        with contextlib.redirect_stdout(io.StringIO()):
            make_certs.generate_certificates(cls.certs, quiet=True)

    @classmethod
    def tearDownClass(cls) -> None:
        remove_test_dir(cls._cert_tmp)

    def setUp(self) -> None:
        self.tmp = make_test_dir("e2e-")
        self.procs: list[Proc] = []
        self.token = secrets.token_urlsafe(32)
        self.port = free_port()

    def tearDown(self) -> None:
        for proc in reversed(self.procs):
            proc.close()
        remove_test_dir(self.tmp)

    def _env(self, token: str) -> dict[str, str]:
        env = os.environ.copy()
        env["LAB_AGENT_TOKEN"] = token
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        return env

    def launch(self, args: list[Any], env: dict[str, str]) -> Proc:
        proc = Proc([sys.executable, "-u", *[str(arg) for arg in args]], cwd=ROOT, env=env)
        self.procs.append(proc)
        return proc

    def launch_server(
        self,
        *,
        base: Path | None = None,
        token: str | None = None,
        bind: str = "127.0.0.1",
        port: int | None = None,
        certs: Path | None = None,
        extra: list[str] | None = None,
    ) -> Proc:
        base = base or self.tmp
        args: list[Any] = [
            ROOT / "server.py",
            "--bind", bind,
            "--port", port or self.port,
            "--certs", certs or self.certs,
            "--received", base / "received",
            "--shared", base / "shared",
            "--log", base / "logs" / "audit.jsonl",
            *(extra or []),
        ]
        server = self.launch(args, self._env(token or self.token))
        server.expect("lab > ")
        return server

    def launch_agent(
        self,
        sandbox: Path,
        *,
        token: str | None = None,
        host: str = "127.0.0.1",
        port: int | None = None,
        certs: Path | None = None,
        extra: list[str] | None = None,
        yes: bool = True,
    ) -> Proc:
        args: list[Any] = [
            ROOT / "agent.py",
            "--host", host,
            "--port", port or self.port,
            "--certs", certs or self.certs,
            "--sandbox", sandbox,
            *(extra or []),
        ]
        if yes:
            args.append("--yes")
        return self.launch(args, self._env(token if token is not None else self.token))

    def wait_for_session(self, server: Proc, needle: str, *, timeout: float = 12.0) -> str:
        deadline = time.monotonic() + timeout
        last = ""
        while time.monotonic() < deadline:
            last = server.command("sessions", "lab > ", timeout=5)
            if needle in last:
                return last
            time.sleep(0.1)
        raise AssertionError(f"Session {needle!r} jamais apparue. Dernière sortie :\n{last}")

    def wait_for_absence(self, server: Proc, needle: str, *, timeout: float = 10.0) -> str:
        deadline = time.monotonic() + timeout
        last = ""
        while time.monotonic() < deadline:
            last = server.command("sessions", "lab > ", timeout=5)
            if needle not in last:
                return last
            time.sleep(0.1)
        raise AssertionError(f"Session {needle!r} toujours présente. Dernière sortie :\n{last}")


class E2EWorkflowTests(E2EBase):
    def test_full_consented_support_workflow(self) -> None:
        base = self.tmp
        shared = base / "shared"
        (shared / "sub").mkdir(parents=True)
        (shared / "upload.txt").write_text("fichier à envoyer\n", encoding="utf-8")
        nested = bytes(range(256)) * 10
        (shared / "sub" / "nested.bin").write_bytes(nested)
        (base / "outside.txt").write_text("hors sandbox\n", encoding="utf-8")

        sandbox1 = base / "sandbox1"
        (sandbox1 / "docs" / "sous").mkdir(parents=True)
        (sandbox1 / "hello.txt").write_text("bonjour lab\n", encoding="utf-8")
        notes = "note de cours\n"
        (sandbox1 / "docs" / "notes.txt").write_text(notes, encoding="utf-8")
        notes_bytes = (sandbox1 / "docs" / "notes.txt").read_bytes()
        (sandbox1 / "docs" / "sous" / "deep.txt").write_text("profond\n", encoding="utf-8")
        (sandbox1 / "other.log").write_text("log\n", encoding="utf-8")
        sandbox2 = base / "sandbox2"
        sandbox2.mkdir()
        (sandbox2 / "second.txt").write_text("deuxième agent\n", encoding="utf-8")

        server = self.launch_server()

        out = server.command("help", "lab > ")
        self.assertIn("sessions", out)
        self.assertIn("interact <id>", out)
        out = server.command("sessions", "lab > ")
        self.assertIn("Aucun agent connecté", out)

        agent1 = self.launch_agent(sandbox1)
        agent1.expect(r"\[agent\] Connect")
        listing = self.wait_for_session(server, "Agent 1 - ")
        self.assertRegex(listing, r"Agent 1 - (Windows|Linux|macOS)")
        self.assertIn("hôte=", listing)

        server.send("interact 1")
        out = server.expect(re.escape("lab agent 1 > "), timeout=5)
        self.assertIn("Session avec l'agent 1", out)
        prompt = "lab agent 1 > "

        out = server.command("help", prompt)
        for word in ("ipconfig", "search", "download", "upload", "screenshot", "shell", "logout"):
            self.assertIn(word, out)

        out = server.command("ipconfig", prompt, timeout=20)
        self.assertIn("Poste", out)
        self.assertIn("IP principale", out)
        self.assertIn("Système", out)
        self.assertNotIn("indisponible", out.split("IP principale :", 1)[-1].splitlines()[0])

        out = server.command("search *.txt", prompt)
        self.assertIn("hello.txt", out)
        self.assertIn("docs/notes.txt", out)
        self.assertIn("docs/sous/deep.txt", out)
        self.assertNotIn("other.log", out)
        self.assertNotIn("second.txt", out)
        self.assertNotIn("outside.txt", out)

        out = server.command("search ../*", prompt)
        self.assertIn("[agent] Erreur", out)
        self.assertIn("séparateur", out)

        # --- download : agent -> serveur, avec vérification d'intégrité
        out = server.command("download hello.txt", prompt, timeout=20)
        self.assertIn("Téléchargé", out)
        self.assertIn("SHA-256 vérifié", out)
        received = sorted((base / "received").glob("*hello.txt"))
        self.assertEqual(len(received), 1, out)
        self.assertEqual(received[0].read_text(encoding="utf-8"), "bonjour lab\n")

        out = server.command("download docs/notes.txt", prompt, timeout=20)
        self.assertIn("Téléchargé", out)
        received_notes = sorted((base / "received").glob("*notes.txt"))
        self.assertEqual(len(received_notes), 1, out)
        self.assertEqual(received_notes[0].read_text(encoding="utf-8"), notes)

        out = server.command("download ../outside.txt", prompt)
        self.assertIn("[agent] Erreur", out)
        self.assertIn("refus", out)
        self.assertEqual(list((base / "received").glob("*outside*")), [])

        out = server.command("download C:/Windows/win.ini", prompt)
        self.assertIn("[agent] Erreur", out)
        self.assertIn("absolu", out)

        out = server.command("search notexist*", prompt)
        self.assertIn("0 résultat(s)", out)

        # --- upload : serveur -> agent
        out = server.command("upload upload.txt docs/envoye.txt", prompt, timeout=20)
        self.assertIn("Envoyé", out)
        self.assertEqual((sandbox1 / "docs" / "envoye.txt").read_text(encoding="utf-8"), "fichier à envoyer\n")

        out = server.command("upload sub/nested.bin", prompt, timeout=20)
        self.assertIn("Envoyé", out)
        self.assertEqual((sandbox1 / "nested.bin").read_bytes(), nested)
        self.assertEqual(list(sandbox1.rglob(".upload-*")), [])

        out = server.command("upload ../outside.txt", prompt)
        self.assertIn("[erreur]", out)
        self.assertIn("interdit", out)

        out = server.command("upload upload.txt ../evade.txt", prompt)
        self.assertIn("[agent] Erreur", out)
        self.assertIn("refus", out)
        self.assertFalse((base / "evade.txt").exists())

        out = server.command("upload upload.txt absent/x.txt", prompt)
        self.assertIn("[agent] Erreur", out)
        self.assertIn("dossier", out)
        self.assertEqual(list(sandbox1.rglob(".upload-*")), [])

        out = server.command("screenshot", prompt)
        self.assertIn("[agent] Erreur", out)
        self.assertIn("désactivée", out)
        self.assertEqual(list((base / "received" / "screenshots").glob("*.png")), [])

        # --- shell virtuel en lecture seule
        shell_prompt = "lab agent 1 (shell) > "
        server.send("shell")
        out = server.expect(re.escape(shell_prompt), timeout=5)
        self.assertIn("Mode shell bac à sable", out)

        out = server.command("help", shell_prompt)
        self.assertIn("Aucune commande système", out)
        self.assertIn("sha256", out)

        out = server.command("pwd", shell_prompt)
        self.assertEqual(out.strip(), "/")
        out = server.command("ls", shell_prompt)
        self.assertIn("hello.txt", out)
        self.assertIn("docs/", out)
        self.assertIn("[D]", out)

        out = server.command("cd docs", shell_prompt)
        self.assertIn("Répertoire courant : /docs", out)
        out = server.command("pwd", shell_prompt)
        self.assertEqual(out.strip(), "/docs")
        out = server.command("cat notes.txt", shell_prompt)
        self.assertIn("note de cours", out)

        out = server.command("cat ../../outside.txt", shell_prompt)
        self.assertIn("[agent] Erreur", out)
        self.assertIn("refus", out)
        out = server.command("pwd", shell_prompt)
        self.assertEqual(out.strip(), "/docs")

        out = server.command("ls ..", shell_prompt)
        self.assertIn("hello.txt", out)
        out = server.command("sha256 notes.txt", shell_prompt)
        self.assertIn(hashlib.sha256(notes_bytes).hexdigest(), out)
        out = server.command("stat notes.txt", shell_prompt)
        self.assertIn("fichier", out)
        self.assertIn(f"{len(notes_bytes)} octets", out)

        out = server.command("cd ..", shell_prompt)
        self.assertIn("Répertoire courant : /", out)
        out = server.command("cd ..", shell_prompt)
        self.assertIn("[agent] Erreur", out)

        out = server.command("tree . 3", shell_prompt)
        self.assertIn("docs/", out)
        self.assertIn("notes.txt", out)
        self.assertIn("deep.txt", out)

        out = server.command("rm hello.txt", shell_prompt)
        self.assertIn("[agent] Erreur", out)
        self.assertIn("non autorisée", out)
        self.assertTrue((sandbox1 / "hello.txt").exists())

        out = server.command("cd docs", shell_prompt)
        self.assertIn("/docs", out)
        out = server.command("cat notes.txt", shell_prompt)
        self.assertIn("note de cours", out)
        out = server.command("exit", prompt)
        self.assertEqual(out, "")

        out = server.command("rm -rf /", prompt)
        self.assertIn("Commande inconnue", out)
        self.assertIn("help", out)
        self.assertTrue((sandbox1 / "hello.txt").exists())

        out = server.command("exit", "lab > ")
        self.assertEqual(out, "")

        # --- deuxième agent : sessions simultanées et sandboxes isolées
        agent2 = self.launch_agent(sandbox2)
        agent2.expect(r"\[agent\] Connect")
        listing = self.wait_for_session(server, "Agent 2 - ")
        self.assertIn("Agent 1 - ", listing)
        self.assertIn("Agent 2 - ", listing)
        self.assertIn("Sessions actives (2)", listing)

        server.send("interact 2")
        server.expect(re.escape("lab agent 2 > "), timeout=5)
        prompt2 = "lab agent 2 > "
        out = server.command("search *", prompt2)
        self.assertIn("second.txt", out)
        self.assertNotIn("hello.txt", out)
        self.assertNotIn("notes.txt", out)
        out = server.command("download second.txt", prompt2, timeout=20)
        self.assertIn("Téléchargé", out)
        second_files = sorted((base / "received").glob("*second.txt"))
        self.assertEqual(len(second_files), 1, out)
        self.assertEqual(second_files[0].read_text(encoding="utf-8"), "deuxième agent\n")
        out = server.command("exit", "lab > ")
        self.assertEqual(out, "")

        # --- logout propre du premier agent
        server.send("interact 1")
        server.expect(re.escape(prompt), timeout=5)
        out = server.command("logout", "lab > ")
        self.assertIn("déconnecté (logout)", out)
        self.assertEqual(agent1.wait_exit(timeout=8), 0)
        out = server.command("sessions", "lab > ")
        self.assertNotIn("Agent 1 - ", out)
        self.assertIn("Agent 2 - ", out)
        out = server.command("interact 1", "lab > ")
        self.assertIn("introuvable", out)

        # --- coupure brutale du second agent : le serveur reste opérationnel
        agent2.proc.kill()
        self.assertEqual(agent2.wait_exit(timeout=5), 1)
        listing = self.wait_for_absence(server, "Agent 2 - ")
        self.assertIn("Aucun agent connecté", listing)
        out = server.command("interact 2", "lab > ")
        self.assertIn("introuvable", out)
        out = server.command("help", "lab > ")
        self.assertIn("journal", out)

        out = server.command("journal 100", "lab > ")
        self.assertIn("agent_connected", out)
        self.assertIn("agent_disconnected", out)
        self.assertIn("command", out)
        self.assertIn("command=", out)
        self.assertNotIn(self.token, out)

        audit_path = base / "logs" / "audit.jsonl"
        self.assertTrue(audit_path.is_file())
        audit_text = audit_path.read_text(encoding="utf-8")
        self.assertNotIn(self.token, audit_text)
        actions = []
        for line in audit_text.splitlines():
            entry = json.loads(line)
            actions.append(entry["action"])
        self.assertIn("server_started", actions)
        self.assertIn("agent_connected", actions)
        self.assertIn("agent_disconnected", actions)
        self.assertIn("command", actions)
        self.assertNotIn("server_stopped", actions)

        self.assertEqual(list((base / "received").rglob("*.part")), [])
        for leftover in sandbox1.rglob(".upload-*"):
            self.fail(f"fichier temporaire laissé dans la sandbox : {leftover}")

        server.send("quit")
        self.assertEqual(server.wait_exit(timeout=10), 0)
        self.assertIn("Fermeture", server.tail())
        audit_entries = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(audit_entries[-1]["action"], "server_stopped")


class E2ESecurityTests(E2EBase):
    def test_client_without_certificate_is_rejected_by_mtls(self) -> None:
        server = self.launch_server()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_verify_locations(cafile=str(self.certs / "ca.crt"))
        rejected = False
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=5) as raw:
                with context.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                    tls.settimeout(3)
                    try:
                        hello = tls.recv(4096)
                        # Un serveur mTLS correct ne doit envoyer aucune trame
                        # applicative à un client dépourvu de certificat.
                        rejected = hello == b""
                    except (ssl.SSLError, OSError):
                        rejected = True
        except (ssl.SSLError, OSError):
            rejected = True
        self.assertTrue(rejected, "un client TLS sans certificat client ne doit pas être accepté")
        out = server.command("sessions", "lab > ")
        self.assertIn("Aucun agent connecté", out)
        server.send("quit")
        self.assertEqual(server.wait_exit(timeout=10), 0)

    def test_max_agents_limit_rejects_extra_agent(self) -> None:
        sandbox1 = self.tmp / "sandbox1"
        sandbox2 = self.tmp / "sandbox2"
        sandbox1.mkdir()
        sandbox2.mkdir()
        server = self.launch_server(extra=["--max-agents", "1"])
        first = self.launch_agent(sandbox1)
        first.expect(r"\[agent\] Connect")
        self.wait_for_session(server, "Agent 1 - ")

        extra = self.launch_agent(sandbox2)
        extra.expect(r"(?i)nombre maximal d'agents atteint")
        self.assertNotEqual(extra.wait_exit(timeout=8), 0)
        out = server.command("sessions", "lab > ")
        self.assertIn("Sessions actives (1)", out)
        self.assertIn("Agent 1 - ", out)
        self.assertNotIn("Agent 2 - ", out)
        server.send("quit")
        self.assertEqual(server.wait_exit(timeout=10), 0)
        first.close()

    def test_bad_token_is_rejected_and_good_agent_can_still_connect(self) -> None:
        sandbox = self.tmp / "sandbox"
        sandbox.mkdir()
        server = self.launch_server()
        bad = self.launch_agent(sandbox, token="mauvais-jeton-de-test-0123456789")
        bad.expect(r"(?i)authentification refus")
        self.assertNotEqual(bad.wait_exit(timeout=8), 0)
        out = server.command("sessions", "lab > ")
        self.assertIn("Aucun agent connecté", out)

        good = self.launch_agent(sandbox)
        good.expect(r"\[agent\] Connect")
        out = self.wait_for_session(server, "Agent 1 - ")
        self.assertIn("Agent 1 - ", out)

        out = server.command("journal 20", "lab > ")
        self.assertIn("auth_failed", out)
        server.send("quit")
        self.assertEqual(server.wait_exit(timeout=10), 0)
        good.close()

    def test_server_certificate_hostname_mismatch_is_rejected(self) -> None:
        sandbox = self.tmp / "sandbox"
        sandbox.mkdir()
        # Le certificat par défaut ne contient que localhost et 127.0.0.1.
        # On écoute sur 127.0.0.2 (boucle locale) pour forcer un nom d'hôte
        # différent du SAN, sans aucune exposition réseau.
        alt_port = free_port()
        try:
            server = self.launch_server(
                base=self.tmp, bind="127.0.0.2", port=alt_port, extra=["--allow-lan"]
            )
        except AssertionError as exc:
            self.skipTest(f"127.0.0.2 non disponible sur cette machine : {exc}")
        bad = self.launch_agent(sandbox, host="127.0.0.2", port=alt_port)
        bad.expect(r"(?i)certificat serveur refus")
        self.assertNotEqual(bad.wait_exit(timeout=8), 0)
        out = server.command("sessions", "lab > ")
        self.assertIn("Aucun agent connecté", out)
        server.send("quit")
        self.assertEqual(server.wait_exit(timeout=10), 0)

    def test_consent_prompt_refusal_stops_agent(self) -> None:
        sandbox = self.tmp / "sandbox"
        sandbox.mkdir()
        agent = self.launch_agent(sandbox, yes=False)
        agent.expect(r"Taper OUI")
        agent.send("NON")
        agent.expect(r"(?i)consentement refus")
        self.assertNotEqual(agent.wait_exit(timeout=8), 0)

    def test_lan_bind_requires_explicit_flag_and_token_is_mandatory(self) -> None:
        env = self._env(self.token)
        no_flag = subprocess.run(
            [
                sys.executable,
                str(ROOT / "server.py"),
                "--bind", "0.0.0.0",
                "--port", str(free_port()),
                "--certs", str(self.certs),
                "--received", str(self.tmp / "r1"),
                "--shared", str(self.tmp / "s1"),
                "--log", str(self.tmp / "l1.jsonl"),
            ],
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=15,
        )
        self.assertNotEqual(no_flag.returncode, 0)
        self.assertIn("--allow-lan", no_flag.stdout.decode("utf-8", errors="replace"))

        env_without_token = env.copy()
        env_without_token.pop("LAB_AGENT_TOKEN", None)
        missing_token = subprocess.run(
            [
                sys.executable,
                str(ROOT / "server.py"),
                "--port", str(free_port()),
                "--certs", str(self.certs),
                "--received", str(self.tmp / "r2"),
                "--shared", str(self.tmp / "s2"),
                "--log", str(self.tmp / "l2.jsonl"),
            ],
            cwd=str(ROOT),
            env=env_without_token,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=15,
        )
        self.assertNotEqual(missing_token.returncode, 0)
        self.assertIn("LAB_AGENT_TOKEN", missing_token.stdout.decode("utf-8", errors="replace"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
