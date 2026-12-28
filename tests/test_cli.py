"""Tests de la console opérateur (server.cli)."""

from __future__ import annotations

from server.cli import InteractiveCLI
from server.server import TLSServer
from shared.configuration import Config


def _cli() -> tuple[InteractiveCLI, TLSServer]:
    server = TLSServer(Config(tls_enabled=False, host="127.0.0.1", port=0))
    return InteractiveCLI(server), server


def test_prompt_changes_with_context() -> None:
    cli, server = _cli()
    assert cli.prompt == "rat > "
    server.sessions.create(("127.0.0.1", 1111))  # S-1
    cli.dispatch("interact S-1")
    assert cli.prompt == "rat (S-1) > "


def test_empty_line_is_noop() -> None:
    cli, _ = _cli()
    result = cli.dispatch("   ")
    assert result.output == ""
    assert result.should_exit is False


def test_help_lists_commands() -> None:
    cli, _ = _cli()
    out = cli.dispatch("help").output
    for cmd in ("sessions", "interact", "back", "info", "quit"):
        assert cmd in out


def test_sessions_empty_and_populated() -> None:
    cli, server = _cli()
    assert cli.dispatch("sessions").output == "aucune session active"
    server.sessions.create(("10.0.0.1", 42), client_id="agent-01")
    out = cli.dispatch("sessions").output
    assert "S-1" in out
    assert "10.0.0.1:42" in out
    assert "agent-01" in out


def test_interact_unknown_keeps_context() -> None:
    cli, _ = _cli()
    result = cli.dispatch("interact S-999")
    assert "inconnue" in result.output
    assert cli.current is None


def test_interact_requires_argument() -> None:
    cli, _ = _cli()
    assert cli.dispatch("interact").output == "usage : interact <id>"


def test_interact_and_back() -> None:
    cli, server = _cli()
    server.sessions.create(("127.0.0.1", 2222))  # S-1
    assert "interaction avec S-1" in cli.dispatch("interact S-1").output
    assert cli.current == "S-1"
    assert "retour" in cli.dispatch("back").output
    assert cli.current is None
    assert cli.dispatch("back").output == "aucune session active"


def test_quit_and_exit_request_exit() -> None:
    cli, _ = _cli()
    assert cli.dispatch("quit").should_exit is True
    assert cli.dispatch("exit").should_exit is True


def test_unknown_command() -> None:
    cli, _ = _cli()
    assert "inconnue" in cli.dispatch("launch_missiles").output


def test_info_server_not_started() -> None:
    cli, _ = _cli()
    out = cli.dispatch("info").output
    assert "non démarré" in out
    assert "sessions actives : 0" in out


def test_info_session_then_closed() -> None:
    cli, server = _cli()
    server.sessions.create(("127.0.0.1", 3333))  # S-1
    cli.dispatch("interact S-1")
    assert "session S-1" in cli.dispatch("info").output
    server.sessions.remove("S-1")
    assert "fermée" in cli.dispatch("info").output
    assert cli.current is None  # contexte réinitialisé


def test_run_loop_with_injected_io() -> None:
    cli, _ = _cli()
    scripted = iter(["help", "quit"])
    captured: list[str] = []
    cli.run(input_fn=lambda _prompt: next(scripted), output_fn=captured.append)
    joined = "\n".join(captured)
    assert "Console serveur RAT" in joined
    assert "au revoir" in joined


def test_run_exits_cleanly_on_keyboard_interrupt() -> None:
    cli, _ = _cli()
    captured: list[str] = []

    def _interrupt(_prompt: str) -> str:
        raise KeyboardInterrupt

    cli.run(input_fn=_interrupt, output_fn=captured.append)  # ne doit pas lever
    assert any("arrêt" in line.lower() for line in captured)


def test_run_exits_cleanly_on_eof() -> None:
    cli, _ = _cli()
    captured: list[str] = []

    def _eof(_prompt: str) -> str:
        raise EOFError

    cli.run(input_fn=_eof, output_fn=captured.append)
    assert any("arrêt" in line.lower() for line in captured)
