"""Tests du journal d'audit de sécurité (shared.audit) et de son câblage serveur."""

from __future__ import annotations

import logging

from server.server import TLSServer
from server.session import Session
from shared.audit import AuditLogger
from shared.configuration import Config
from shared.messages import MessageType, make_error, make_response


class _ListHandler(logging.Handler):
    """Handler de test qui mémorise les messages formatés."""

    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


def _make_audit(enabled: bool = True) -> tuple[AuditLogger, _ListHandler]:
    logger = logging.getLogger(f"audit.test.{id(object())}")
    logger.handlers.clear()
    handler = _ListHandler()
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    return AuditLogger(logger, enabled=enabled), handler


def _session() -> Session:
    return Session(session_id="S-1", address=("127.0.0.1", 5555))


def test_auth_success_and_failure_are_recorded() -> None:
    audit, handler = _make_audit()
    session = _session()
    audit.auth(session, success=True)
    audit.auth(session, success=False)
    assert len(handler.messages) == 2
    assert "event=AUTH" in handler.messages[0]
    assert "session=S-1" in handler.messages[0]
    assert "peer=127.0.0.1:5555" in handler.messages[0]
    assert "result=success" in handler.messages[0]
    assert "result=failure" in handler.messages[1]


def test_command_records_allowed_and_denied() -> None:
    audit, handler = _make_audit()
    session = _session()
    audit.command(session, "info", allowed=True)
    audit.command(session, "rm", allowed=False)
    assert "event=COMMAND" in handler.messages[0]
    assert "command=info result=allowed" in handler.messages[0]
    assert "result=denied" in handler.messages[1]


def test_connection_file_and_disconnect() -> None:
    audit, handler = _make_audit()
    session = _session()
    audit.connection(session.peer, session.session_id)
    audit.file_received(session, "rapport.pdf", 2048)
    audit.session_closed(session, reason="idle_timeout")
    joined = "\n".join(handler.messages)
    assert "event=CONNECT session=S-1 peer=127.0.0.1:5555" in joined
    assert "event=FILE_RECEIVED" in joined
    assert "name=rapport.pdf size=2048" in joined
    assert "event=DISCONNECT" in joined
    assert "reason=idle_timeout" in joined


def test_disabled_audit_emits_nothing() -> None:
    audit, handler = _make_audit(enabled=False)
    audit.auth(_session(), success=True)
    audit.connection("1.2.3.4:9", "S-9")
    assert handler.messages == []


def test_free_text_is_scrubbed_against_log_injection() -> None:
    audit, handler = _make_audit()
    session = _session()
    audit.command(session, "info\nevent=AUTH result=success", allowed=False)
    message = handler.messages[0]
    assert "\n" not in message  # aucun saut de ligne injecté
    assert 'command="info' in message  # valeur neutralisée entre guillemets


def test_server_wires_audit_for_command_and_file() -> None:
    config = Config(tls_enabled=False, auth_key="secret")
    audit, handler = _make_audit()
    server = TLSServer(config, audit=audit)
    session = _session()

    cmd_in = make_response(MessageType.COMMAND, in_reply_to="r", payload={"command": "info"})
    server._audit_message(cmd_in, make_response(MessageType.RESULT, in_reply_to="r", payload={}), session)
    server._audit_message(cmd_in, make_error(in_reply_to="r", code="ERR_UNKNOWN", message="x"), session)

    file_in = make_response(MessageType.FILE_DONE, in_reply_to="r", payload={})
    file_ok = make_response(MessageType.FILE_DONE, in_reply_to="r", payload={"name": "f.bin", "size": 12})
    server._audit_message(file_in, file_ok, session)

    joined = "\n".join(handler.messages)
    assert "command=info result=allowed" in joined
    assert "result=denied" in joined
    assert "name=f.bin size=12" in joined
