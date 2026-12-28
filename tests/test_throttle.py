"""Tests de l'anti-brute-force (server.throttle.LoginThrottle) et de son câblage."""

from __future__ import annotations

import logging

from server.server import TLSServer
from server.session import Session
from server.throttle import LoginThrottle
from shared.audit import AuditLogger
from shared.configuration import Config
from shared.messages import MessageType, make_response


class _Clock:
    """Horloge contrôlable pour tester les délais sans attendre."""

    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


def test_disabled_when_max_attempts_zero() -> None:
    throttle = LoginThrottle(max_attempts=0, lockout_seconds=60)
    assert not throttle.enabled
    for _ in range(100):
        throttle.record_failure("1.2.3.4")
    assert not throttle.is_locked("1.2.3.4")


def test_locks_after_threshold_and_unlocks_after_timeout() -> None:
    clock = _Clock()
    throttle = LoginThrottle(max_attempts=3, lockout_seconds=60, clock=clock)
    assert throttle.record_failure("ip") is False
    assert throttle.record_failure("ip") is False
    assert throttle.record_failure("ip") is True  # 3e échec -> verrouillage
    assert throttle.is_locked("ip")
    assert throttle.retry_after("ip") > 0
    clock.advance(59)
    assert throttle.is_locked("ip")
    clock.advance(2)  # au-delà des 60 s
    assert not throttle.is_locked("ip")


def test_reset_clears_failures() -> None:
    throttle = LoginThrottle(max_attempts=2, lockout_seconds=60)
    throttle.record_failure("ip")
    throttle.reset("ip")
    assert throttle.record_failure("ip") is False  # compteur reparti de zéro
    assert not throttle.is_locked("ip")


def test_lockout_is_per_source() -> None:
    throttle = LoginThrottle(max_attempts=1, lockout_seconds=60)
    throttle.record_failure("1.1.1.1")
    assert throttle.is_locked("1.1.1.1")
    assert not throttle.is_locked("2.2.2.2")


class _ListHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


def _audit() -> tuple[AuditLogger, _ListHandler]:
    logger = logging.getLogger(f"audit.test.throttle.{id(object())}")
    logger.handlers.clear()
    handler = _ListHandler()
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    return AuditLogger(logger), handler


def _auth_msg(key: str):
    return make_response(MessageType.AUTH, in_reply_to="r", payload={"key": key})


def test_server_locks_auth_after_repeated_failures() -> None:
    config = Config(tls_enabled=False, auth_key="secret")
    audit, handler = _audit()
    throttle = LoginThrottle(max_attempts=3, lockout_seconds=60)
    server = TLSServer(config, audit=audit, throttle=throttle)
    session = Session(session_id="S-1", address=("10.0.0.5", 4000))

    for _ in range(3):
        resp = server._route_auth(_auth_msg("wrong"), session)
        assert resp.type is MessageType.ERROR

    # 4e tentative : refusée même avec la bonne clé (verrou actif, pas de vérif)
    locked = server._route_auth(_auth_msg("secret"), session)
    assert locked.type is MessageType.ERROR
    assert session.authenticated is False
    joined = "\n".join(handler.messages)
    assert "event=AUTH_LOCKOUT" in joined
    assert "event=AUTH_LOCKED" in joined


def test_server_resets_throttle_on_success() -> None:
    config = Config(tls_enabled=False, auth_key="secret")
    audit, handler = _audit()
    throttle = LoginThrottle(max_attempts=3, lockout_seconds=60)
    server = TLSServer(config, audit=audit, throttle=throttle)
    session = Session(session_id="S-1", address=("10.0.0.6", 4000))

    server._route_auth(_auth_msg("wrong"), session)
    server._route_auth(_auth_msg("wrong"), session)
    ok = server._route_auth(_auth_msg("secret"), session)
    assert ok.type is MessageType.AUTH_RESULT
    assert session.authenticated is True
    assert "result=success" in "\n".join(handler.messages)
    # compteur remis à zéro : un échec isolé ne verrouille pas
    assert throttle.record_failure("10.0.0.6") is False
