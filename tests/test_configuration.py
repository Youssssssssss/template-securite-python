"""Tests de la configuration (shared.configuration)."""

from __future__ import annotations

import pytest

from shared.configuration import Config
from shared.protocol import MAX_FRAME_SIZE


def test_defaults() -> None:
    cfg = Config()
    assert cfg.host == "127.0.0.1"
    assert cfg.port == 9000
    assert cfg.tls_enabled is True
    assert cfg.max_frame_size == MAX_FRAME_SIZE


def test_from_env_reads_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RAT_HOST", "0.0.0.0")
    monkeypatch.setenv("RAT_PORT", "4444")
    monkeypatch.setenv("RAT_TLS_ENABLED", "false")
    monkeypatch.setenv("RAT_AUTH_KEY", "lab-secret")
    cfg = Config.from_env()
    assert cfg.host == "0.0.0.0"
    assert cfg.port == 4444
    assert cfg.tls_enabled is False
    assert cfg.auth_key == "lab-secret"


def test_from_env_invalid_int_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RAT_PORT", "pas-un-nombre")
    cfg = Config.from_env()
    assert cfg.port == 9000
