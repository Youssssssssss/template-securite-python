"""Tests du gestionnaire de sessions (server.session)."""

from __future__ import annotations

import threading

from server.session import Session, SessionManager


def test_create_assigns_incrementing_ids() -> None:
    mgr = SessionManager()
    s1 = mgr.create(("127.0.0.1", 5000))
    s2 = mgr.create(("127.0.0.1", 5001))
    assert s1.session_id == "S-1"
    assert s2.session_id == "S-2"
    assert len(mgr) == 2


def test_session_defaults_and_peer() -> None:
    mgr = SessionManager()
    session = mgr.create(("10.0.0.4", 443), client_id="agent-01")
    assert session.client_id == "agent-01"
    assert session.authenticated is False
    assert session.peer == "10.0.0.4:443"
    assert session.created_at.endswith("Z")
    assert session.metadata == {}


def test_get_known_and_unknown() -> None:
    mgr = SessionManager()
    session = mgr.create(("127.0.0.1", 6000))
    assert mgr.get(session.session_id) is session
    assert mgr.get("S-999") is None
    assert session.session_id in mgr
    assert "S-999" not in mgr


def test_remove_returns_session_then_none() -> None:
    mgr = SessionManager()
    session = mgr.create(("127.0.0.1", 6100))
    assert mgr.remove(session.session_id) is session
    assert mgr.get(session.session_id) is None
    assert mgr.remove(session.session_id) is None
    assert len(mgr) == 0


def test_ids_not_reused_after_remove() -> None:
    mgr = SessionManager()
    first = mgr.create(("127.0.0.1", 7000))
    mgr.remove(first.session_id)
    second = mgr.create(("127.0.0.1", 7001))
    assert second.session_id == "S-2"  # compteur monotone, S-1 non réutilisé


def test_list_returns_all_sessions() -> None:
    mgr = SessionManager()
    mgr.create(("127.0.0.1", 8000))
    mgr.create(("127.0.0.1", 8001))
    ids = {s.session_id for s in mgr.list()}
    assert ids == {"S-1", "S-2"}


def test_touch_updates_last_activity() -> None:
    session = Session(session_id="S-1", address=("127.0.0.1", 9000))
    before = session.last_activity
    session.last_activity = "2000-01-01T00:00:00Z"  # force une ancienne valeur
    session.touch()
    assert session.last_activity != "2000-01-01T00:00:00Z"
    assert session.last_activity >= before[:4]  # format ISO plausible


def test_concurrent_create_is_thread_safe() -> None:
    mgr = SessionManager()
    threads = [threading.Thread(target=lambda: mgr.create(("127.0.0.1", 10000))) for _ in range(50)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    sessions = mgr.list()
    assert len(sessions) == 50
    ids = {s.session_id for s in sessions}
    assert len(ids) == 50  # aucun identifiant dupliqué malgré la concurrence


def test_create_enforces_max_sessions_atomically() -> None:
    mgr = SessionManager()
    cap = 5
    attempts = 50
    results: list[Session | None] = []
    lock = threading.Lock()
    barrier = threading.Barrier(attempts)

    def worker() -> None:
        barrier.wait(timeout=5.0)  # toutes les créations tentent en même temps
        session = mgr.create(("127.0.0.1", 10000), max_sessions=cap)
        with lock:
            results.append(session)

    threads = [threading.Thread(target=worker) for _ in range(attempts)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5.0)

    created = [s for s in results if s is not None]
    # Le plafond est respecté exactement : ni dépassement, ni identifiant dupliqué.
    assert len(created) == cap
    assert len(mgr) == cap
    assert len({s.session_id for s in created}) == cap
    assert sum(1 for s in results if s is None) == attempts - cap
