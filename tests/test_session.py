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


# ----- supervision : métriques, santé, anti-DoS (horloge injectée) ----- #


def test_record_activity_counts_bytes_and_commands() -> None:
    session = Session(session_id="S-1", address=("127.0.0.1", 9100))
    session.record_activity(now=1.0, received=100)
    session.record_activity(now=2.0, sent=40, is_command=True)
    assert session.bytes_received == 100
    assert session.bytes_sent == 40
    assert session.commands_executed == 1
    assert session.last_seen == 2.0


def test_health_transitions_with_idle_time() -> None:
    session = Session(session_id="S-1", address=("127.0.0.1", 9200))
    session.record_activity(now=0.0)
    assert session.health(now=10.0, inactive_after=300, dead_after=600) == "healthy"
    assert session.health(now=350.0, inactive_after=300, dead_after=600) == "inactive"
    assert session.health(now=700.0, inactive_after=300, dead_after=600) == "dead"


def test_health_dead_threshold_takes_precedence() -> None:
    # Même si dead_after < inactive_after, le classement reste cohérent (dead gagne).
    session = Session(session_id="S-1", address=("127.0.0.1", 9250))
    session.record_activity(now=0.0)
    assert session.health(now=500.0, inactive_after=300, dead_after=100) == "dead"


def test_request_rate_slides_over_window() -> None:
    session = Session(session_id="S-1", address=("127.0.0.1", 9300))
    for t in (0.0, 10.0, 20.0, 30.0):
        session.record_activity(now=t)
    assert session.request_rate(now=30.0) == 4  # les 4 sont dans la fenêtre de 60 s
    assert session.request_rate(now=75.0) == 2  # ne restent que celles >= 15 s (20, 30)


def test_is_flooding_respects_threshold_and_disable() -> None:
    session = Session(session_id="S-1", address=("127.0.0.1", 9400))
    for t in range(5):
        session.record_activity(now=float(t))
    assert session.is_flooding(now=4.0, max_requests=3) is True
    assert session.is_flooding(now=4.0, max_requests=10) is False
    assert session.is_flooding(now=4.0, max_requests=0) is False  # limite désactivée
