"""A3: shared state (challenges, sessions, lockouts, rate limiting) in a SQL database.

The in-memory implementations stay the default (tests, demo). With PHARMATRUST_STATE_DB_URL the
same interfaces are backed by SQL, so state survives a restart and is shared by instances.
"""

import threading
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app.auth.challenges import ChallengeStore
from app.contracts.common import Role
from app.crypto.clock import ManualClock
from app.db import Database
from app.state.sql import SqlAttemptTracker, SqlChallengeStore, SqlRateLimitBackend
from tests.helpers import API, make_app, make_subject


def _url(path) -> str:
    return f"sqlite:///{path.as_posix()}"


@pytest.fixture
def state_url(tmp_path):
    return _url(tmp_path / "state.db")


# ---- challenges ----------------------------------------------------------------------


@pytest.mark.parametrize("backend", ["memory", "sql"])
def test_both_challenge_stores_follow_the_same_contract(tmp_path, backend):
    clock = ManualClock()
    if backend == "memory":
        store = ChallengeStore(clock, 60)
    else:
        store = SqlChallengeStore(Database(_url(tmp_path / "s.db")), clock, 60)
    c = store.issue("N3", "198.51.100.1")
    assert store.peek(c.challenge_id).liveness_instruction in ("turn_left", "turn_right")
    assert store.consume(c.challenge_id)[1] == "ok"
    assert store.consume(c.challenge_id)[1] == "reused"
    assert store.consume("nope") == (None, "unknown")
    late = store.issue("session", "198.51.100.1")
    clock.advance(timedelta(seconds=61))
    assert store.consume(late.challenge_id)[1] == "expired"


def test_two_instances_consuming_the_same_challenge_only_one_succeeds(tmp_path):
    """Two engines on one database (two app instances): consume is atomic in the database."""
    url = _url(tmp_path / "state.db")
    clock = ManualClock()
    first = SqlChallengeStore(Database(url), clock, 60)
    second = SqlChallengeStore(Database(url), clock, 60)
    for _ in range(50):
        challenge = first.issue("session", "198.51.100.1")
        results, barrier = [], threading.Barrier(2)

        def race(store, challenge_id=challenge.challenge_id, out=results, gate=barrier):
            gate.wait()
            out.append(store.consume(challenge_id)[1])

        threads = [threading.Thread(target=race, args=(s,)) for s in (first, second)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert sorted(results) == ["ok", "reused"]


def test_the_sql_challenge_store_enforces_the_caps(tmp_path):
    from app.auth.challenges import ChallengeLimitReached

    store = SqlChallengeStore(
        Database(_url(tmp_path / "s.db")), ManualClock(), 60, max_per_client=2
    )
    store.issue("session", "a")
    store.issue("session", "a")
    with pytest.raises(ChallengeLimitReached):
        store.issue("session", "a")


# ---- sessions, lockouts and rate limiting survive a restart ---------------------------


def _persistent_app(tmp_path, state_url, **extra):
    return make_app(identity_db_url=_url(tmp_path / "identity.db"), state_db_url=state_url, **extra)


def test_a_session_survives_a_restart(tmp_path, state_url):
    app = _persistent_app(tmp_path, state_url)
    subject = make_subject(app, [Role.READER])
    token, _ = app.state.services.sessions.issue(subject)
    restarted = _persistent_app(tmp_path, state_url)
    principal = restarted.state.services.sessions.resolve(token)
    assert principal is not None and principal.subject_id == subject


def test_only_the_token_hash_is_stored(tmp_path, state_url):
    from sqlalchemy import text

    app = _persistent_app(tmp_path, state_url)
    token, _ = app.state.services.sessions.issue(make_subject(app, [Role.READER]))
    with Database(state_url).engine.connect() as connection:
        dump = " ".join(str(r) for r in connection.execute(text("SELECT * FROM sessions")))
    assert token not in dump


def test_a_biometric_lockout_survives_a_restart(tmp_path, state_url):
    app = _persistent_app(tmp_path, state_url)
    subject = make_subject(app, [Role.AUTHOR])
    degraded = app.state.services.degraded

    class Refused:
        cause = "below_threshold"

    for _ in range(3):
        degraded.record(subject, Refused())
    assert degraded.is_locked(subject)
    restarted = _persistent_app(tmp_path, state_url)
    assert restarted.state.services.degraded.is_locked(subject)


def test_the_attempt_tracker_counts_and_resets(tmp_path):
    tracker = SqlAttemptTracker(Database(_url(tmp_path / "s.db")))
    assert [tracker.increment("bio", "s1") for _ in range(3)] == [1, 2, 3]
    tracker.reset("bio", "s1")
    assert tracker.increment("bio", "s1") == 1
    assert tracker.increment("pin", "s1") == 1  # counters are per kind


def test_the_rate_limit_counter_is_shared_by_two_instances(tmp_path, state_url):
    first = make_app(enable_rate_limit=True, rate_limit_per_minute=2, state_db_url=state_url)
    second = make_app(enable_rate_limit=True, rate_limit_per_minute=2, state_db_url=state_url)
    TestClient(first).get(f"{API}/me/events")
    TestClient(second).get(f"{API}/me/events")
    assert TestClient(first).get(f"{API}/me/events").status_code == 429


def test_the_rate_limit_window_slides_in_sql(tmp_path):
    backend = SqlRateLimitBackend(Database(_url(tmp_path / "s.db")))
    assert backend.hit("c", "api", 1000.0, 2) is None
    assert backend.hit("c", "api", 1001.0, 2) is None
    assert backend.hit("c", "api", 1002.0, 2) == 58  # retry after, in seconds
    assert backend.hit("c", "api", 1061.0, 2) is None


def test_production_needs_a_persistent_state_database(tmp_path):
    from app.config import Settings, in_memory_database_settings

    settings = Settings(allow_ephemeral_keys=False)
    assert "PHARMATRUST_STATE_DB_URL" in in_memory_database_settings(settings)
    ok = Settings(allow_ephemeral_keys=False, state_db_url=state_url_for(tmp_path))
    assert "PHARMATRUST_STATE_DB_URL" not in in_memory_database_settings(ok)


def state_url_for(tmp_path) -> str:
    return _url(tmp_path / "state.db")


# ---- limits list S3 P3: the rate limiter forgets idle clients ----------------------------------


def _backends(tmp_path):
    from app.state.memory import MemoryRateLimitBackend

    return [MemoryRateLimitBackend(), SqlRateLimitBackend(Database(_url(tmp_path / "r.db")))]


@pytest.mark.parametrize("kind", [0, 1], ids=["memory", "sql"])
def test_idle_clients_are_forgotten_after_the_window(tmp_path, kind):
    backend = _backends(tmp_path)[kind]
    for n in range(500):  # 500 clients seen once (e.g. a scan from many addresses)
        backend.hit(f"203.0.113.{n}", "api", 1000.0, 100)
    assert backend.tracked_clients() == 500
    backend.hit("198.51.100.1", "api", 1061.0, 100)  # one request after the window
    assert backend.tracked_clients() == 1


@pytest.mark.parametrize("kind", [0, 1], ids=["memory", "sql"])
def test_active_clients_keep_their_count(tmp_path, kind):
    backend = _backends(tmp_path)[kind]
    assert backend.hit("busy", "api", 1000.0, 2) is None
    assert backend.hit("busy", "api", 1030.0, 2) is None
    for n in range(10):
        backend.hit(f"idle-{n}", "api", 1000.0, 2)
    assert backend.hit("busy", "api", 1061.0, 2) is None  # the 1000 hit left the window
    assert backend.hit("busy", "api", 1062.0, 2) == 28  # 1030 and 1061 still count
    assert backend.tracked_clients() == 1
