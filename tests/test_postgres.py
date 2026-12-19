"""improvements 3.1: shared state and audit on a REAL PostgreSQL, used by several application
instances at once (each instance = its own Database/engine, as in separate processes).

Run with a throwaway server, e.g.
    docker run -d --name pg -e POSTGRES_PASSWORD=... -p 127.0.0.1:55432:5432 postgres:16-alpine
    PHARMATRUST_TEST_POSTGRES_URL=postgresql+psycopg://postgres:...@127.0.0.1:55432/postgres
    pytest -m postgres
Skipped when the variable is unset. Every test works in its own fresh database.
"""

import os
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

from app.audit.log import AuditLog
from app.auth.challenges import ChallengeLimitReached
from app.contracts.audit import AuditEventType
from app.crypto.clock import ManualClock
from app.db import Database
from app.state.sql import (
    SqlAttemptTracker,
    SqlChallengeStore,
    SqlRateLimitBackend,
    SqlSessionBackend,
)
from tests.helpers import make_app

URL = os.environ.get("PHARMATRUST_TEST_POSTGRES_URL")
pytestmark = [
    pytest.mark.postgres,
    pytest.mark.skipif(not URL, reason="PHARMATRUST_TEST_POSTGRES_URL not set"),
]
INSTANCES = 4  # application instances sharing the database
THREADS = 16


@pytest.fixture
def database_url():
    """A fresh database per test, dropped afterwards."""
    name = f"pt_{uuid.uuid4().hex[:12]}"
    admin = create_engine(URL, isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f'CREATE DATABASE "{name}"'))
    url = make_url(URL).set(database=name).render_as_string(hide_password=False)
    yield url
    with admin.connect() as c:
        c.execute(
            text(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = :n AND pid <> pg_backend_pid()"
            ),
            {"n": name},
        )
        c.execute(text(f'DROP DATABASE "{name}"'))
    admin.dispose()


def _instances(url, n=INSTANCES):
    return [Database(url) for _ in range(n)]


def _run(n, fn):
    with ThreadPoolExecutor(max_workers=n) as pool:
        return list(pool.map(fn, range(n)))


def _signer():
    from app.crypto.ecdsa import generate_private_key, sign_raw, verify_raw

    key = generate_private_key()

    class Signer:
        def sign(self, data):
            return sign_raw(key, data)

        def verify(self, data, signature):
            return verify_raw(key.public_key(), data, signature)

    return Signer()


# ---- challenges: exactly one consumer wins ---------------------------------------------------


def test_a_challenge_is_consumed_exactly_once_across_instances(database_url):
    clock = ManualClock(datetime(2026, 12, 1, tzinfo=UTC))
    stores = [SqlChallengeStore(db, clock, 120) for db in _instances(database_url)]
    for _ in range(20):
        cid = stores[0].issue("session", "client").challenge_id
        outcomes = _run(THREADS, lambda i, cid=cid: stores[i % INSTANCES].consume(cid)[1])
        assert outcomes.count("ok") == 1 and outcomes.count("reused") == THREADS - 1


def test_the_per_client_challenge_cap_is_exact_across_instances(database_url):
    clock = ManualClock(datetime(2026, 12, 1, tzinfo=UTC))
    stores = [
        SqlChallengeStore(db, clock, 120, max_per_client=5) for db in _instances(database_url)
    ]

    def issue(i):
        try:
            stores[i % INSTANCES].issue("session", "same-client")
            return "issued"
        except ChallengeLimitReached:
            return "limited"

    assert _run(THREADS * 2, issue).count("issued") == 5


# ---- attempt counters: no lost update ---------------------------------------------------------


def test_concurrent_failures_are_all_counted(database_url):
    trackers = [SqlAttemptTracker(db) for db in _instances(database_url)]
    counts = _run(THREADS * 4, lambda i: trackers[i % INSTANCES].increment("biometric", "s-1"))
    assert sorted(counts) == list(range(1, THREADS * 4 + 1))  # every value seen once


def test_lockouts_and_sessions_persist_across_instances(database_url):
    a, b = _instances(database_url, 2)
    until = datetime(2026, 12, 1, 12, tzinfo=UTC)
    SqlAttemptTracker(a).lock("s-1", until)
    assert SqlAttemptTracker(b).locked_until("s-1") == until
    expires = datetime(2026, 12, 1, 13, tzinfo=UTC)
    SqlSessionBackend(a).put("k", uuid.uuid4(), expires, "serial")
    assert SqlSessionBackend(b).get("k") is not None
    SqlSessionBackend(b).delete("k")
    assert SqlSessionBackend(a).get("k") is None


# ---- rate limit: the limit holds under concurrency ---------------------------------------------


def test_the_rate_limit_is_exact_across_instances(database_url):
    limit = 10
    backends = [SqlRateLimitBackend(db) for db in _instances(database_url)]
    results = _run(THREADS * 3, lambda i: backends[i % INSTANCES].hit("c", "api", 1000.0, limit))
    assert results.count(None) == limit


# ---- audit: one chain, whatever the number of writers -----------------------------------------


def test_concurrent_audit_writers_keep_one_valid_chain(database_url, tmp_path):
    clock = ManualClock(datetime(2026, 12, 1, tzinfo=UTC))
    signer = _signer()
    logs = [AuditLog(db, clock, signer) for db in _instances(database_url)]
    _run(
        THREADS * 4,
        lambda i: logs[i % INSTANCES].append(AuditEventType.ADMIN_ACTION, f"a{i}", "ok"),
    )
    events = logs[0].events(limit=1000)
    assert len(events) == THREADS * 4
    assert [e.seq for e in events] == list(range(1, THREADS * 4 + 1))
    assert logs[1].verify().valid


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE audit_events SET outcome='forged'",
        "DELETE FROM audit_events",
        "TRUNCATE audit_events",
    ],
)
def test_postgres_refuses_to_change_audit_rows(database_url, sql):
    log = AuditLog(Database(database_url), ManualClock(datetime.now(UTC)), _signer())
    log.append(AuditEventType.ADMIN_ACTION, "a", "ok")
    with pytest.raises(DBAPIError, match="append-only"), log.db.engine.begin() as c:
        c.execute(text(sql))
    assert log.verify().valid


# ---- a restricted application account (deploy/postgres/roles.sql) ------------------------------


def test_the_application_account_cannot_alter_the_audit_log(database_url):
    owner = Database(database_url)
    AuditLog(owner, ManualClock(datetime.now(UTC)), _signer())  # the owner creates the schema
    password = uuid.uuid4().hex
    script = Path("deploy/postgres/roles.sql").read_text(encoding="utf-8")
    role = f"app_{uuid.uuid4().hex[:8]}"
    with owner.engine.begin() as c:
        c.exec_driver_sql(
            script.replace(':"app_role"', f'"{role}"').replace(":'app_password'", f"'{password}'")
        )
    app_url = make_url(database_url).set(username=role, password=password)
    app_db = Database(app_url.render_as_string(hide_password=False))
    log = AuditLog(app_db, ManualClock(datetime.now(UTC)), _signer())  # starts without DDL rights
    log.append(AuditEventType.ADMIN_ACTION, "a", "ok")
    for sql in (
        "DROP TRIGGER audit_events_no_change ON audit_events",
        "UPDATE audit_events SET outcome='forged'",
        "DELETE FROM audit_events",
        "TRUNCATE audit_events",
        "ALTER TABLE audit_events DISABLE TRIGGER ALL",
    ):
        with pytest.raises(DBAPIError), app_db.engine.begin() as c:
            c.execute(text(sql))
    assert log.verify().valid


# ---- the whole application on PostgreSQL -------------------------------------------------------


def test_the_application_runs_on_postgres(database_url):
    app = make_app(
        **{
            f"{m}_db_url": database_url
            for m in ("identity", "template", "audit", "mes", "pki", "vault", "state")
        }
    )
    app.state.services.formula.seed_demo()
    assert app.state.services.formula.read("F-001").formula_id == "F-001"
    assert app.state.services.audit.verify().valid


def test_many_instances_issue_and_consume_without_errors(database_url):
    clock = ManualClock(datetime(2026, 12, 1, tzinfo=UTC))
    stores = [SqlChallengeStore(db, clock, 120) for db in _instances(database_url)]
    errors = []

    def work(i):
        try:
            store = stores[i % INSTANCES]
            for _ in range(10):
                c = store.issue("session", f"client-{i}")
                assert store.consume(c.challenge_id)[1] == "ok"
        except Exception as exc:  # noqa: BLE001 - collected and reported
            errors.append(repr(exc))

    threads = [threading.Thread(target=work, args=(i,)) for i in range(THREADS)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
