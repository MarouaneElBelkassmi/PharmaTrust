"""Audit log: append-only hash chain, signed checkpoints, tamper detection, API."""

import threading
from datetime import date, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.audit.guard import drop_append_only_guard
from app.contracts.audit import AuditEventType as T
from app.contracts.common import LifecycleState as S
from app.contracts.common import Role
from tests.helpers import make_subject, user_headers


@pytest.fixture
def log(services):
    return services.audit


def _fill(log, n=7):
    for _ in range(n):
        log.append(T.ACCESS_DECISION, actor="u-1", outcome="accepted", details={"level": "N3"})


def _tamper(log, sql, **params):
    """An attacker with OWNER rights on the audit database: removes the append-only guard
    (improvements 3.3), then edits. Detection must not depend on the guard."""
    drop_append_only_guard(log.db.engine)
    with log.db.engine.begin() as connection:
        connection.execute(text(sql), params)


def test_first_event_chains_from_the_genesis_hash(log):
    event = log.append(T.ADMIN_ACTION, actor="a", outcome="ok")
    assert event.seq == 1 and event.prev_hash == "0" * 64 and len(event.hash) == 64


def test_each_event_chains_from_the_previous_hash(log):
    first = log.append(T.ADMIN_ACTION, actor="a", outcome="ok")
    second = log.append(T.ADMIN_ACTION, actor="a", outcome="ok")
    assert second.prev_hash == first.hash and second.seq == 2


def test_an_intact_chain_verifies(log):
    _fill(log)
    result = log.verify()
    assert result.valid and result.checked_events == 7 and result.first_broken_seq is None


def test_modifying_a_log_line_is_detected(log):
    _fill(log)
    _tamper(log, "UPDATE audit_events SET outcome='refused' WHERE seq=3")
    result = log.verify()
    assert not result.valid and result.first_broken_seq == 3


def test_deleting_a_middle_event_is_detected(log):
    _fill(log)
    _tamper(log, "DELETE FROM audit_events WHERE seq=4")
    assert not log.verify().valid


def test_rewriting_prev_hash_is_detected(log):
    _fill(log)
    _tamper(log, "UPDATE audit_events SET prev_hash=:h WHERE seq=5", h="f" * 64)
    result = log.verify()
    assert not result.valid and result.first_broken_seq == 5


def test_recomputing_the_whole_chain_still_fails_on_the_signed_checkpoint(log):
    """An attacker who edits an event and rewrites every later hash cannot re-sign."""
    _fill(log, 4)
    log.checkpoint()
    _fill(log, 2)
    assert log.verify().valid
    import hashlib

    from app.audit.log import compute_hash

    drop_append_only_guard(log.db.engine)
    with log.db.engine.begin() as connection:
        connection.execute(text("UPDATE audit_events SET outcome='forged' WHERE seq=2"))
        rows = connection.execute(text("SELECT * FROM audit_events ORDER BY seq")).mappings().all()
        prev = "0" * 64
        for row in rows:
            fields = dict(row)
            fields["prev_hash"] = prev
            new_hash = compute_hash(fields)
            connection.execute(
                text("UPDATE audit_events SET prev_hash=:p, hash=:h WHERE seq=:s"),
                {"p": prev, "h": new_hash, "s": row["seq"]},
            )
            prev = new_hash
    assert hashlib  # (imported for clarity of intent)
    result = log.verify()
    assert not result.valid


def test_forged_checkpoint_signature_is_detected(log):
    _fill(log, 3)
    log.checkpoint()
    import json

    drop_append_only_guard(log.db.engine)
    with log.db.engine.begin() as connection:
        row = connection.execute(
            text("SELECT seq, details FROM audit_events WHERE type='checkpoint'")
        ).one()
        details = json.loads(row.details)
        details["signature"] = "A" * len(details["signature"])
        connection.execute(
            text("UPDATE audit_events SET details=:d WHERE seq=:s"),
            {"d": json.dumps(details), "s": row.seq},
        )
    assert not log.verify().valid


def test_checkpoints_are_signed_and_reported(log):
    _fill(log, 3)
    checkpoint = log.checkpoint()
    assert checkpoint.type == T.CHECKPOINT
    assert checkpoint.details["upto_seq"] == 3
    result = log.verify()
    assert result.valid and result.last_checkpoint_seq == checkpoint.seq


def test_checkpoints_are_taken_automatically(services):
    log = services.audit
    for _ in range(log.checkpoint_every + 1):
        log.append(T.ADMIN_ACTION, actor="a", outcome="ok")
    assert log.verify().last_checkpoint_seq is not None


@pytest.mark.parametrize("key", ["score", "fused_score", "image_b64", "template", "vector", "raw"])
def test_scores_and_raw_data_are_refused_in_events(log, key):
    with pytest.raises(ValueError):
        log.append(T.AUTH_ATTEMPT, actor="a", outcome="refused", details={key: "0.97"})
    assert log.verify().checked_events == 0


def test_the_log_has_no_update_or_delete_operation(log):
    assert not any(hasattr(log, name) for name in ("update", "delete", "remove", "truncate"))


def test_concurrent_appends_keep_the_chain_valid(log):
    def work():
        for _ in range(10):
            log.append(T.ADMIN_ACTION, actor="a", outcome="ok")

    threads = [threading.Thread(target=work) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    result = log.verify()
    assert result.valid and result.checked_events >= 60


def test_lifecycle_transitions_are_logged_with_author_and_reason(app, client, services):
    admin, admin_id = user_headers(app, Role.SEC_ADMIN)
    auditor, _ = user_headers(app, Role.AUDITOR)
    target = make_subject(app, [Role.AUTHOR])
    r = client.post(
        f"/api/v1/subjects/{target}/suspend", json={"reason": "token lost"}, headers=admin
    )
    assert r.status_code == 200
    events = client.get("/api/v1/audit/events?type=lifecycle_transition", headers=auditor).json()
    last = events["events"][-1]
    assert last["actor"] == str(admin_id) and last["subject"] == str(target)
    assert last["reason"] == "token lost"
    assert last["details"] == {"from": "active", "to": "suspended"}


def test_rbac_refusals_are_logged(app, client):
    reader, reader_id = user_headers(app, Role.READER)
    auditor, _ = user_headers(app, Role.AUDITOR)
    assert client.post("/api/v1/subjects", json={}, headers=reader).status_code == 403
    events = client.get("/api/v1/audit/events?type=access_decision", headers=auditor).json()
    refused = [e for e in events["events"] if e["outcome"] == "refused"]
    assert refused and refused[-1]["actor"] == str(reader_id)
    assert refused[-1]["details"]["route"].endswith("/subjects")


def test_events_endpoint_is_auditor_only_and_paginated(app, client):
    auditor, _ = user_headers(app, Role.AUDITOR)
    reader, _ = user_headers(app, Role.READER)
    assert client.get("/api/v1/audit/events", headers=reader).status_code == 403
    for _ in range(5):
        app.state.services.audit.append(T.ADMIN_ACTION, actor="a", outcome="ok")
    page = client.get("/api/v1/audit/events?limit=2", headers=auditor).json()
    assert len(page["events"]) == 2 and page["next_seq"] == page["events"][-1]["seq"]
    nxt = client.get(f"/api/v1/audit/events?limit=2&since_seq={page['next_seq']}", headers=auditor)
    assert nxt.json()["events"][0]["seq"] == page["next_seq"] + 1


def test_verify_endpoint_reports_a_tampered_chain(app, client):
    auditor, _ = user_headers(app, Role.AUDITOR)
    assert client.get("/api/v1/audit/verify", headers=auditor).json()["valid"] is True
    _tamper(app.state.services.audit, "UPDATE audit_events SET outcome='x' WHERE seq=1")
    body = client.get("/api/v1/audit/verify", headers=auditor).json()
    assert body["valid"] is False and body["first_broken_seq"] == 1


def test_me_events_returns_only_my_own_events(app, client):
    me, me_id = user_headers(app, Role.READER)
    other_id = make_subject(app, [Role.AUTHOR])
    services = app.state.services
    services.audit.append(T.AUTH_ATTEMPT, actor=str(me_id), outcome="accepted")
    services.audit.append(T.AUTH_ATTEMPT, actor=str(other_id), outcome="accepted")
    services.audit.append(T.ADMIN_ACTION, actor="admin", subject=str(me_id), outcome="ok")
    events = client.get("/api/v1/me/events", headers=me).json()["events"]
    assert events
    assert all(str(me_id) in (e["actor"], e["subject"]) for e in events)


def test_events_never_contain_the_employee_number_or_name(app, client):
    enroller, _ = user_headers(app, Role.ENROLLER)
    auditor, _ = user_headers(app, Role.AUDITOR)
    body = {
        "employee_number": "E-SECRET-77",
        "display_name": "Zineb Alaoui",
        "function": "f",
        "roles": ["author"],
        "authorisation_end": str(date.today() + timedelta(days=30)),
        "initial_pin": "493027",
    }
    assert client.post("/api/v1/subjects", json=body, headers=enroller).status_code == 201
    text_dump = client.get("/api/v1/audit/events?limit=500", headers=auditor).text
    assert "E-SECRET-77" not in text_dump and "Zineb" not in text_dump
    assert "subject_created" in text_dump


def test_suspended_state_constant_is_used_in_hooks():
    assert S.SUSPENDED.value == "suspended"


# ---- A7: deleting the last events is detected by an anchor kept outside the audit DB -----------


@pytest.fixture
def anchored(tmp_path):
    from tests.helpers import make_app

    anchor = tmp_path / "anchor" / "audit.anchor"
    app = make_app(audit_anchor_path=str(anchor))
    return app.state.services.audit, anchor


def test_deleting_the_last_three_events_is_detected(anchored):
    log, _ = anchored
    _fill(log, 10)
    assert log.verify().valid
    _tamper(log, "DELETE FROM audit_events WHERE seq > (SELECT MAX(seq) - 3 FROM audit_events)")
    result = log.verify()
    assert not result.valid and result.truncated
    assert result.first_broken_seq == result.checked_events + 1
    assert result.anchor_seq == result.checked_events + 3


def test_without_an_anchor_tail_deletion_is_the_known_limit(log):
    """Kept as documentation: the chain alone cannot see a truncated tail."""
    _fill(log, 10)
    _tamper(log, "DELETE FROM audit_events WHERE seq > 7")
    result = log.verify()
    assert result.valid and result.anchor_seq is None and not result.truncated


def test_rewriting_an_anchored_event_and_everything_after_is_detected(anchored):
    log, _ = anchored
    _fill(log, 5)
    _tamper(log, "UPDATE audit_events SET hash=:h WHERE seq=5", h="f" * 64)
    assert not log.verify().valid


def test_an_intact_anchored_log_verifies_and_reports_the_anchor(anchored):
    log, _ = anchored
    _fill(log, 4)
    result = log.verify()  # 4 events + audit_anchor_started
    assert result.valid and result.anchor_seq == 5 and not result.truncated


def test_checkpoints_are_written_to_the_anchor_with_their_signature(anchored):
    import json

    log, anchor = anchored
    _fill(log, 3)
    log.checkpoint()
    lines = [json.loads(line) for line in anchor.read_text(encoding="utf-8").splitlines()]
    checkpoints = [line for line in lines if line.get("checkpoint")]
    assert checkpoints and checkpoints[-1]["upto_seq"] == 4 and checkpoints[-1]["signature"]


def test_the_anchor_holds_hashes_only(anchored):
    import json

    log, anchor = anchored
    log.append(T.ACCESS_DECISION, actor="u-secret", outcome="refused", subject="s-secret")
    text_ = anchor.read_text(encoding="utf-8")
    assert "secret" not in text_ and "refused" not in text_
    assert set(json.loads(text_.splitlines()[0])) == {"seq", "hash"}


def test_the_anchor_survives_a_restart(tmp_path):
    from tests.helpers import make_app

    db = f"sqlite:///{(tmp_path / 'audit.db').as_posix()}"
    anchor = str(tmp_path / "audit.anchor")
    first = make_app(audit_db_url=db, audit_anchor_path=anchor).state.services.audit
    _fill(first, 3)
    # same audit DB, anchor and signing key are needed: reuse the vault of the first app
    second = type(first)(first.db, first.clock, first.signer, anchor_path=first.anchor.path)
    assert second.verify().valid and second.verify().anchor_seq == 4
    _tamper(second, "DELETE FROM audit_events WHERE seq = 4")  # the last one
    assert second.verify().truncated


def test_the_verify_route_reports_truncation(tmp_path):
    from fastapi.testclient import TestClient

    from tests.helpers import make_app

    app = make_app(audit_anchor_path=str(tmp_path / "audit.anchor"))
    client = TestClient(app)
    auditor, _ = user_headers(app, Role.AUDITOR)
    _fill(app.state.services.audit, 5)
    _tamper(app.state.services.audit, "DELETE FROM audit_events WHERE seq > 4")
    body = client.get("/api/v1/audit/verify", headers=auditor).json()
    assert body["valid"] is False and body["truncated"] is True


# ---- a deleted anchor is noticed (limits list S3 P1: "exiger leur presence") -----------------


def _reopen(log, anchor_path):
    return type(log)(log.db, log.clock, log.signer, anchor_path=anchor_path)


def test_a_deleted_anchor_file_makes_the_log_unverifiable(anchored):
    log, anchor = anchored
    _fill(log, 3)
    anchor.unlink()
    result = log.verify()
    assert not result.valid and result.anchor_missing


def test_a_restart_after_the_anchor_was_deleted_raises_an_alert(anchored):
    log, anchor = anchored
    _fill(log, 3)
    anchor.unlink()
    reopened = _reopen(log, anchor)
    outcomes = [e.outcome for e in reopened.events(limit=100) if e.type.value == "attack_alert"]
    assert "audit_anchor_missing" in outcomes


def test_turning_the_anchor_on_for_an_existing_log_starts_it_cleanly(log, tmp_path):
    _fill(log, 3)
    anchor = tmp_path / "late.anchor"
    started = _reopen(log, anchor)
    events = started.events(limit=100)
    assert any(e.outcome == "audit_anchor_started" for e in events)
    assert not any(e.type.value == "attack_alert" for e in events)
    assert started.verify().valid and started.verify().anchor_seq == len(events)


# ---- improvements 3.3: the database itself refuses UPDATE and DELETE on audit rows ------------


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE audit_events SET outcome='forged' WHERE seq=2",
        "DELETE FROM audit_events WHERE seq=3",
        "DELETE FROM audit_events",
    ],
)
def test_the_database_refuses_to_change_or_delete_audit_rows(log, sql):
    _fill(log, 4)
    with pytest.raises(DBAPIError, match="append-only"), log.db.engine.begin() as connection:
        connection.execute(text(sql))
    assert log.verify().valid and len(log.events(limit=100)) == 4


def test_appending_still_works_with_the_guard(log):
    _fill(log, 3)
    log.checkpoint()
    assert log.verify().valid


def test_the_guard_is_restored_at_the_next_start(log):
    drop_append_only_guard(log.db.engine)
    reopened = type(log)(log.db, log.clock, log.signer)
    _fill(reopened, 2)
    with pytest.raises(DBAPIError, match="append-only"), log.db.engine.begin() as connection:
        connection.execute(text("DELETE FROM audit_events"))
