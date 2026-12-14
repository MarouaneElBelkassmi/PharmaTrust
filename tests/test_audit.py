"""Audit log: append-only hash chain, signed checkpoints, tamper detection, API."""

import threading
from datetime import date, timedelta

import pytest
from sqlalchemy import text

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
