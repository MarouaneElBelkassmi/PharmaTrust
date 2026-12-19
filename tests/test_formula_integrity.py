"""Formula versions are signed (limit S3 P1): editing the active dose in the database, or
pointing the formula back at an older version, is detected at read time, alerted, and refused."""

import json

import pytest
from sqlalchemy import text

from app.contracts.common import Role
from app.db import Database
from tests.helpers import API, make_app, make_user, propose_change, user_headers


@pytest.fixture
def world(app):
    app.state.services.formula.seed_demo()
    return app


def _sql(app, sql, **params):
    with app.state.services.formula.db.engine.begin() as c:
        return c.execute(text(sql), params)


def _edit_dose(app, version, value):
    raw = _sql(
        app,
        "SELECT parameters FROM formula_versions WHERE formula_id='F-001' AND version=:v",
        v=version,
    ).scalar_one()
    params = json.loads(raw)
    for p in params:
        if p["name"] == "active_ingredient_dose":
            p["value"] = value
    _sql(
        app,
        "UPDATE formula_versions SET parameters=:p WHERE formula_id='F-001' AND version=:v",
        p=json.dumps(params),
        v=version,
    )


def _alerts(app):
    return [
        e.outcome
        for e in app.state.services.audit.events(limit=1000)
        if e.type.value == "attack_alert"
    ]


def test_an_untouched_formula_reads_normally(world, client):
    headers, _ = user_headers(world, Role.READER)
    body = client.get(f"{API}/formulas/F-001", headers=headers).json()
    assert {p["name"]: p["value"] for p in body["parameters"]}["active_ingredient_dose"] == "500"


def test_editing_the_active_dose_in_the_database_is_detected_and_refused(world, client):
    _edit_dose(world, 1, "999")
    headers, _ = user_headers(world, Role.READER)
    response = client.get(f"{API}/formulas/F-001", headers=headers)
    assert response.status_code == 503
    assert response.json() == {"error": "integrity_check_failed"}
    assert "999" not in response.text
    assert "formula_tampered" in _alerts(world)


def test_a_change_cannot_be_built_on_a_tampered_version(world, client):
    """The workstation read the formula before the tampering; the service re-reads it when
    building the new version and refuses."""
    from app.formula.hashing import proposal_request_hash
    from tests.helpers import PIN

    author = make_user(world, [Role.AUTHOR])
    headers = author.login(client)
    formula = client.get(f"{API}/formulas/F-001", headers=headers).json()
    body = {
        "parameter": "label_text",
        "new_value": "v4",
        "unit": "text",
        "reason": "artwork update",
        "change_reference": "CC-2026-020",
        "base_version": formula["active_version"],
    }
    challenge = client.post(f"{API}/auth/challenge", json={"purpose": "N2"}).json()
    body["proof"] = author.proof(challenge, proposal_request_hash("F-001", body))
    body["pin"] = PIN
    _edit_dose(world, 1, "999")
    response = client.post(f"{API}/formulas/F-001/change-requests", json=body, headers=headers)
    assert response.status_code == 503 and "999" not in response.text
    raw = _sql(world, "SELECT COUNT(*) FROM formula_versions WHERE formula_id='F-001'")
    assert raw.scalar_one() == 1  # nothing built on the tampered version


def test_rolling_the_formula_back_to_an_older_signed_version_is_detected(world, client):
    author = make_user(world, [Role.AUTHOR])
    from tests.helpers import PIN

    assert propose_change(client, author, "label_text", "v4", pin=PIN).status_code == 201
    assert world.state.services.formula.read("F-001").active_version == 2
    _sql(world, "UPDATE formulas SET active_version=1 WHERE formula_id='F-001'")
    headers, _ = user_headers(world, Role.READER)
    assert client.get(f"{API}/formulas/F-001", headers=headers).status_code == 503


def test_removing_a_signature_is_detected(world, client):
    _sql(world, "UPDATE formula_versions SET signature=NULL WHERE formula_id='F-001'")
    headers, _ = user_headers(world, Role.READER)
    assert client.get(f"{API}/formulas/F-001", headers=headers).status_code == 503


def test_every_new_version_is_signed(world, client):
    from tests.helpers import PIN

    author = make_user(world, [Role.AUTHOR])
    propose_change(client, author, "label_text", "v4", pin=PIN)
    unsigned = _sql(
        world, "SELECT COUNT(*) FROM formula_versions WHERE signature IS NULL"
    ).scalar_one()
    assert unsigned == 0


def test_a_database_from_before_signing_is_migrated_once(tmp_path):
    url = f"sqlite:///{(tmp_path / 'mes.db').as_posix()}"
    db = Database(url)
    with db.engine.begin() as c:  # the schema before signed versions
        c.execute(
            text(
                "CREATE TABLE formulas (formula_id VARCHAR(32) PRIMARY KEY, name VARCHAR(128),"
                " active_version INTEGER)"
            )
        )
        c.execute(
            text(
                "CREATE TABLE formula_versions (formula_id VARCHAR(32), version INTEGER,"
                " parameters TEXT, created_at DATETIME, change_request_id VARCHAR(36),"
                " PRIMARY KEY (formula_id, version))"
            )
        )
        c.execute(text("INSERT INTO formulas VALUES ('F-9', 'legacy', 1)"))
        c.execute(
            text("INSERT INTO formula_versions VALUES ('F-9', 1, :p, '2026-01-01 00:00:00', NULL)"),
            {"p": json.dumps([dict(name="dose", value="5", unit="mg", critical=True)])},
        )
    db.engine.dispose()
    app = make_app(mes_db_url=url)
    assert app.state.services.formula.read("F-9").parameters[0].value == "5"
    events = app.state.services.audit.events(limit=100)
    assert any(e.outcome == "formula_versions_signed_on_migration" for e in events)


def test_the_approvers_list_refuses_a_tampered_base_version(world, client):
    author = make_user(world, [Role.AUTHOR])
    from tests.helpers import enrol_biometrics

    enrol_biometrics(world, author, 5)
    assert propose_change(client, author, "active_ingredient_dose", "505").status_code == 201
    _edit_dose(world, 1, "999")
    headers, _ = user_headers(world, Role.QP_APPROVER)
    response = client.get(f"{API}/change-requests", headers=headers)
    assert response.status_code == 503 and "999" not in response.text


# ---- improvements 4.4: restoring an old, validly signed state (header + signature) -----------


def _restore_backup_of_version_1(world, client):
    """Take a 'backup' of the formula at version 1, apply an N2 change (version 2), then restore
    the backup: old header row WITH its old valid signature, and the newer version deleted."""
    from tests.helpers import PIN

    backup = _sql(
        world, "SELECT active_version, head_signature FROM formulas WHERE formula_id='F-001'"
    ).one()
    author = make_user(world, [Role.AUTHOR])
    assert propose_change(client, author, "label_text", "v4", pin=PIN).status_code == 201
    _sql(world, "DELETE FROM formula_versions WHERE formula_id='F-001' AND version=2")
    _sql(
        world,
        "UPDATE formulas SET active_version=:v, head_signature=:s WHERE formula_id='F-001'",
        v=backup.active_version,
        s=backup.head_signature,
    )


def test_restoring_an_old_signed_state_is_detected_as_a_rollback(world, client):
    _restore_backup_of_version_1(world, client)
    headers, _ = user_headers(world, Role.READER)
    response = client.get(f"{API}/formulas/F-001", headers=headers)
    assert response.status_code == 503
    assert "formula_rolled_back" in _alerts(world)


def test_a_rollback_is_detected_after_a_restart_from_the_audit_log(world, client):
    _restore_backup_of_version_1(world, client)
    world.state.services.formula.forget_version_marks()  # what a restarted process knows
    headers, _ = user_headers(world, Role.READER)
    assert client.get(f"{API}/formulas/F-001", headers=headers).status_code == 503
    assert "formula_rolled_back" in _alerts(world)


def test_each_activation_records_its_version_in_the_audit_log(world, client):
    from tests.helpers import PIN

    author = make_user(world, [Role.AUTHOR])
    propose_change(client, author, "label_text", "v4", pin=PIN)
    applied = [
        e.details
        for e in world.state.services.audit.events(limit=1000)
        if e.outcome == "change_applied"
    ]
    assert applied[-1]["formula"] == "F-001" and applied[-1]["version"] == 2
