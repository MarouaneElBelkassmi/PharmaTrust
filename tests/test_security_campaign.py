"""Security test campaign (step 14): the 10 required tests plus extras, end to end via the API.

Run alone with:  pytest -m security     (scripts/run_security_campaign.py records the evidence)
"""

import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import text

from app.contracts.common import LifecycleState as S
from app.contracts.common import Role
from app.formula.hashing import approval_request_hash
from app.vault.service import KeyDestroyed, Vault, VaultError
from tests.fakes import make_face_image, make_finger_image
from tests.helpers import (
    API,
    approve_change,
    enrol_biometrics,
    make_user,
    probe_samples,
    propose_change,
    read_formula,
    session_request_hash,
    user_headers,
)

pytestmark = pytest.mark.security


@pytest.fixture
def world(app, client):
    app.state.services.formula.seed_demo()
    author = make_user(app, [Role.AUTHOR])
    enrol_biometrics(app, author, 5)
    approver = make_user(app, [Role.QA_APPROVER])
    enrol_biometrics(app, approver, 8)
    return type("World", (), {"author": author, "approver": approver})


def _pending(client, author, value="505"):
    response = propose_change(client, author, "active_ingredient_dose", value)
    assert response.status_code == 201, response.text
    return response.json()


def _approval_request(client, user, cr):
    headers = user.login(client)
    challenge = client.post(f"{API}/auth/challenge", json={"purpose": "N4"}).json()
    proof = user.proof(
        challenge, approval_request_hash(cr["change_request_id"], cr["request_hash"])
    )
    body = {"proof": proof, "samples": probe_samples(user, challenge, face_id=8, finger_id=8)}
    return f"{API}/change-requests/{cr['change_request_id']}/approve", body, headers


# 1 ---------------------------------------------------------------------------------------------------  # noqa: E501
def test_01_replaying_an_accepted_approval_is_refused_and_logged(app, client, world):
    cr = _pending(client, world.author)
    url, body, headers = _approval_request(client, world.approver, cr)
    assert client.post(url, json=body, headers=headers).status_code == 200
    replay = client.post(url, json=body, headers=headers)
    assert replay.status_code in (401, 409)
    assert read_formula(client, headers)["active_version"] == 2  # applied once, not twice
    events = app.state.services.audit.events(limit=500)
    assert any(
        e.outcome in ("approval_refused", "refused")
        and e.type.value in ("access_decision", "replay_rejected", "auth_attempt")
        for e in events[-6:]
    )


# 2 ---------------------------------------------------------------------------------------------------  # noqa: E501
def test_02_an_expired_challenge_is_refused(app, client, world):
    user = world.author
    proof = user.session_proof(client)
    app.state.services.clock.advance(timedelta(seconds=61))
    response = client.post(f"{API}/auth/session", json={"proof": proof})
    assert response.status_code == 401 and response.json() == {"error": "refused"}
    assert any(
        e.details.get("cause") == "expired_challenge"
        for e in app.state.services.audit.events(limit=500)
    )


# 3 ---------------------------------------------------------------------------------------------------  # noqa: E501
def test_03_signing_with_a_revoked_certificate_is_refused(app, client, world):
    admin, _ = user_headers(app, Role.SEC_ADMIN)
    headers = world.author.login(client)  # a session opened while the certificate was valid
    client.post(
        f"{API}/pki/certificates/{world.author.serial}/revoke",
        json={"reason": "key_compromise"},
        headers=admin,
    )
    assert (
        propose_change(
            client, world.author, "active_ingredient_dose", "505", headers=headers
        ).status_code
        == 401
    )
    challenge = client.post(f"{API}/auth/challenge", json={"purpose": "session"}).json()
    proof = world.author.proof(challenge, session_request_hash(challenge["challenge_id"]))
    assert client.post(f"{API}/auth/session", json={"proof": proof}).status_code == 401


# 4 ---------------------------------------------------------------------------------------------------  # noqa: E501
@pytest.mark.parametrize(
    "wrong", [{"face_id": 9}, {"finger_id": 9}, {"face_id": 9, "finger_id": 9}]
)
def test_04_right_certificate_with_another_persons_biometrics_is_refused(app, client, world, wrong):
    response = propose_change(client, world.author, "active_ingredient_dose", "505", **wrong)
    assert response.status_code == 401 and response.json() == {"error": "refused"}
    assert app.state.services.formula.count_change_requests() == 0


# 5 ---------------------------------------------------------------------------------------------------  # noqa: E501
def test_05_approving_your_own_change_is_refused_and_logged(app, client, world):
    both = make_user(app, [Role.AUTHOR, Role.QA_APPROVER])
    enrol_biometrics(app, both, 5)
    cr = _pending(client, both)
    response = approve_change(client, both, cr)
    assert response.status_code == 403 and response.json() == {"error": "forbidden"}
    assert any(
        e.outcome == "approver_is_author" for e in app.state.services.audit.events(limit=500)
    )


# 6 ---------------------------------------------------------------------------------------------------  # noqa: E501
@pytest.mark.parametrize(
    ("role", "method", "path"),
    [
        (Role.READER, "post", "/formulas/F-001/change-requests"),
        (Role.AUTHOR, "post", "/change-requests/00000000-0000-0000-0000-000000000000/approve"),
        (Role.QA_APPROVER, "post", "/subjects"),
        (Role.ENROLLER, "post", "/subjects/00000000-0000-0000-0000-000000000000/validate"),
        (Role.ENROLL_VALIDATOR, "post", "/subjects"),
        (Role.AUDITOR, "get", "/formulas/F-001"),
        (Role.AUTHOR, "get", "/audit/events"),
        (Role.SYS_ADMIN, "get", "/audit/events"),
        (Role.SEC_ADMIN, "post", "/biometric/verify"),
    ],
)
def test_06_a_route_called_with_an_insufficient_role_is_403(app, client, world, role, method, path):
    headers, _ = user_headers(app, role)
    kwargs = {"json": {}} if method == "post" else {}
    assert getattr(client, method)(f"{API}{path}", headers=headers, **kwargs).status_code == 403


# 7 ---------------------------------------------------------------------------------------------------  # noqa: E501
def test_07_the_template_database_is_unreadable_without_the_keys(tmp_path):
    from tests.helpers import make_app

    db, vault_db = tmp_path / "templates.db", tmp_path / "vault.db"
    app = make_app(template_db_url=f"sqlite:///{db}", vault_db_url=f"sqlite:///{vault_db}")
    services = app.state.services
    user = make_user(app, [Role.AUTHOR])
    enrol_biometrics(app, user, 5)
    face_id = services.templates.active_template_id(
        user.subject_id, __import__("app.contracts.common", fromlist=["Modality"]).Modality.FACE
    )
    plaintext = services.templates.get(face_id)
    dump = db.read_bytes()
    assert str(plaintext.vector[0]).encode() not in dump and b"embedding" not in dump
    stolen_vault = Vault(
        services.vault.db, services.clock, bytes(32)
    )  # attacker with the wrong master key
    with pytest.raises(VaultError):
        stolen_vault.get_data_key(str(face_id))


# 8 ---------------------------------------------------------------------------------------------------  # noqa: E501
def test_08_modifying_a_log_line_breaks_the_chain(app, client, world):
    auditor, _ = user_headers(app, Role.AUDITOR)
    _pending(client, world.author)
    assert client.get(f"{API}/audit/verify", headers=auditor).json()["valid"] is True
    from app.audit.guard import drop_append_only_guard

    drop_append_only_guard(app.state.services.audit.db.engine)  # attacker with owner rights
    with app.state.services.audit.db.engine.begin() as c:
        c.execute(
            text(
                "UPDATE audit_events SET outcome='tampered' WHERE seq=(SELECT MAX(seq)-2 FROM audit_events)"  # noqa: E501
            )
        )
    result = client.get(f"{API}/audit/verify", headers=auditor).json()
    assert result["valid"] is False and result["first_broken_seq"] is not None


# 9 ---------------------------------------------------------------------------------------------------  # noqa: E501
def test_09_a_revoked_person_cannot_authenticate_and_their_template_is_undecryptable(
    app, client, world
):
    services = app.state.services
    face_template = services.templates.active_template_id(
        world.author.subject_id,
        __import__("app.contracts.common", fromlist=["Modality"]).Modality.FACE,
    )
    headers = world.author.login(client)
    services.identity.transition(
        world.author.subject_id, S.REVOKED, actor="hr", reason="left the company"
    )
    assert (
        client.get(f"{API}/me/events", headers=headers).status_code == 401
    )  # session dies at once
    challenge = client.post(f"{API}/auth/challenge", json={"purpose": "session"}).json()
    proof = world.author.proof(challenge, session_request_hash(challenge["challenge_id"]))
    assert client.post(f"{API}/auth/session", json={"proof": proof}).status_code == 401
    with pytest.raises(KeyDestroyed):
        services.templates.get(face_template)


# 10 --------------------------------------------------------------------------------------------------  # noqa: E501
def test_10_static_analysis_reports_no_open_issue():
    run = subprocess.run(  # noqa: S603 - fixed command
        [sys.executable, "-m", "bandit", "-q", "-c", "pyproject.toml", "-r", "app", "evaluation"],
        capture_output=True,
        text=True,
        timeout=240,
        cwd=Path(__file__).resolve().parents[1],  # project root, wherever pytest is launched
    )
    assert run.returncode == 0, (run.stdout + run.stderr)[-1500:]


# extras ----------------------------------------------------------------------------------------------  # noqa: E501
def test_extra_unsigned_sample_injection_is_refused(app, client, world):
    other_key = __import__(
        "app.crypto.ecdsa", fromlist=["generate_private_key"]
    ).generate_private_key()
    response = propose_change(
        client, world.author, "active_ingredient_dose", "505", sign_samples_with=other_key
    )
    assert response.status_code == 401 and response.json() == {"error": "refused"}


def test_extra_the_refusal_looks_the_same_whatever_the_cause(app, client, world):
    bodies = set()
    for index, kwargs in enumerate(
        ({"face_id": 9}, {"finger_id": 9}, {"face_kwargs": {"moire": 150}})
    ):
        person = make_user(app, [Role.AUTHOR])
        enrol_biometrics(app, person, 20 + index)
        merged = {"face_id": 20 + index, "finger_id": 20 + index, **kwargs}
        if kwargs.get("face_id") == 9:
            merged["face_id"] = 99
        if kwargs.get("finger_id") == 9:
            merged["finger_id"] = 99
        response = propose_change(client, person, "active_ingredient_dose", "505", **merged)
        bodies.add((response.status_code, response.text))
    assert bodies == {(401, '{"error":"refused"}')}


def test_extra_no_score_or_image_appears_in_any_response_or_log(app, client, world):
    seen = []
    cr_resp = propose_change(client, world.author, "active_ingredient_dose", "505")
    seen.append(cr_resp.text)
    seen.append(
        propose_change(client, world.author, "active_ingredient_dose", "506", face_id=77).text
    )
    seen.append(approve_change(client, world.approver, cr_resp.json(), face_id=8, finger_id=8).text)
    seen += [e.model_dump_json() for e in app.state.services.audit.events(limit=1000)]
    blob = " ".join(seen).lower()
    assert "score" not in blob and "image_b64" not in blob and "vector" not in blob


def test_extra_hostile_input_in_identifiers_never_reaches_the_database(app, client, world):
    headers = world.author.login(client)
    for hostile in (
        "F-001'%20OR%20'1'='1",
        "F-001;DROP%20TABLE%20formulas",
        "..%2F..%2Fetc%2Fpasswd",
    ):
        assert client.get(f"{API}/formulas/{hostile}", headers=headers).status_code == 404
    assert read_formula(client, headers)["active_version"] == 1


def test_extra_a_face_without_the_requested_head_movement_is_refused(app, client, world):
    still = propose_change(
        client, world.author, "active_ingredient_dose", "505", face_kwargs={"yaw": 0.0}
    )
    assert still.status_code == 201  # helper performs the movement by default
    headers = world.author.login(client)
    formula = read_formula(client, headers)
    challenge = client.post(f"{API}/auth/challenge", json={"purpose": "N3"}).json()
    from app.contracts.common import Modality
    from app.formula.hashing import proposal_request_hash
    from tests.helpers import signed_sample

    body = {
        "parameter": "active_ingredient_dose",
        "new_value": "507",
        "unit": "mg",
        "reason": "no movement",
        "change_reference": "CC-5",
        "base_version": formula["active_version"],
    }
    body["proof"] = world.author.proof(challenge, proposal_request_hash("F-001", body))
    still_frame = [make_face_image(5)]  # the extra frame shows no head turn
    body["samples"] = [
        signed_sample(
            world.author,
            Modality.FACE,
            make_face_image(5),
            challenge["challenge_id"],
            extra=still_frame,
        ),
        signed_sample(
            world.author, Modality.FINGERPRINT, make_finger_image(5), challenge["challenge_id"]
        ),
    ]
    assert (
        client.post(f"{API}/formulas/F-001/change-requests", json=body, headers=headers).status_code
        == 401
    )
