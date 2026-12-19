"""Simulated MES and the N1 to N4 flows with the signed assertion."""

import json

import jwt
import pytest
from sqlalchemy import text

from app.contracts.common import Role
from app.crypto.ecdsa import b64d, generate_private_key, verify_raw
from app.formula.hashing import proposal_request_hash
from tests.helpers import (
    API,
    PIN,
    approve_change,
    enrol_biometrics,
    make_user,
    propose_change,
    read_formula,
)


@pytest.fixture
def mes(app):
    app.state.services.formula.seed_demo()
    return app.state.services.formula


@pytest.fixture
def author(app, mes):
    user = make_user(app, [Role.AUTHOR])
    enrol_biometrics(app, user, 5)
    return user


@pytest.fixture
def approver(app, mes):
    user = make_user(app, [Role.QA_APPROVER])
    enrol_biometrics(app, user, 8)
    return user


def _public_pem(app):
    return app.state.services.vault.signer("assertion").public_key_pem()


def _pending(client, author, value="505"):
    response = propose_change(client, author, "active_ingredient_dose", value)
    assert response.status_code == 201, response.text
    return response.json()


# ---- N1 -------------------------------------------------------------------------------------------  # noqa: E501


def test_n1_reader_reads_the_active_formula_without_biometrics(app, client, mes):
    reader = make_user(app, [Role.READER]).login(client)
    formula = client.get(f"{API}/formulas/F-001", headers=reader).json()
    assert formula["active_version"] == 1
    names = {p["name"]: p["critical"] for p in formula["parameters"]}
    assert names["active_ingredient_dose"] is True and names["label_text"] is False


def test_unknown_formula_is_404(app, client, mes):
    reader = make_user(app, [Role.READER]).login(client)
    assert client.get(f"{API}/formulas/NOPE", headers=reader).status_code == 404


# ---- N2: certificate + PIN ------------------------------------------------------------------------  # noqa: E501


def test_n2_non_critical_change_with_certificate_and_pin_is_applied_at_once(app, client, author):
    response = propose_change(client, author, "label_text", "v4", pin=PIN)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["level"] == "N2" and body["status"] == "applied" and body["assertion_jws"] is None
    formula = read_formula(client, author.login(client))
    assert formula["active_version"] == 2
    assert {p["name"]: p["value"] for p in formula["parameters"]}["label_text"] == "v4"


def test_n2_cannot_change_any_criticality_and_leaves_a_signed_trace(app, client, author):
    """What the N2 choice relies on (docs/report/01_use_case.md): one person with certificate
    + PIN can only change a VALUE of a non-critical parameter, never what is critical, and the
    change is signed by them, audited with its level, and versioned under a signature."""
    headers = author.login(client)
    before = {p["name"]: p["critical"] for p in read_formula(client, headers)["parameters"]}
    response = propose_change(client, author, "label_text", "v4", pin=PIN, headers=headers)
    assert response.status_code == 201
    after = {p["name"]: p["critical"] for p in read_formula(client, headers)["parameters"]}
    assert after == before
    cr_id = response.json()["change_request_id"]
    with app.state.services.formula.db.engine.connect() as c:
        row = c.execute(
            text("SELECT author_id, proposal_signature FROM change_requests WHERE id=:i"),
            {"i": cr_id},
        ).one()
    assert row.author_id == str(author.subject_id) and row.proposal_signature
    applied = [
        e
        for e in app.state.services.audit.events(limit=500)
        if e.outcome == "change_applied" and e.details.get("change_request") == cr_id
    ]
    assert len(applied) == 1 and applied[0].details["level"] == "N2"
    assert applied[0].actor == str(author.subject_id)


def test_n2_wrong_pin_is_refused_and_changes_nothing(app, client, author):
    response = propose_change(client, author, "label_text", "v4", pin="000000")
    assert response.status_code == 401 and response.json() == {"error": "refused"}
    assert read_formula(client, author.login(client))["active_version"] == 1


def test_n2_without_a_pin_is_refused(app, client, author):
    assert propose_change(client, author, "label_text", "v4").status_code == 422


def test_n2_needs_no_biometrics(app, client, author):
    response = propose_change(client, author, "label_text", "v4", pin=PIN, with_samples=False)
    assert response.status_code == 201


# ---- N3: certificate + face + fingerprint ----------------------------------------------------------  # noqa: E501


def test_n3_genuine_author_proposes_and_gets_a_pending_signed_proposal(app, client, author):
    body = _pending(client, author)
    assert body["level"] == "N3" and body["status"] == "pending_approval"
    assert read_formula(client, author.login(client))["active_version"] == 1  # not applied yet
    claims = jwt.decode(
        body["proposal_assertion_jws"],
        _public_pem(app),
        algorithms=["ES256"],
        options={"verify_aud": False},
    )
    assert claims["sub"] == str(author.subject_id) and claims["role"] == "author"
    assert claims["level"] == "N3" and claims["modalities"] == ["face", "fingerprint"]
    assert claims["request_hash"] == body["request_hash"]
    assert claims["change_request_id"] == body["change_request_id"] and claims["decision_id"]
    assert verify_raw(
        app.state.services.pki.verify(author.serial).public_key,
        _stored(app, body["change_request_id"], "proposal_message"),
        b64d(claims["user_signature"]),
    )


def _stored(app, cr_id, column):
    queries = {
        "proposal_message": text("SELECT proposal_message FROM change_requests WHERE id=:i"),
        "proposal_signature": text("SELECT proposal_signature FROM change_requests WHERE id=:i"),
    }
    with app.state.services.formula.db.engine.connect() as c:
        return b64d(c.execute(queries[column], {"i": cr_id}).scalar())


def test_n3_valid_certificate_with_another_persons_face_is_refused(app, client, author):
    response = propose_change(client, author, "active_ingredient_dose", "505", face_id=9)
    assert response.status_code == 401 and response.json() == {"error": "refused"}
    assert app.state.services.formula.count_change_requests() == 0


def test_n3_valid_certificate_with_another_persons_fingerprint_is_refused(app, client, author):
    response = propose_change(client, author, "active_ingredient_dose", "505", finger_id=9)
    assert response.status_code == 401


def test_n3_screen_replay_is_refused(app, client, author):
    response = propose_change(
        client, author, "active_ingredient_dose", "505", face_kwargs={"moire": 60}
    )
    assert response.status_code == 401


def test_n3_samples_signed_with_the_wrong_key_are_refused(app, client, author):
    response = propose_change(
        client, author, "active_ingredient_dose", "505", sign_samples_with=generate_private_key()
    )
    assert response.status_code == 401 and response.json() == {"error": "refused"}


def test_n3_without_samples_is_rejected(app, client, author):
    assert (
        propose_change(
            client, author, "active_ingredient_dose", "505", with_samples=False
        ).status_code
        == 422
    )


def test_n3_bad_capture_is_an_acquisition_error(app, client, author):
    response = propose_change(
        client, author, "active_ingredient_dose", "505", face_kwargs={"blur": 4}
    )
    assert response.status_code == 422 and response.json()["error"] == "acquisition_error"


def test_n3_stale_base_version_is_a_conflict(app, client, author):
    assert (
        propose_change(client, author, "active_ingredient_dose", "505", base_version=7).status_code
        == 409
    )


def test_n3_unknown_parameter_is_rejected(app, client, author):
    headers = author.login(client)
    body = {
        "parameter": "no_such",
        "new_value": "1",
        "unit": "mg",
        "reason": "reason",
        "change_reference": "x",
        "base_version": 1,
        "proof": author.proof({"challenge_id": "x", "nonce_b64": "AA=="}, "a" * 64),
    }
    assert (
        client.post(f"{API}/formulas/F-001/change-requests", json=body, headers=headers).status_code
        == 422
    )


def test_replaying_a_proposal_is_refused(app, client, author):
    headers = author.login(client)
    formula = read_formula(client, headers)
    body = {
        "parameter": "label_text",
        "new_value": "v9",
        "unit": "text",
        "reason": "reason ok",
        "change_reference": "CC-1",
        "base_version": 1,
    }
    challenge = client.post(f"{API}/auth/challenge", json={"purpose": "N2"}).json()
    body["proof"] = author.proof(challenge, proposal_request_hash("F-001", body))
    body["pin"] = PIN
    first = client.post(f"{API}/formulas/F-001/change-requests", json=body, headers=headers)
    assert first.status_code == 201 and formula
    again = client.post(
        f"{API}/formulas/F-001/change-requests", json={**body, "base_version": 1}, headers=headers
    )
    assert again.status_code in (401, 409)


def test_a_proof_signed_for_another_value_is_refused(app, client, author):
    headers = author.login(client)
    body = {
        "parameter": "label_text",
        "new_value": "v9",
        "unit": "text",
        "reason": "reason ok",
        "change_reference": "CC-1",
        "base_version": 1,
        "pin": PIN,
    }
    challenge = client.post(f"{API}/auth/challenge", json={"purpose": "N2"}).json()
    body["proof"] = author.proof(
        challenge, proposal_request_hash("F-001", {**body, "new_value": "v8"})
    )
    assert (
        client.post(f"{API}/formulas/F-001/change-requests", json=body, headers=headers).status_code
        == 401
    )


# ---- N4: approval by a different person -------------------------------------------------------------  # noqa: E501


def test_n4_different_approver_activates_the_new_version_with_a_signed_assertion(
    app, client, author, approver
):
    cr = _pending(client, author)
    response = approve_change(client, approver, cr, face_id=8, finger_id=8)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "approved_active"
    claims = jwt.decode(
        body["assertion_jws"], _public_pem(app), algorithms=["ES256"], options={"verify_aud": False}
    )
    assert claims["sub"] == str(approver.subject_id) and claims["role"] == "qa_approver"
    assert claims["level"] == "N4" and claims["change_request_id"] == cr["change_request_id"]
    formula = read_formula(client, approver.login(client))
    assert formula["active_version"] == 2
    assert {p["name"]: p["value"] for p in formula["parameters"]}["active_ingredient_dose"] == "505"


def test_n4_the_author_cannot_approve_their_own_change(app, client, mes):
    both = make_user(app, [Role.AUTHOR, Role.QA_APPROVER])
    enrol_biometrics(app, both, 5)
    cr = _pending(client, both)
    response = approve_change(client, both, cr)
    assert response.status_code == 403 and response.json() == {"error": "forbidden"}
    assert read_formula(client, both.login(client))["active_version"] == 1
    refused = [
        e for e in app.state.services.audit.events(limit=500) if e.outcome == "approver_is_author"
    ]
    assert refused


def test_n4_approver_with_another_persons_face_is_refused(app, client, author, approver):
    cr = _pending(client, author)
    response = approve_change(client, approver, cr, face_id=9, finger_id=8)
    assert response.status_code == 401
    assert read_formula(client, approver.login(client))["active_version"] == 1


def test_n4_a_change_cannot_be_approved_twice(app, client, author, approver):
    cr = _pending(client, author)
    assert approve_change(client, approver, cr, face_id=8, finger_id=8).status_code == 200
    assert approve_change(client, approver, cr, face_id=8, finger_id=8).status_code == 409


def test_n4_a_stale_proposal_cannot_be_activated(app, client, author, approver):
    first, second = _pending(client, author, "505"), _pending(client, author, "510")
    assert approve_change(client, approver, first, face_id=8, finger_id=8).status_code == 200
    assert approve_change(client, approver, second, face_id=8, finger_id=8).status_code == 409


def test_n4_approval_proof_cannot_be_reused_for_another_change(app, client, author, approver):
    first, second = _pending(client, author, "505"), _pending(client, author, "510")
    headers = approver.login(client)
    challenge = client.post(f"{API}/auth/challenge", json={"purpose": "N4"}).json()
    from app.formula.hashing import approval_request_hash
    from tests.helpers import probe_samples

    proof = approver.proof(
        challenge, approval_request_hash(first["change_request_id"], first["request_hash"])
    )
    body = {"proof": proof, "samples": probe_samples(approver, challenge, face_id=8, finger_id=8)}
    response = client.post(
        f"{API}/change-requests/{second['change_request_id']}/approve", json=body, headers=headers
    )
    assert response.status_code == 401


# ---- tampering --------------------------------------------------------------------------------------  # noqa: E501


def test_the_mes_verifies_an_untouched_change_request(app, client, author, mes):
    cr = _pending(client, author)
    assert mes.verify_change_request(cr["change_request_id"]) is True


def test_altering_the_request_after_signing_invalidates_the_signature(app, client, author, mes):
    cr = _pending(client, author)
    with mes.db.engine.begin() as c:
        c.execute(
            text("UPDATE change_requests SET new_value='999' WHERE id=:i"),
            {"i": cr["change_request_id"]},
        )
    assert mes.verify_change_request(cr["change_request_id"]) is False


def test_an_altered_request_cannot_be_approved(app, client, author, approver, mes):
    cr = _pending(client, author)
    with mes.db.engine.begin() as c:
        c.execute(
            text("UPDATE change_requests SET new_value='999' WHERE id=:i"),
            {"i": cr["change_request_id"]},
        )
    assert approve_change(client, approver, cr, face_id=8, finger_id=8).status_code in (401, 409)
    assert read_formula(client, approver.login(client))["active_version"] == 1


def test_a_modified_assertion_is_rejected(app, client, author):
    from app.crypto.jws import verify_jws

    cr = _pending(client, author)
    token = cr["proposal_assertion_jws"]
    public_key = app.state.services.vault.signer("assertion").public_key
    assert verify_jws(public_key, token)
    head, payload, sig = token.split(".")
    forged = json.loads(__import__("base64").urlsafe_b64decode(payload + "=="))
    forged["level"] = "N4"
    new_payload = (
        __import__("base64").urlsafe_b64encode(json.dumps(forged).encode()).rstrip(b"=").decode()
    )
    assert verify_jws(public_key, f"{head}.{new_payload}.{sig}") is None


def test_the_assertion_is_a_standard_es256_jws(app, client, author):
    cr = _pending(client, author)
    header = jwt.get_unverified_header(cr["proposal_assertion_jws"])
    assert header["alg"] == "ES256"


# ---- logging ---------------------------------------------------------------------------------------  # noqa: E501


def test_the_flow_is_logged_without_scores_or_images(app, client, author, approver):
    cr = _pending(client, author)
    approve_change(client, approver, cr, face_id=8, finger_id=8)
    events = app.state.services.audit.events(limit=500)
    kinds = {e.outcome for e in events}
    assert {"change_proposed", "change_approved"} <= kinds
    dump = " ".join(e.model_dump_json() for e in events)
    assert "image_b64" not in dump and "score" not in dump
