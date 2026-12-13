"""Degraded scenarios and the non-biometric alternative method."""

from datetime import timedelta

import jwt
import pytest

from app.biometric.face import UnavailableFaceBackend
from app.contracts.common import LifecycleState as S
from app.contracts.common import Role
from app.crypto.ecdsa import generate_private_key
from tests.helpers import (
    API,
    enrol_biometrics,
    make_csr_pem,
    make_user,
    post_fallback,
    propose_change,
    read_formula,
)


@pytest.fixture
def mes(app):
    app.state.services.formula.seed_demo()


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


@pytest.fixture
def second_approver(app, mes):
    user = make_user(app, [Role.QP_APPROVER])
    enrol_biometrics(app, user, 9)
    return user


def _pending(client, author, value="505"):
    response = propose_change(client, author, "active_ingredient_dose", value)
    assert response.status_code == 201, response.text
    return response.json()


def _wrong_face(client, author, times=1):
    return [
        propose_change(client, author, "active_ingredient_dose", "505", face_id=77).status_code
        for _ in range(times)
    ]


# ---- 3 biometric refusals: temporary lockout, then the alternative method ------------------------------  # noqa: E501


def test_three_consecutive_refusals_lock_biometrics_for_a_while(app, client, author):
    assert _wrong_face(client, author, 3) == [401, 401, 401]
    genuine = propose_change(client, author, "active_ingredient_dose", "505")
    assert genuine.status_code == 401 and genuine.json() == {"error": "refused"}  # locked, uniform
    events = app.state.services.audit.events(limit=500)
    assert any(e.outcome == "biometric_locked" for e in events)


def test_the_lockout_ends_after_its_duration(app, client, author):
    _wrong_face(client, author, 3)
    app.state.services.clock.advance(timedelta(seconds=901))
    assert propose_change(client, author, "active_ingredient_dose", "505").status_code == 201


def test_two_refusals_then_a_success_do_not_lock(app, client, author):
    assert _wrong_face(client, author, 2) == [401, 401]
    assert propose_change(client, author, "active_ingredient_dose", "505").status_code == 201
    assert _wrong_face(client, author, 2) == [401, 401]
    assert propose_change(client, author, "active_ingredient_dose", "506").status_code == 201


def test_the_lockout_is_per_person(app, client, author, approver):
    _wrong_face(client, author, 3)
    cr_author = propose_change(
        client, approver, "active_ingredient_dose", "505", face_id=8, finger_id=8
    )
    assert cr_author.status_code in (201, 403)  # the approver is not the author role: 403 by RBAC
    other = make_user(app, [Role.AUTHOR])
    enrol_biometrics(app, other, 11)
    assert (
        propose_change(
            client, other, "active_ingredient_dose", "505", face_id=11, finger_id=11
        ).status_code
        == 201
    )


def test_bad_captures_never_count_towards_the_lockout(app, client, author):
    codes = [
        propose_change(
            client, author, "active_ingredient_dose", "505", face_kwargs={"blur": 4}
        ).status_code
        for _ in range(5)
    ]
    assert codes == [422] * 5
    assert propose_change(client, author, "active_ingredient_dose", "505").status_code == 201


# ---- attack detected: refuse, alert, suspend ---------------------------------------------------------------------  # noqa: E501


def test_a_presentation_attack_suspends_the_account_and_alerts(app, client, author):
    services = app.state.services
    headers = author.login(client)
    response = propose_change(
        client, author, "active_ingredient_dose", "505", face_kwargs={"moire": 60}, headers=headers
    )
    assert response.status_code == 401
    assert services.identity.get(author.subject_id).state == S.SUSPENDED
    assert services.pki.get(author.serial).status == "suspended"
    assert any(e.type.value == "attack_alert" for e in services.audit.events(limit=500))
    assert client.get(f"{API}/me/events", headers=headers).status_code == 401  # session is dead


def test_a_suspended_person_can_be_reactivated_by_the_security_admin(app, client, author):
    from tests.helpers import user_headers

    propose_change(client, author, "active_ingredient_dose", "505", face_kwargs={"moire": 60})
    admin, _ = user_headers(app, Role.SEC_ADMIN)
    r = client.post(
        f"{API}/subjects/{author.subject_id}/reactivate",
        json={"reason": "checked on site"},
        headers=admin,
    )
    assert r.status_code == 200
    assert propose_change(client, author, "active_ingredient_dose", "505").status_code == 201


# ---- biometric service down ----------------------------------------------------------------------------------------  # noqa: E501


def test_when_the_biometric_service_is_down_the_change_is_refused_with_503_and_logged(
    app, client, author
):
    app.state.services.biometric.face = UnavailableFaceBackend("down for maintenance")
    response = propose_change(client, author, "active_ingredient_dose", "505")
    assert response.status_code == 503 and response.json() == {"error": "biometric_unavailable"}
    assert any(
        e.outcome == "biometric_unavailable" for e in app.state.services.audit.events(limit=500)
    )


# ---- alternative method: certificate + PIN + countersignature -----------------------------------------------------------  # noqa: E501


def _lock(app, person):
    for _ in range(3):
        app.state.services.degraded.record(
            person.subject_id, type("O", (), {"cause": "below_threshold"})()
        )


def test_fallback_approves_when_biometrics_are_locked_and_is_marked_as_an_exception(
    app, client, author, approver, second_approver
):
    cr = _pending(client, author)
    _lock(app, approver)
    response = post_fallback(client, approver, second_approver, cr)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "approved_active" and body["exception"] is True
    claims = jwt.decode(
        body["assertion_jws"],
        app.state.services.vault.signer("assertion").public_key_pem(),
        algorithms=["ES256"],
        options={"verify_aud": False},
    )
    assert claims["method"] == "fallback" and claims["modalities"] == []
    assert claims["cosigner"] == str(second_approver.subject_id)
    assert read_formula(client, approver.login(client))["active_version"] == 2
    events = app.state.services.audit.events(limit=500)
    assert any(e.type.value == "fallback_exception" for e in events)


def test_fallback_is_also_allowed_when_the_biometric_service_is_down(
    app, client, author, approver, second_approver
):
    cr = _pending(client, author)
    app.state.services.biometric.face = UnavailableFaceBackend("down")
    assert post_fallback(client, approver, second_approver, cr).status_code == 200


def test_fallback_is_refused_while_biometrics_work(app, client, author, approver, second_approver):
    cr = _pending(client, author)
    response = post_fallback(client, approver, second_approver, cr)
    assert response.status_code == 403 and response.json() == {"error": "forbidden"}
    assert read_formula(client, approver.login(client))["active_version"] == 1


def test_fallback_needs_a_different_countersigner(app, client, author, approver):
    cr = _pending(client, author)
    _lock(app, approver)
    assert post_fallback(client, approver, approver, cr).status_code == 403


def test_the_author_cannot_countersign_their_own_change(app, client, mes):
    both = make_user(app, [Role.AUTHOR, Role.QA_APPROVER])
    enrol_biometrics(app, both, 5)
    other = make_user(app, [Role.QP_APPROVER])
    cr = _pending(client, both)
    _lock(app, other)
    assert post_fallback(client, other, both, cr).status_code == 403


def test_a_countersigner_without_an_approval_role_is_refused(app, client, author, approver):
    reader = make_user(app, [Role.READER])
    cr = _pending(client, author)
    _lock(app, approver)
    assert post_fallback(client, approver, reader, cr).status_code == 403


@pytest.mark.parametrize("which", ["signer", "cosigner"])
def test_a_wrong_pin_is_refused(app, client, author, approver, second_approver, which):
    cr = _pending(client, author)
    _lock(app, approver)
    pins = {"signer_pin": "000000"} if which == "signer" else {"cosigner_pin": "000000"}
    response = post_fallback(client, approver, second_approver, cr, **pins)
    assert response.status_code == 401 and response.json() == {"error": "refused"}
    assert read_formula(client, approver.login(client))["active_version"] == 1


def test_repeated_wrong_pins_suspend_the_account(app, client, author, approver, second_approver):
    cr = _pending(client, author)
    _lock(app, approver)
    services = app.state.services
    for _ in range(3):
        post_fallback(
            client,
            approver,
            second_approver,
            cr,
            signer_pin="000000",
            headers=approver.login(client),
        ) if (services.identity.get(approver.subject_id).state == S.ACTIVE) else None
    assert services.identity.get(approver.subject_id).state == S.SUSPENDED


def test_fallback_on_a_tampered_request_is_refused(app, client, author, approver, second_approver):
    from sqlalchemy import text

    cr = _pending(client, author)
    _lock(app, approver)
    with app.state.services.formula.db.engine.begin() as c:
        c.execute(
            text("UPDATE change_requests SET new_value='999' WHERE id=:i"),
            {"i": cr["change_request_id"]},
        )
    assert post_fallback(client, approver, second_approver, cr).status_code == 409


def test_fallback_proofs_cannot_be_replayed(app, client, author, approver, second_approver):
    from tests.helpers import fallback_body

    cr = _pending(client, author)
    _lock(app, approver)
    headers = approver.login(client)
    body = fallback_body(client, approver, second_approver, cr)
    url = f"{API}/change-requests/{cr['change_request_id']}/fallback-cosign"
    assert client.post(url, json=body, headers=headers).status_code == 200
    assert client.post(url, json=body, headers=headers).status_code in (401, 409)


def test_the_mes_verifies_a_fallback_approval(app, client, author, approver, second_approver):
    cr = _pending(client, author)
    _lock(app, approver)
    post_fallback(client, approver, second_approver, cr)
    assert app.state.services.formula.verify_change_request(cr["change_request_id"]) is True


# ---- lost or stolen token ----------------------------------------------------------------------------------------------  # noqa: E501


def test_lost_token_is_suspended_then_replaced_after_an_identity_check(app, client, author):
    from tests.helpers import TestUser, user_headers

    admin, _ = user_headers(app, Role.SEC_ADMIN)
    old = author
    r = client.post(
        f"{API}/pki/certificates/{old.serial}/revoke",
        json={"reason": "certificate_hold"},
        headers=admin,
    )
    assert r.json()["status"] == "suspended"
    challenge = client.post(f"{API}/auth/challenge", json={"purpose": "session"}).json()
    from tests.helpers import session_request_hash

    stolen = client.post(
        f"{API}/auth/session",
        json={"proof": old.proof(challenge, session_request_hash(challenge["challenge_id"]))},
    )
    assert stolen.status_code == 401  # the lost token no longer works
    new_key = generate_private_key()
    issued = client.post(
        f"{API}/pki/certificates",
        json={"subject_id": str(old.subject_id), "csr_pem": make_csr_pem(new_key)},
        headers=admin,
    ).json()
    client.post(
        f"{API}/pki/certificates/{old.serial}/revoke",
        json={"reason": "key_compromise"},
        headers=admin,
    )
    replacement = TestUser(old.subject_id, new_key, issued["serial"], app)
    assert replacement.login(client)
    assert propose_change(client, replacement, "active_ingredient_dose", "505").status_code == 201
