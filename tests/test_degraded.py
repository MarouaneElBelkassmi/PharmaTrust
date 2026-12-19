"""Degraded scenarios and the non-biometric alternative method."""

import json
from datetime import timedelta

import jwt
import pytest

from app.biometric.face import UnavailableFaceBackend
from app.contracts.common import LifecycleState as S
from app.contracts.common import Role
from app.crypto.ecdsa import generate_private_key
from tests.helpers import (
    API,
    PIN,
    approve_change,
    authorise_fallback,
    enrol_biometrics,
    make_csr_pem,
    make_user,
    post_fallback,
    propose_change,
    read_formula,
    user_headers,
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


# ---- attack detected (A4): refuse, alert, lock; suspend only on a repeat ----------------------


def _replay(client, author, **kwargs):
    return propose_change(
        client, author, "active_ingredient_dose", "505", face_kwargs={"moire": 60}, **kwargs
    )


def _alerts(services):
    return [e for e in services.audit.events(limit=1000) if e.type.value == "attack_alert"]


def test_a_first_presentation_attack_locks_biometrics_and_alerts(app, client, author):
    """The PAD is an unvalidated heuristic: one failure may be an honest user (reflections,
    lighting). It locks biometrics like refusals do and alerts, it does NOT suspend."""
    services = app.state.services
    headers = author.login(client)
    assert _replay(client, author, headers=headers).status_code == 401
    assert services.identity.get(author.subject_id).state == S.ACTIVE
    assert services.pki.get(author.serial).status == "valid"
    assert services.degraded.is_locked(author.subject_id)
    alerts = _alerts(services)
    assert [(a.outcome, a.details["action"]) for a in alerts] == [
        ("presentation_attack_suspected", "biometric_locked")
    ]
    genuine = propose_change(client, author, "active_ingredient_dose", "505", headers=headers)
    assert genuine.status_code == 401 and genuine.json() == {"error": "refused"}  # locked
    assert client.get(f"{API}/me/events", headers=headers).status_code == 200  # N1 still works


def test_the_pad_lock_ends_like_a_normal_lockout(app, client, author):
    _replay(client, author)
    app.state.services.clock.advance(timedelta(seconds=901))
    assert propose_change(client, author, "active_ingredient_dose", "505").status_code == 201


def test_a_repeated_presentation_attack_within_the_window_suspends_the_account(app, client, author):
    services = app.state.services
    _replay(client, author)
    services.clock.advance(timedelta(seconds=901))  # the lock is over, the window is not
    headers = author.login(client)
    assert _replay(client, author, headers=headers).status_code == 401
    assert services.identity.get(author.subject_id).state == S.SUSPENDED
    assert services.pki.get(author.serial).status == "suspended"
    assert [a.details["action"] for a in _alerts(services)] == [
        "biometric_locked",
        "account_suspended",
    ]  # ATTACK_ALERT on every failure
    assert client.get(f"{API}/me/events", headers=headers).status_code == 401  # session is dead


def test_a_presentation_attack_after_the_window_only_locks_again(app, client, author):
    services = app.state.services
    _replay(client, author)
    services.clock.advance(timedelta(hours=24, seconds=1))
    _replay(client, author)
    assert services.identity.get(author.subject_id).state == S.ACTIVE
    assert [a.details["action"] for a in _alerts(services)] == ["biometric_locked"] * 2


def test_the_alternative_method_stays_available_after_a_pad_lock(
    app, client, author, approver, second_approver
):
    cr = _pending(client, author)
    replayed = approve_change(
        client, approver, cr, face_id=8, finger_id=8, face_kwargs={"moire": 60}
    )
    assert replayed.status_code == 401
    assert app.state.services.degraded.is_locked(approver.subject_id)
    response = post_fallback(client, approver, second_approver, cr)
    assert response.status_code == 200 and response.json()["exception"] is True


def test_a_suspended_person_can_be_reactivated_by_the_security_admin(app, client, author):
    from tests.helpers import user_headers

    _replay(client, author)
    app.state.services.clock.advance(timedelta(seconds=901))
    _replay(client, author)  # repeat: suspended
    assert app.state.services.identity.get(author.subject_id).state == S.SUSPENDED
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
    authorise_fallback(client, approver, cr)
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


# ---- A13: decision - no biometric bypass for proposing a critical (N3) change ----------------


def _all_requests(app):
    formula = app.state.services.formula
    statuses = ("pending_approval", "approved_active", "applied", "refused")
    return [r for status in statuses for r in formula.list_change_requests(status)]


def test_a13_a_critical_change_cannot_be_proposed_with_certificate_and_pin_only(
    app, client, author
):
    response = propose_change(
        client, author, "active_ingredient_dose", "505", with_samples=False, pin=PIN
    )
    assert response.status_code in (401, 422)
    assert _all_requests(app) == []


def test_a13_while_biometrics_are_locked_a_critical_proposal_stays_refused(app, client, author):
    for _ in range(3):
        propose_change(client, author, "active_ingredient_dose", "505", face_id=77)
    assert app.state.services.degraded.is_locked(author.subject_id)
    for kwargs in ({}, {"pin": PIN}):
        response = propose_change(client, author, "active_ingredient_dose", "505", **kwargs)
        assert response.status_code == 401 and response.json() == {"error": "refused"}
    assert _all_requests(app) == []


def test_a13_the_alternative_method_exists_for_approvals_only(app):
    fallbacks = {path for path in app.openapi()["paths"] if "fallback" in path}
    assert fallbacks == {
        "/api/v1/change-requests/{change_request_id}/fallback-cosign",  # the approval
        "/api/v1/change-requests/{change_request_id}/fallback-authorisations",  # sec_admin
        "/api/v1/change-requests/{change_request_id}/fallback-requests",  # locked approver asks
        "/api/v1/fallback-requests",  # sec_admin lists the requests (4.2)
    }
    assert not any(path.startswith("/api/v1/formulas") for path in fallbacks)  # no proposal path


# ---- limit S4 P1: an approver cannot lock themselves out to skip biometrics -------------------


def _locked_pending(app, client, author, approver):
    cr = _pending(client, author)
    for _ in range(3):
        approve_change(client, approver, cr, face_id=77, finger_id=8)
    assert app.state.services.degraded.is_locked(approver.subject_id)
    return cr


def test_a_locked_approver_needs_a_sec_admin_authorisation(
    app, client, author, approver, second_approver
):
    cr = _locked_pending(app, client, author, approver)
    refused = post_fallback(client, approver, second_approver, cr, authorise=False)
    assert refused.status_code == 403
    assert any(
        e.outcome == "fallback_not_allowed" and e.details.get("cause") == "not_authorised"
        for e in app.state.services.audit.events(limit=500)
    )
    granted = authorise_fallback(client, approver, cr)
    assert granted.status_code == 201
    response = post_fallback(client, approver, second_approver, cr, authorise=False)
    assert response.status_code == 200 and response.json()["exception"] is True


def test_an_authorisation_is_single_use_and_for_one_request(
    app, client, author, approver, second_approver
):
    first = _locked_pending(app, client, author, approver)
    second = propose_change(client, author, "mixing_time", "16", face_id=5)
    assert second.status_code == 201, second.text
    second = second.json()
    authorise_fallback(client, approver, first)
    assert (
        post_fallback(client, approver, second_approver, second, authorise=False).status_code == 403
    )
    assert (
        post_fallback(client, approver, second_approver, first, authorise=False).status_code == 200
    )


def test_an_authorisation_expires(app, client, author, approver, second_approver):
    cr = _locked_pending(app, client, author, approver)
    authorise_fallback(client, approver, cr)
    app.state.services.clock.advance(timedelta(seconds=1801))
    app.state.services.degraded.tracker.lock(  # still locked, the authorisation is not
        str(approver.subject_id), app.state.services.clock.now() + timedelta(seconds=900)
    )
    assert post_fallback(client, approver, second_approver, cr, authorise=False).status_code == 403


def test_only_an_independent_sec_admin_can_authorise(app, client, author, approver):
    cr = _locked_pending(app, client, author, approver)
    as_approver = authorise_fallback(client, approver, cr, headers=approver.login(client))
    assert as_approver.status_code == 403  # not a sec_admin
    admin_author = make_user(app, [Role.SEC_ADMIN, Role.AUTHOR])
    enrol_biometrics(app, admin_author, 6)
    own = propose_change(client, admin_author, "mixing_time", "16", face_id=6, finger_id=6)
    assert own.status_code == 201, own.text
    refused = authorise_fallback(client, approver, own.json(), headers=admin_author.login(client))
    assert refused.status_code == 403  # the author of the change
    from app.identity.rules import SeparationOfDutiesError

    with pytest.raises(SeparationOfDutiesError):  # so no admin can be the locked approver
        make_user(app, [Role.SEC_ADMIN, Role.QA_APPROVER])


def test_no_authorisation_is_needed_when_the_biometric_service_is_down(
    app, client, author, approver, second_approver
):
    cr = _pending(client, author)
    app.state.services.biometric.face = UnavailableFaceBackend("down")
    response = post_fallback(client, approver, second_approver, cr, authorise=False)
    assert response.status_code == 200


# ---- improvements 4.2: the locked approver ASKS, the sec_admin sees and authorises -----------


def _ask(client, person, cr, reason="locked after three refusals, batch waiting"):
    return client.post(
        f"{API}/change-requests/{cr['change_request_id']}/fallback-requests",
        json={"reason": reason},
        headers=person.login(client),
    )


def _requests(app, client):
    headers, _ = user_headers(app, Role.SEC_ADMIN)
    return client.get(f"{API}/fallback-requests", headers=headers)


def test_a_locked_approver_asks_and_the_sec_admin_sees_the_request(app, client, author, approver):
    cr = _locked_pending(app, client, author, approver)
    asked = _ask(client, approver, cr)
    assert asked.status_code == 201 and asked.json()["status"] == "pending"
    listed = _requests(app, client)
    assert listed.status_code == 200
    (item,) = listed.json()["items"]
    assert item["change_request_id"] == cr["change_request_id"]
    assert item["subject_id"] == str(approver.subject_id)
    assert item["requester_locked"] is True and item["new_value"] == "505"
    assert "score" not in json.dumps(listed.json())


def test_authorising_answers_the_request_and_the_fallback_then_works(
    app, client, author, approver, second_approver
):
    cr = _locked_pending(app, client, author, approver)
    _ask(client, approver, cr)
    assert authorise_fallback(client, approver, cr).status_code == 201
    assert _requests(app, client).json()["items"] == []  # answered: no longer pending
    response = post_fallback(client, approver, second_approver, cr, authorise=False)
    assert response.status_code == 200 and response.json()["exception"] is True


def test_only_approvers_ask_and_only_sec_admins_list(app, client, author, approver):
    cr = _pending(client, author)
    assert _ask(client, author, cr).status_code == 403
    assert client.get(f"{API}/fallback-requests", headers=approver.login(client)).status_code == 403


def test_an_approver_who_is_not_locked_is_shown_as_such(app, client, author, approver):
    cr = _pending(client, author)
    assert _ask(client, approver, cr).status_code == 201
    (item,) = _requests(app, client).json()["items"]
    assert item["requester_locked"] is False  # the sec_admin sees there is no reason to grant


def test_a_request_on_a_closed_change_is_refused(app, client, author, approver):
    cr = _pending(client, author)
    _reject_or_close(app, cr)
    assert _ask(client, approver, cr).status_code == 409


def _reject_or_close(app, cr):
    from sqlalchemy import text

    with app.state.services.formula.db.engine.begin() as c:
        c.execute(
            text("UPDATE change_requests SET status='refused' WHERE id=:i"),
            {"i": cr["change_request_id"]},
        )
