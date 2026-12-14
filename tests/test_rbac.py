"""RBAC on every route, sessions, and the identity routes of step 2."""

import re
from datetime import date, timedelta
from uuid import uuid4

from app.contracts.common import LifecycleState as S
from app.contracts.common import Role
from tests.helpers import bearer, make_subject, user_headers

PUBLIC = {("post", "/auth/challenge"), ("post", "/auth/session"), ("get", "/pki/crl")}
OPEN_TO_ANY_AUTHENTICATED = {("get", "/me/events")}


def _concrete(path: str) -> str:
    values = {
        "subject_id": str(uuid4()),
        "modality": "face",
        "formula_id": "F-001",
        "serial": "01",
        "change_request_id": str(uuid4()),
    }
    return re.sub(r"\{(\w+)\}", lambda m: values[m.group(1)], path)


def _protected_routes(app):
    prefix = app.state.settings.api_prefix
    for path, operations in app.openapi()["paths"].items():
        short = path.removeprefix(prefix)
        for method in operations:
            if (method, short) not in PUBLIC:
                yield method, short, f"{prefix}{_concrete(short)}"


def _call(client, method, url, headers=None):
    kwargs = {"headers": headers or {}}
    if method in {"post", "put"}:
        kwargs["json"] = {}
    return getattr(client, method)(url, **kwargs)


def test_every_protected_route_refuses_a_request_without_a_token(app, client):
    checked = 0
    for method, short, url in _protected_routes(app):
        response = _call(client, method, url)
        assert response.status_code == 401, f"{method} {short}"
        assert response.json() == {"error": "unauthorized"}
        checked += 1
    assert checked >= 18


def test_every_protected_route_refuses_a_role_that_has_no_access(app, client):
    headers, _ = user_headers(app, Role.SYS_ADMIN)  # sys_admin is allowed on no business route
    for method, short, url in _protected_routes(app):
        if (method, short) in OPEN_TO_ANY_AUTHENTICATED:
            continue
        response = _call(client, method, url, headers)
        assert response.status_code == 403, f"{method} {short}: {response.status_code}"
        assert response.json() == {"error": "forbidden"}


def test_unknown_and_malformed_tokens_are_unauthorized(client):
    for headers in ({"Authorization": "Bearer nope"}, {"Authorization": "Basic abc"}, {}):
        assert client.get("/api/v1/me/events", headers=headers).status_code == 401


def test_expired_session_is_unauthorized(app, client):
    from datetime import timedelta as td

    subject_id = make_subject(app, [Role.READER])
    headers = bearer(app, subject_id)
    app.state.services.clock.advance(td(hours=2))
    assert client.get("/api/v1/me/events", headers=headers).status_code == 401


def test_session_of_a_suspended_subject_stops_working_at_once(app, client):
    subject_id = make_subject(app, [Role.READER])
    headers = bearer(app, subject_id)
    assert client.get("/api/v1/me/events", headers=headers).status_code != 401
    app.state.services.identity.transition(subject_id, S.SUSPENDED, actor="t", reason="test")
    assert client.get("/api/v1/me/events", headers=headers).status_code == 401


def test_enroller_creates_a_pending_pseudonymous_subject(app, client):
    headers, enroller = user_headers(app, Role.ENROLLER)
    body = {
        "employee_number": "E-1001",
        "display_name": "Amina Test",
        "function": "formulator",
        "roles": ["author"],
        "authorisation_end": str(date.today() + timedelta(days=90)),
        "initial_pin": "493027",
    }
    response = client.post("/api/v1/subjects", json=body, headers=headers)
    assert response.status_code == 201, response.text
    data = response.json()
    assert data["state"] == "pending_enrolment"
    assert set(data) == {"subject_id", "state", "roles", "certificate_serial", "certificate_pem"}
    assert "E-1001" not in response.text and "Amina" not in response.text
    record = app.state.services.identity.get(data["subject_id"])
    assert record.enroller_id == enroller


def test_creating_a_subject_with_admin_and_approver_roles_is_refused_403(app, client):
    headers, _ = user_headers(app, Role.ENROLLER)
    body = {
        "employee_number": "E-1002",
        "display_name": "X",
        "function": "f",
        "roles": ["sec_admin", "qa_approver"],
        "authorisation_end": str(date.today() + timedelta(days=90)),
        "initial_pin": "493027",
    }
    assert client.post("/api/v1/subjects", json=body, headers=headers).status_code == 403


def test_non_enroller_cannot_create_a_subject(app, client):
    headers, _ = user_headers(app, Role.READER)
    assert client.post("/api/v1/subjects", json={}, headers=headers).status_code == 403


def test_sec_admin_suspends_then_reactivates(app, client):
    admin, _ = user_headers(app, Role.SEC_ADMIN)
    target = make_subject(app, [Role.AUTHOR])
    reason = {"reason": "lost token reported"}
    r = client.post(f"/api/v1/subjects/{target}/suspend", json=reason, headers=admin)
    assert r.status_code == 200 and r.json()["state"] == "suspended"
    r = client.post(f"/api/v1/subjects/{target}/reactivate", json=reason, headers=admin)
    assert r.status_code == 200 and r.json()["state"] == "active"


def test_illegal_transition_through_the_api_is_409(app, client):
    admin, _ = user_headers(app, Role.SEC_ADMIN)
    pending = make_subject(app, [Role.AUTHOR], state_active=False)
    r = client.post(
        f"/api/v1/subjects/{pending}/suspend", json={"reason": "not allowed"}, headers=admin
    )
    assert r.status_code == 409
    assert r.json() == {"error": "illegal_transition"}


def test_unknown_subject_is_404(app, client):
    admin, _ = user_headers(app, Role.SEC_ADMIN)
    r = client.post(
        f"/api/v1/subjects/{uuid4()}/suspend", json={"reason": "no such person"}, headers=admin
    )
    assert r.status_code == 404
