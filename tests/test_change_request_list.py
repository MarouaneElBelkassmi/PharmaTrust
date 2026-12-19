"""A12: approvers list pending change requests and can VERIFY what they are asked to approve."""

import shutil

import pytest

from app.contracts.common import Role
from app.formula.hashing import proposal_request_hash
from tests.helpers import API, PIN, enrol_biometrics, make_user, propose_change, user_headers

LIST = f"{API}/change-requests"


@pytest.fixture
def pending(app, client):
    app.state.services.formula.seed_demo()
    author = make_user(app, [Role.AUTHOR])
    enrol_biometrics(app, author, 5)
    response = propose_change(client, author, "active_ingredient_dose", "505")
    assert response.status_code == 201, response.text
    applied = propose_change(client, author, "label_text", "v4", pin=PIN)  # N2: applied at once
    assert applied.status_code == 201, applied.text
    return response.json(), author


@pytest.mark.parametrize("role", [Role.QA_APPROVER, Role.QP_APPROVER, Role.AUDITOR])
def test_approvers_and_the_auditor_list_pending_requests(app, client, pending, role):
    created, author = pending
    headers, _ = user_headers(app, role)
    response = client.get(LIST, params={"status": "pending_approval"}, headers=headers)
    assert response.status_code == 200, response.text
    items = response.json()["items"]
    assert [i["change_request_id"] for i in items] == [created["change_request_id"]]
    item = items[0]
    assert item["author_id"] == str(author.subject_id)
    assert item["current_value"] == "500" and item["new_value"] == "505"
    assert item["proposal_assertion_jws"]


@pytest.mark.parametrize("role", [Role.READER, Role.AUTHOR, Role.ENROLLER, Role.SEC_ADMIN])
def test_other_roles_cannot_list_change_requests(app, client, pending, role):
    headers, _ = user_headers(app, role)
    assert client.get(LIST, headers=headers).status_code == 403


def test_the_listed_fields_recompute_the_signed_request_hash(app, client, pending):
    headers, _ = user_headers(app, Role.QA_APPROVER)
    item = client.get(LIST, headers=headers).json()["items"][0]
    assert proposal_request_hash(item["formula_id"], item) == item["request_hash"]


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_browser_recomputes_the_same_hash_before_signing(app, client, pending):
    from tests.test_frontend import _node

    headers, _ = user_headers(app, Role.QA_APPROVER)
    item = client.get(LIST, headers=headers).json()["items"][0]
    assert _node({"op": "verify_listed", "item": item}) is True
    tampered = {**item, "new_value": "5050"}
    assert _node({"op": "verify_listed", "item": tampered}) is False


def test_the_status_filter_and_the_default(app, client, pending):
    headers, _ = user_headers(app, Role.AUDITOR)
    default = client.get(LIST, headers=headers).json()["items"]
    assert [i["status"] for i in default] == ["pending_approval"]
    applied = client.get(LIST, params={"status": "applied"}, headers=headers).json()["items"]
    assert [i["parameter"] for i in applied] == ["label_text"]
    assert client.get(LIST, params={"status": "bogus"}, headers=headers).status_code == 422


def test_an_unauthenticated_caller_cannot_list(client):
    assert client.get(LIST).status_code == 401
