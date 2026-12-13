"""One-time challenges, signed requests, sessions. Every refusal looks the same."""

from datetime import timedelta

import pytest

from app.contracts.common import LifecycleState as S
from app.contracts.common import Role
from app.crypto.ecdsa import generate_private_key
from tests.helpers import API, make_user, session_request_hash

UNIFORM = {"error": "refused"}


def _session(client, proof):
    return client.post(f"{API}/auth/session", json={"proof": proof})


@pytest.fixture
def user(app):
    return make_user(app, [Role.AUTHOR])


def test_challenge_is_valid_sixty_seconds_and_single_purpose(app, client):
    now = app.state.services.clock.now()
    body = client.post(f"{API}/auth/challenge", json={"purpose": "session"}).json()
    from datetime import datetime

    assert 59 <= (datetime.fromisoformat(body["expires_at"]) - now).total_seconds() <= 60
    assert body["liveness_instruction"] is None and len(body["nonce_b64"]) >= 40


@pytest.mark.parametrize("purpose", ["N3", "N4"])
def test_biometric_levels_get_a_face_movement_challenge(client, purpose):
    body = client.post(f"{API}/auth/challenge", json={"purpose": purpose}).json()
    assert body["liveness_instruction"] in {"turn_left", "turn_right"}


def test_two_challenges_never_share_an_id_or_a_nonce(client):
    a = client.post(f"{API}/auth/challenge", json={"purpose": "session"}).json()
    b = client.post(f"{API}/auth/challenge", json={"purpose": "session"}).json()
    assert a["challenge_id"] != b["challenge_id"] and a["nonce_b64"] != b["nonce_b64"]


def test_valid_signed_challenge_opens_a_working_session(app, client, user):
    response = _session(client, user.session_proof(client))
    assert response.status_code == 200
    body = response.json()
    assert body["roles"] == ["author"]
    headers = {"Authorization": f"Bearer {body['session_token']}"}
    assert client.get(f"{API}/me/events", headers=headers).status_code == 200


def test_expired_challenge_is_refused_and_logged(app, client, user):
    proof = user.session_proof(client)
    app.state.services.clock.advance(timedelta(seconds=61))
    response = _session(client, proof)
    assert response.status_code == 401 and response.json() == UNIFORM
    events = app.state.services.audit.events()
    assert any(
        e.type.value == "replay_rejected" and e.details["cause"] == "expired_challenge"
        for e in events
    )


def test_replayed_proof_is_refused_and_logged(app, client, user):
    proof = user.session_proof(client)
    assert _session(client, proof).status_code == 200
    again = _session(client, proof)
    assert again.status_code == 401 and again.json() == UNIFORM
    events = app.state.services.audit.events()
    assert any(
        e.type.value == "replay_rejected" and e.details["cause"] == "challenge_reused"
        for e in events
    )


def test_wrong_signature_is_refused(client, user):
    challenge = user._challenge(client, "session")
    proof = user.proof(
        challenge, session_request_hash(challenge["challenge_id"]), key=generate_private_key()
    )
    response = _session(client, proof)
    assert response.status_code == 401 and response.json() == UNIFORM


def test_signature_over_another_request_hash_is_refused(client, user):
    challenge = user._challenge(client, "session")
    proof = user.proof(challenge, "a" * 64)  # signed another hash...
    proof["request_hash"] = session_request_hash(
        challenge["challenge_id"]
    )  # ...claims the right one
    assert _session(client, proof).status_code == 401


def test_proof_bound_to_another_request_is_refused(client, user):
    challenge = user._challenge(client, "session")
    proof = user.proof(challenge, "b" * 64)
    assert _session(client, proof).status_code == 401


def test_challenge_of_another_purpose_is_refused(client, user):
    challenge = user._challenge(client, "N3")
    proof = user.proof(challenge, session_request_hash(challenge["challenge_id"]))
    assert _session(client, proof).status_code == 401


def test_stale_timestamp_is_refused(app, client, user):
    challenge = user._challenge(client, "session")
    old = app.state.services.clock.now() - timedelta(seconds=300)
    proof = user.proof(challenge, session_request_hash(challenge["challenge_id"]), at=old)
    assert _session(client, proof).status_code == 401


def test_unknown_challenge_is_refused(client, user):
    proof = user.session_proof(client)
    proof["challenge_id"] = "does-not-exist"
    assert _session(client, proof).status_code == 401


def test_revoked_certificate_is_refused(app, client, user):
    app.state.services.pki.revoke(user.serial, "key_compromise")
    response = _session(client, user.session_proof(client))
    assert response.status_code == 401 and response.json() == UNIFORM


def test_expired_certificate_is_refused(app, client, user):
    app.state.services.clock.advance(timedelta(days=366))
    assert _session(client, user.session_proof(client)).status_code == 401


def test_unknown_certificate_serial_is_refused(client, user):
    challenge = user._challenge(client, "session")
    proof = user.proof(
        challenge, session_request_hash(challenge["challenge_id"]), serial="deadbeef"
    )
    assert _session(client, proof).status_code == 401


def test_suspended_subject_cannot_log_in(app, client, user):
    app.state.services.identity.transition(user.subject_id, S.SUSPENDED, actor="t", reason="lost")
    assert _session(client, user.session_proof(client)).status_code == 401


def test_pending_subject_cannot_log_in(app, client):
    pending = make_user(app, [Role.AUTHOR], active=False)
    assert _session(client, pending.session_proof(client)).status_code == 401


def test_every_refusal_cause_returns_exactly_the_same_response(app, client, user):
    responses = []
    # wrong signature
    ch = user._challenge(client, "session")
    responses.append(
        _session(
            client,
            user.proof(ch, session_request_hash(ch["challenge_id"]), key=generate_private_key()),
        )
    )
    # replay
    proof = user.session_proof(client)
    _session(client, proof)
    responses.append(_session(client, proof))
    # expired
    proof = user.session_proof(client)
    app.state.services.clock.advance(timedelta(seconds=90))
    responses.append(_session(client, proof))
    # unknown challenge
    proof = user.session_proof(client)
    proof["challenge_id"] = "nope"
    responses.append(_session(client, proof))
    # revoked
    app.state.services.pki.revoke(user.serial, "key_compromise")
    responses.append(_session(client, user.session_proof(client)))
    assert {(r.status_code, r.text) for r in responses} == {(401, '{"error":"refused"}')}


def test_refusal_causes_are_logged_without_secrets(app, client, user):
    ch = user._challenge(client, "session")
    _session(
        client, user.proof(ch, session_request_hash(ch["challenge_id"]), key=generate_private_key())
    )
    events = [e for e in app.state.services.audit.events() if e.type.value == "auth_attempt"]
    assert events[-1].outcome == "refused" and events[-1].details["cause"] == "bad_signature"
    dump = events[-1].model_dump_json()
    assert "signature_b64" not in dump and ch["nonce_b64"] not in dump


def test_accepted_login_is_logged_with_the_pseudonymous_id(app, client, user):
    _session(client, user.session_proof(client))
    events = [e for e in app.state.services.audit.events() if e.type.value == "auth_attempt"]
    assert events[-1].outcome == "accepted" and events[-1].actor == str(user.subject_id)


def test_challenge_endpoint_is_public_but_sessions_need_a_real_certificate(client):
    assert client.post(f"{API}/auth/challenge", json={"purpose": "session"}).status_code == 200
    assert client.post(f"{API}/auth/session", json={}).status_code == 422
