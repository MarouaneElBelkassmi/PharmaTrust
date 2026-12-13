"""Enrolment: create, capture references, four-eyes validation, certificate, activation."""

from datetime import date, timedelta

import pytest

from app.contracts.common import LifecycleState as S
from app.contracts.common import Role
from app.crypto.ecdsa import generate_private_key
from app.vault.service import KeyDestroyed
from tests.fakes import make_face_image, make_finger_image, png_b64
from tests.helpers import API, TestUser, make_csr_pem, make_user

PERSON = {
    "employee_number": "E-2001",
    "display_name": "Salma Test",
    "function": "formulator",
    "roles": ["author"],
    "authorisation_end": str(date.today() + timedelta(days=365)),
    "initial_pin": "493027",
}


def _sample(modality, image, challenge="enrolment"):
    return {
        "modality": modality,
        "image_b64": png_b64(image),
        "challenge_id": challenge,
        "captured_at": "2026-11-30T12:00:00+00:00",
        "workstation_signature": "enrolment",
    }


@pytest.fixture
def enroller(app, client):
    return make_user(app, [Role.ENROLLER]).login(client)


@pytest.fixture
def validator(app, client):
    return make_user(app, [Role.ENROLL_VALIDATOR]).login(client)


def _create(client, headers, **overrides) -> str:
    response = client.post(f"{API}/subjects", json={**PERSON, **overrides}, headers=headers)
    assert response.status_code == 201, response.text
    return response.json()["subject_id"]


def _enrol(client, headers, subject, identity=5, *, put=False):
    method = client.put if put else client.post
    out = []
    for modality, image in (
        ("face", make_face_image(identity)),
        ("fingerprint", make_finger_image(identity)),
    ):
        out.append(
            method(
                f"{API}/subjects/{subject}/references/{modality}",
                json=_sample(modality, image),
                headers=headers,
            )
        )
    return out


def _validate(
    client, headers, subject, key=None, *, approve=True, reason="identity checked", csr=True
):
    body = {"approve": approve, "reason": reason}
    if approve and csr:
        body["csr_pem"] = make_csr_pem(key or generate_private_key())
    return client.post(f"{API}/subjects/{subject}/validate", json=body, headers=headers)


def test_full_enrolment_ends_with_an_active_person_who_can_log_in(app, client, enroller, validator):
    subject = _create(client, enroller)
    assert [r.status_code for r in _enrol(client, enroller, subject)] == [201, 201]
    key = generate_private_key()
    response = _validate(client, validator, subject, key)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["state"] == "active" and body["certificate_serial"] and body["certificate_pem"]
    person = TestUser(
        app.state.services.identity.get(subject).subject_id, key, body["certificate_serial"], app
    )
    assert person.login(client)  # certificate + signed challenge opens a session
    assert app.state.services.identity.verify_pin(subject, "493027")


def test_reference_metadata_is_returned_and_is_never_the_template(client, enroller):
    subject = _create(client, enroller)
    face, finger = _enrol(client, enroller, subject)
    assert set(face.json()) == {
        "modality",
        "quality",
        "created_at",
        "model_version",
        "reference_version",
    }
    assert face.json()["modality"] == "face" and finger.json()["modality"] == "fingerprint"
    assert "vector" not in face.json() and "minutiae_b64" not in finger.json()
    assert "minutiae_b64" not in finger.text and '"vector"' not in face.text


def test_the_enroller_cannot_validate_their_own_enrolment(app, client):
    both = make_user(app, [Role.ENROLLER, Role.ENROLL_VALIDATOR]).login(client)
    subject = _create(client, both)
    _enrol(client, both, subject)
    response = _validate(client, both, subject)
    assert response.status_code == 403 and response.json() == {"error": "forbidden"}
    assert app.state.services.identity.get(subject).state == S.PENDING_ENROLMENT


def test_a_refused_enrolment_leads_to_deletion_and_destroys_the_keys(
    app, client, enroller, validator
):
    subject = _create(client, enroller)
    _enrol(client, enroller, subject)
    services = app.state.services
    template_id = services.templates.active_template_id(
        services.identity.get(subject).subject_id,
        __import__("app.contracts.common", fromlist=["Modality"]).Modality.FACE,
    )
    response = _validate(client, validator, subject, approve=False, reason="identity not confirmed")
    assert response.status_code == 200 and response.json()["state"] == "deleted"
    assert services.identity.get(subject).state == S.DELETED
    assert services.templates.metadata(services.identity.get(subject).subject_id) == []
    with pytest.raises(KeyDestroyed):
        services.templates.get(template_id)


def test_validation_needs_both_references(client, enroller, validator):
    subject = _create(client, enroller)
    client.post(
        f"{API}/subjects/{subject}/references/face",
        json=_sample("face", make_face_image(5)),
        headers=enroller,
    )
    assert _validate(client, validator, subject).status_code == 409


def test_approval_needs_a_valid_csr(client, enroller, validator):
    subject = _create(client, enroller)
    _enrol(client, enroller, subject)
    assert _validate(client, validator, subject, csr=False).status_code == 422
    bad = client.post(
        f"{API}/subjects/{subject}/validate",
        json={"approve": True, "reason": "ok ok", "csr_pem": "garbage"},
        headers=validator,
    )
    assert bad.status_code == 422


def test_bad_capture_is_refused_with_hints_and_nothing_is_stored(app, client, enroller):
    subject = _create(client, enroller)
    response = client.post(
        f"{API}/subjects/{subject}/references/face",
        json=_sample("face", make_face_image(5, blur=4)),
        headers=enroller,
    )
    assert response.status_code == 422 and "blurry" in response.json()["hints"]
    assert app.state.services.templates.count() == 0


def test_a_screen_replay_at_enrolment_is_refused_and_logged(app, client, enroller):
    subject = _create(client, enroller)
    response = client.post(
        f"{API}/subjects/{subject}/references/face",
        json=_sample("face", make_face_image(5, moire=60)),
        headers=enroller,
    )
    assert response.status_code == 422
    assert app.state.services.templates.count() == 0
    assert any(e.type.value == "attack_alert" for e in app.state.services.audit.events())


def test_modality_in_the_path_must_match_the_sample(client, enroller):
    subject = _create(client, enroller)
    response = client.post(
        f"{API}/subjects/{subject}/references/face",
        json=_sample("fingerprint", make_finger_image(5)),
        headers=enroller,
    )
    assert response.status_code == 422


def test_references_cannot_be_added_to_an_active_person_with_post(app, client, enroller, validator):
    subject = _create(client, enroller)
    _enrol(client, enroller, subject)
    _validate(client, validator, subject)
    assert _enrol(client, enroller, subject)[0].status_code == 409


def test_a_second_capture_replaces_the_reference_with_a_higher_version(app, client, enroller):
    subject = _create(client, enroller)
    first = _enrol(client, enroller, subject)[0].json()
    second = client.post(
        f"{API}/subjects/{subject}/references/face",
        json=_sample("face", make_face_image(6)),
        headers=enroller,
    ).json()
    assert (first["reference_version"], second["reference_version"]) == (1, 2)


def test_updating_a_reference_suspends_the_person_until_another_validator_approves(
    app, client, enroller, validator
):
    services = app.state.services
    subject = _create(client, enroller)
    _enrol(client, enroller, subject)
    key = generate_private_key()
    body = _validate(client, validator, subject, key).json()
    person = TestUser(
        services.identity.get(subject).subject_id, key, body["certificate_serial"], app
    )
    updater = make_user(app, [Role.ENROLLER, Role.ENROLL_VALIDATOR]).login(client)
    updated = _enrol(client, updater, subject, identity=6, put=True)
    assert [r.status_code for r in updated] == [200, 200] and updated[0].json()[
        "reference_version"
    ] == 2
    assert services.identity.get(subject).state == S.SUSPENDED
    assert services.pki.get(body["certificate_serial"]).status == "suspended"
    assert _validate(client, updater, subject).status_code == 403  # the updater cannot approve
    assert _validate(client, validator, subject).json()["state"] == "active"
    assert services.pki.get(body["certificate_serial"]).status == "valid"
    assert person.login(client)


def test_a_suspended_person_cannot_be_reactivated_by_a_validator_without_a_pending_update(
    app, client, enroller, validator
):
    subject = _create(client, enroller)
    _enrol(client, enroller, subject)
    _validate(client, validator, subject)
    app.state.services.identity.transition(
        __import__("uuid").UUID(subject), S.SUSPENDED, actor="t", reason="lost token"
    )
    assert _validate(client, validator, subject).status_code == 409


def test_refusing_a_pending_update_revokes_the_identity(app, client, enroller, validator):
    services = app.state.services
    subject = _create(client, enroller)
    _enrol(client, enroller, subject)
    _validate(client, validator, subject)
    _enrol(client, enroller, subject, identity=6, put=True)
    response = _validate(client, validator, subject, approve=False, reason="update not confirmed")
    assert response.json()["state"] == "deleted"
    assert services.identity.get(subject).state == S.DELETED


def test_enrolment_events_are_logged_with_pseudonymous_ids(app, client, enroller, validator):
    subject = _create(client, enroller)
    _enrol(client, enroller, subject)
    _validate(client, validator, subject)
    events = app.state.services.audit.events(limit=500)
    outcomes = [e.outcome for e in events if e.type.value in ("enrolment", "enrolment_validation")]
    assert outcomes.count("reference_enrolled") == 2 and "approved" in outcomes
    dump = " ".join(e.model_dump_json() for e in events)
    assert "E-2001" not in dump and "Salma" not in dump


def test_raw_images_never_reach_the_template_database(tmp_path):
    from fastapi.testclient import TestClient

    from tests.helpers import make_app

    db_file = tmp_path / "templates.db"
    app = make_app(template_db_url=f"sqlite:///{db_file}")
    client = TestClient(app)
    headers = make_user(app, [Role.ENROLLER]).login(client)
    subject = _create(client, headers)
    sample = _sample("face", make_face_image(5))
    assert (
        client.post(
            f"{API}/subjects/{subject}/references/face", json=sample, headers=headers
        ).status_code
        == 201
    )
    dump = db_file.read_bytes()
    assert sample["image_b64"][:80].encode() not in dump
