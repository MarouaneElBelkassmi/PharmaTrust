"""Decision module: z-score normalisation, fusion, versioned thresholds, quality/PAD gating."""

from uuid import uuid4

import pytest

from app.biometric.errors import AcquisitionError
from app.contracts.audit import AuditEventType as T
from app.contracts.biometric import BiometricSample
from app.contracts.common import Modality, Role
from app.decision.calibration import Calibration, ThresholdPolicy
from app.decision.service import DecisionService
from tests.fakes import make_face_image, make_finger_image, png_b64
from tests.helpers import API, enrol_biometrics, make_user, probe_samples

CAL = Calibration(
    version="test-cal",
    status="test",
    face_mean=0.0,
    face_std=0.1,
    fp_mean=0.1,
    fp_std=0.05,
    w_face=2.0,
    w_fp=1.0,
    z_clip=100.0,
)
POLICY = ThresholdPolicy(version="test-policy", n3=10.0, n4=12.0)


def _service(services, face_raw, fp_raw, calibration=CAL, policy=POLICY):
    return DecisionService(
        services.templates,
        services.biometric,
        calibration,
        policy,
        services.audit,
        services.clock,
        compare_face=lambda a, b: face_raw,
        compare_fingerprint=lambda a, b: fp_raw,
    )


def _results(services, user, face_kwargs=None, finger_kwargs=None, identity=5):
    def sample(modality, image):
        return BiometricSample(
            modality=modality,
            image_b64=png_b64(image),
            challenge_id="c",
            captured_at=services.clock.now(),
            workstation_signature="x",
        )

    face = services.biometric.process(
        sample(Modality.FACE, make_face_image(identity, **(face_kwargs or {}))),
        subject_id=user.subject_id,
    )
    finger = services.biometric.process(
        sample(Modality.FINGERPRINT, make_finger_image(identity, **(finger_kwargs or {}))),
        subject_id=user.subject_id,
    )
    return face, finger


@pytest.fixture
def user(app):
    u = make_user(app, [Role.AUTHOR])
    enrol_biometrics(app, u, 5)
    return u


def test_normalisation_and_fusion_follow_the_formula(services, user):
    decision = _service(services, face_raw=0.6, fp_raw=0.35)
    # z_face = (0.6-0.0)/0.1 = 6 ; z_fp = (0.35-0.1)/0.05 = 5 ; S = 2*6 + 1*5 = 17
    assert decision.fuse(0.6, 0.35) == pytest.approx(17.0)


def test_z_scores_are_clipped_so_one_modality_cannot_carry_the_decision(services):
    clipped = Calibration(**{**CAL.__dict__, "z_clip": 6.0, "w_face": 1.0, "w_fp": 1.0})
    decision = _service(services, 0.9, 0.9, calibration=clipped)
    assert decision.fuse(0.9, 0.1) == pytest.approx(6.0 + 0.0)  # fp z = 0


@pytest.mark.parametrize(
    ("face_raw", "fp_raw", "expected"),
    [(0.6, 0.35, "accepted"), (0.5, 0.2, "refused")],  # S = 17 and 2*5 + 2 = 12
)
def test_decision_follows_the_n3_threshold(services, user, face_raw, fp_raw, expected):
    raw = _service(services, face_raw, fp_raw, policy=ThresholdPolicy("p", n3=13.0, n4=99.0))
    face, finger = _results(services, user)
    assert raw.decide(user.subject_id, "N3", face, finger).decision.value == expected


def test_the_threshold_boundary_is_inclusive(services, user):
    import math

    boundary = _service(services, 0.6, 0.35).fuse(0.6, 0.35)  # exact value, float rounding included
    at = _service(services, 0.6, 0.35, policy=ThresholdPolicy("p", n3=boundary, n4=99.0))
    above = _service(
        services, 0.6, 0.35, policy=ThresholdPolicy("p", n3=math.nextafter(boundary, 99), n4=99.0)
    )
    face, finger = _results(services, user)
    assert at.decide(user.subject_id, "N3", face, finger).decision.value == "accepted"
    assert above.decide(user.subject_id, "N3", face, finger).decision.value == "refused"


def test_n4_uses_its_own_stricter_threshold(services, user):
    decision = _service(services, 0.6, 0.35, policy=ThresholdPolicy("p", n3=10.0, n4=18.0))
    face, finger = _results(services, user)
    assert decision.decide(user.subject_id, "N3", face, finger).decision.value == "accepted"
    assert decision.decide(user.subject_id, "N4", face, finger).decision.value == "refused"


def test_a_failed_attack_check_refuses_whatever_the_score(services, user):
    decision = _service(services, 1.0, 1.0)  # huge scores
    face, finger = _results(services, user, face_kwargs={"moire": 60})
    assert not face.pad_ok
    assert decision.decide(user.subject_id, "N3", face, finger).decision.value == "refused"


def test_missing_reference_is_refused(services):
    stranger = make_user(services_app(services), [Role.AUTHOR])  # no references enrolled
    decision = _service(services, 1.0, 1.0)
    face, finger = _results(services, stranger)
    assert decision.decide(stranger.subject_id, "N3", face, finger).decision.value == "refused"


def services_app(services):
    class _Holder:
        state = type("S", (), {"services": services})()

    return _Holder()


def test_genuine_is_accepted_and_impostor_refused_with_the_real_comparison(services, user):
    from app.decision.calibration import PLACEHOLDER_CALIBRATION, PLACEHOLDER_POLICY

    real = DecisionService(
        services.templates,
        services.biometric,
        PLACEHOLDER_CALIBRATION,
        PLACEHOLDER_POLICY,
        services.audit,
        services.clock,
    )
    genuine = _results(services, user, {"noise": 3}, {"noise": 3}, identity=5)
    assert real.decide(user.subject_id, "N3", *genuine).decision.value == "accepted"
    wrong_face = _results(services, user, identity=5)[0], _results(services, user, identity=5)[1]
    face_other = _results(services, user, identity=9)[0]
    assert real.decide(user.subject_id, "N3", face_other, wrong_face[1]).decision.value == "refused"
    finger_other = _results(services, user, identity=9)[1]
    assert (
        real.decide(user.subject_id, "N3", wrong_face[0], finger_other).decision.value == "refused"
    )


def test_decision_result_has_the_same_shape_whatever_the_outcome(services, user):
    shapes = set()
    for face_raw, fp_raw in [(0.9, 0.9), (0.0, 0.0), (0.3, 0.9)]:
        decision = _service(services, face_raw, fp_raw)
        face, finger = _results(services, user)
        body = decision.decide(user.subject_id, "N3", face, finger).model_dump(mode="json")
        shapes.add(tuple(sorted(body)))
        assert body["modalities_used"] == ["face", "fingerprint"]
    assert shapes == {("decision", "decision_id", "modalities_used")}


def test_audit_records_the_decision_but_never_a_score(services, user):
    decision = _service(services, 0.6, 0.35)
    face, finger = _results(services, user)
    decision.decide(user.subject_id, "N3", face, finger)
    event = [e for e in services.audit.events() if e.type == T.ACCESS_DECISION][-1]
    assert event.outcome in ("accepted", "refused") and event.subject == str(user.subject_id)
    assert event.details["policy"] == "test-policy" and event.details["calibration"] == "test-cal"
    assert "score" not in " ".join(event.details)
    assert all("17" not in str(value) for value in event.details.values())


def test_placeholder_calibration_is_flagged_as_uncalibrated():
    from app.decision.calibration import PLACEHOLDER_CALIBRATION

    assert "placeholder" in PLACEHOLDER_CALIBRATION.status


def test_calibration_loads_from_a_json_file(tmp_path):
    import json

    path = tmp_path / "cal.json"
    path.write_text(json.dumps({**CAL.__dict__, "status": "calibrated"}))
    assert Calibration.load(path).status == "calibrated"


# ---- through the internal HTTP route (service account only) ----------------------------------------  # noqa: E501


def _service_headers(app, client):
    return make_user(app, [Role.MES_SERVICE]).login(client)


def _verify_body(user, client, *, face_id=5, finger_id=5, face_kwargs=None, finger_kwargs=None):
    challenge = client.post(f"{API}/auth/challenge", json={"purpose": "N3"}).json()
    return {
        "subject_id": str(user.subject_id),
        "challenge_id": challenge["challenge_id"],
        "level": "N3",
        "samples": probe_samples(
            user,
            challenge,
            face_id=face_id,
            finger_id=finger_id,
            face_kwargs=face_kwargs,
            finger_kwargs=finger_kwargs,
        ),
    }


def test_verify_route_accepts_the_genuine_user(app, client, user):
    headers = _service_headers(app, client)
    body = _verify_body(user, client, face_kwargs={"noise": 2}, finger_kwargs={"noise": 2})
    response = client.post(f"{API}/biometric/verify", json=body, headers=headers)
    assert response.status_code == 200, response.text
    assert response.json()["decision"] == "accepted"
    assert "score" not in response.text


def test_verify_route_refuses_another_persons_face(app, client, user):
    headers = _service_headers(app, client)
    response = client.post(
        f"{API}/biometric/verify", json=_verify_body(user, client, face_id=9), headers=headers
    )
    assert response.json()["decision"] == "refused"


def test_verify_route_refuses_an_unsigned_sample_with_the_uniform_error(app, client, user):
    headers = _service_headers(app, client)
    body = _verify_body(user, client)
    body["samples"][0]["workstation_signature"] = "AAAA"
    response = client.post(f"{API}/biometric/verify", json=body, headers=headers)
    assert response.status_code == 401 and response.json() == {"error": "refused"}


def test_verify_route_reports_a_bad_capture_as_an_acquisition_error(app, client, user):
    headers = _service_headers(app, client)
    body = _verify_body(user, client, face_kwargs={"blur": 4})
    response = client.post(f"{API}/biometric/verify", json=body, headers=headers)
    assert response.status_code == 422 and response.json()["error"] == "acquisition_error"
    assert "blurry" in response.json()["hints"]


def test_acquisition_error_is_raised_before_any_decision(services, user):
    decision = _service(services, 1.0, 1.0)
    with pytest.raises(AcquisitionError):
        face = services.biometric.process(
            BiometricSample(
                modality=Modality.FACE,
                image_b64=png_b64(make_face_image(5, blur=4)),
                challenge_id="c",
                captured_at=services.clock.now(),
                workstation_signature="x",
            ),
            subject_id=uuid4(),
        )
        decision.decide(user.subject_id, "N3", face, face)


def test_each_modality_must_clear_the_floor_on_its_own(services, user):
    from dataclasses import replace

    floored = replace(CAL, z_clip=6.0, z_floor=3.0, w_face=1.0, w_fp=1.0)
    policy = ThresholdPolicy("p", n3=7.0, n4=99.0)
    face, finger = _results(services, user)
    # face z = 6 (clipped), fingerprint z = 2: fused 8 >= 7, but the fingerprint is below the floor
    low_fp = _service(services, 0.9, 0.2, calibration=floored, policy=policy)
    assert low_fp.decide(user.subject_id, "N3", face, finger).decision.value == "refused"
    # fingerprint z = 3 or more: allowed
    ok_fp = _service(services, 0.9, 0.26, calibration=floored, policy=policy)
    assert ok_fp.decide(user.subject_id, "N3", face, finger).decision.value == "accepted"
    # a weak face cannot be rescued by a perfect fingerprint either
    low_face = _service(services, 0.2, 0.9, calibration=floored, policy=policy)
    assert low_face.decide(user.subject_id, "N3", face, finger).decision.value == "refused"


def test_the_placeholder_policy_refuses_a_chance_fingerprint_with_a_perfect_face(services, user):
    """Regression found by the security campaign: face z = 6 plus fingerprint z = 2.0 gave S = 8.0."""  # noqa: E501
    from app.decision.calibration import PLACEHOLDER_CALIBRATION, PLACEHOLDER_POLICY

    real = DecisionService(
        services.templates,
        services.biometric,
        PLACEHOLDER_CALIBRATION,
        PLACEHOLDER_POLICY,
        services.audit,
        services.clock,
        compare_face=lambda a, b: 1.0,
        compare_fingerprint=lambda a, b: 0.09,
    )
    face, finger = _results(services, user)
    assert real.fuse(1.0, 0.09) == PLACEHOLDER_POLICY.n3  # exactly at the fused threshold...
    assert (
        real.decide(user.subject_id, "N3", face, finger).decision.value == "refused"
    )  # ...still refused


def test_a_calibration_file_without_a_floor_still_loads(tmp_path):
    import json

    data = {k: v for k, v in CAL.__dict__.items() if k != "z_floor"}
    path = tmp_path / "old.json"
    path.write_text(json.dumps(data))
    assert Calibration.load(path).z_floor == 0.0
