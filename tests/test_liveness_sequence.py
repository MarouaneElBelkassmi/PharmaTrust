"""A19: multi-prompt liveness. With LIVENESS_PROMPTS=n the challenge asks for n head turns, each
drawn independently (2^n sequences), and the capture must show them in order. SYNTHETIC cases
only (fake face backend, synthetic yaw): this is not a presentation-attack evaluation."""

from collections import Counter
from uuid import uuid4

import pytest

from app.auth.challenges import ChallengeStore, draw_liveness
from app.biometric.errors import AcquisitionError
from app.contracts.biometric import BiometricSample
from app.contracts.common import Modality, Role
from app.crypto.clock import ManualClock
from tests.fakes import make_face_image, png_b64
from tests.helpers import API, enrol_biometrics, make_app, make_user, propose_change

YAW = {"turn_left": -0.3, "turn_right": 0.3}


def _sample(frames):
    return BiometricSample(
        modality=Modality.FACE,
        image_b64=png_b64(make_face_image(7)),
        extra_images_b64=[png_b64(make_face_image(7, yaw=YAW[d])) for d in frames],
        challenge_id="c",
        captured_at=ManualClock().now(),
        workstation_signature="s",
    )


def test_each_prompt_is_drawn_independently():
    sequences = Counter(tuple(draw_liveness(2)) for _ in range(400))
    assert set(sequences) == {
        ("turn_left", "turn_left"),
        ("turn_left", "turn_right"),
        ("turn_right", "turn_left"),
        ("turn_right", "turn_right"),
    }


@pytest.mark.parametrize("bad", [0, 4])
def test_the_number_of_prompts_is_bounded(bad):
    with pytest.raises(ValueError):
        ChallengeStore(ManualClock(), 60, liveness_prompts=bad)


def test_the_challenge_carries_the_whole_sequence():
    app = make_app(liveness_prompts=3)
    from fastapi.testclient import TestClient

    body = TestClient(app).post(f"{API}/auth/challenge", json={"purpose": "N3"}).json()
    assert len(body["liveness_sequence"]) == 3
    assert body["liveness_instruction"] == body["liveness_sequence"][0]


def test_one_prompt_keeps_the_previous_contract(client):
    body = client.post(f"{API}/auth/challenge", json={"purpose": "N4"}).json()
    assert body["liveness_sequence"] == [body["liveness_instruction"]]


def test_the_frames_in_the_asked_order_pass(services):
    result = services.biometric.process(
        _sample(["turn_left", "turn_right"]),
        subject_id=uuid4(),
        liveness_instruction="turn_left,turn_right",
    )
    assert result.pad_ok


def test_the_frames_in_another_order_are_refused(services):
    result = services.biometric.process(
        _sample(["turn_right", "turn_left"]),
        subject_id=uuid4(),
        liveness_instruction="turn_left,turn_right",
    )
    assert not result.pad_ok and "movement_not_performed" in result.reasons


def test_a_missing_frame_is_an_acquisition_error(services):
    with pytest.raises(AcquisitionError):
        services.biometric.process(
            _sample(["turn_left"]), subject_id=uuid4(), liveness_instruction="turn_left,turn_right"
        )


def test_a_recorded_single_turn_cannot_answer_a_two_prompt_challenge(services):
    """A replayed capture made for an earlier one-prompt challenge."""
    result = services.biometric.process(
        _sample(["turn_left", "turn_left"]),
        subject_id=uuid4(),
        liveness_instruction="turn_left,turn_right",
    )
    assert not result.pad_ok


def test_an_n3_change_with_two_prompts_goes_through_end_to_end():
    from fastapi.testclient import TestClient

    app = make_app(liveness_prompts=2)
    app.state.services.formula.seed_demo()
    client = TestClient(app)
    author = make_user(app, [Role.AUTHOR])
    enrol_biometrics(app, author, 5)
    response = propose_change(client, author, "active_ingredient_dose", "505")
    assert response.status_code == 201, response.text
