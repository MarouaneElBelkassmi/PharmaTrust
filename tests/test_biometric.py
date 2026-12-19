"""Biometric module: acquisition, quality, PAD baselines, liveness, extraction, purge."""

import base64
import hashlib
import os
import tempfile
from pathlib import Path
from uuid import uuid4

import numpy as np
import pytest

from app.biometric import service as service_module
from app.biometric.binding import (
    SampleBindingError,
    sample_digest,
    sample_message,
    verify_sample_binding,
)
from app.biometric.errors import AcquisitionError, BiometricUnavailable
from app.biometric.face_checks import face_liveness, face_pad_baseline, face_quality
from app.biometric.fingerprint import minutiae_from_b64
from app.biometric.images import decode_image
from app.biometric.service import BiometricService
from app.contracts.biometric import BiometricSample
from app.contracts.common import Modality
from app.crypto.ecdsa import b64e, generate_private_key, sign_raw
from tests.fakes import (
    FakeFaceBackend,
    FakeFingerprintExtractor,
    make_face_image,
    make_finger_image,
    png_b64,
)

NOW = "2026-11-30T12:00:00+00:00"


def _sample(modality, image, *, extra=None, challenge="c-1", signature="sig"):
    return BiometricSample(
        modality=modality,
        image_b64=png_b64(image),
        extra_images_b64=[png_b64(e) for e in (extra or [])],
        challenge_id=challenge,
        captured_at=NOW,
        workstation_signature=signature,
    )


@pytest.fixture
def bio(services):
    return BiometricService(FakeFaceBackend(), FakeFingerprintExtractor(), services.clock)


# ---- decoding ----


@pytest.mark.parametrize("payload", ["not base64 !!!", base64.b64encode(b"not an image").decode()])
def test_undecodable_image_is_an_acquisition_error(payload):
    with pytest.raises(AcquisitionError) as error:
        decode_image(payload)
    assert "undecodable_image" in error.value.reasons


def test_huge_image_is_refused():
    big = np.zeros((5000, 5000, 3), np.uint8)
    with pytest.raises(AcquisitionError) as error:
        decode_image(png_b64(big))
    assert "image_too_large" in error.value.reasons


# ---- face quality ----


def _quality(image):
    backend = FakeFaceBackend()
    return face_quality(image, backend.detect(image))


def test_good_face_passes_quality():
    report = _quality(make_face_image(7))
    assert report.ok and 0.0 <= report.score <= 1.0


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"blur": 4}, "blurry"),
        ({"brightness": -110}, "too_dark"),
        ({"brightness": 120}, "too_bright"),
        ({"face_size": 40}, "face_too_small"),
        ({"faces": 2}, "multiple_faces"),
        ({"yaw": 0.8}, "face_not_frontal"),
    ],
)
def test_bad_face_captures_are_refused_with_a_reason(kwargs, reason):
    report = _quality(make_face_image(7, **kwargs))
    assert not report.ok and reason in report.reasons


def test_no_face_is_refused():
    assert "no_face" in _quality(make_face_image(0)).reasons


# ---- face PAD baseline and liveness ----


def test_clean_capture_passes_the_screen_replay_baseline():
    image = make_face_image(7)
    assert face_pad_baseline(image, FakeFaceBackend().detect(image)[0]).ok


def test_periodic_pattern_of_a_screen_is_flagged():
    image = make_face_image(7, moire=60)
    result = face_pad_baseline(image, FakeFaceBackend().detect(image)[0])
    assert not result.ok and "screen_replay_suspected" in result.reasons


def _liveness(instruction, neutral_yaw, second_yaw, second_id=7):
    backend = FakeFaceBackend()
    neutral, second = (
        make_face_image(7, yaw=neutral_yaw),
        make_face_image(second_id, yaw=second_yaw),
    )
    return face_liveness(backend, instruction, neutral, second)


def test_requested_head_turn_is_accepted():
    assert _liveness("turn_left", 0.0, -0.3).ok
    assert _liveness("turn_right", 0.0, 0.3).ok


def test_wrong_direction_or_no_movement_fails_liveness():
    assert "movement_not_performed" in _liveness("turn_left", 0.0, 0.3).reasons
    assert "movement_not_performed" in _liveness("turn_right", 0.0, 0.0).reasons


def test_another_person_in_the_second_frame_fails_liveness():
    assert "different_person" in _liveness("turn_left", 0.0, -0.3, second_id=99).reasons


# ---- extraction through the service ----


def test_face_extraction_returns_a_unit_embedding_template(bio):
    result = bio.process(_sample(Modality.FACE, make_face_image(7)), subject_id=uuid4())
    template = result.template
    assert template.format == "embedding" and template.model_version == "fake-face-v1"
    assert len(template.vector) == 512 and abs(np.linalg.norm(template.vector) - 1) < 1e-4
    assert result.pad_ok and 0 <= template.quality <= 1


def test_fingerprint_extraction_returns_a_minutiae_template(bio):
    result = bio.process(_sample(Modality.FINGERPRINT, make_finger_image(7)), subject_id=uuid4())
    template = result.template
    assert template.format == "minutiae" and template.vector is None
    assert len(minutiae_from_b64(template.minutiae_b64)) == 40


def test_bad_quality_sample_is_refused_with_hints(bio):
    with pytest.raises(AcquisitionError) as error:
        bio.process(_sample(Modality.FACE, make_face_image(7, blur=4)), subject_id=uuid4())
    assert "blurry" in error.value.reasons
    with pytest.raises(AcquisitionError) as error:
        bio.process(_sample(Modality.FINGERPRINT, make_finger_image(7, blur=8)), subject_id=uuid4())
    assert error.value.reasons


def test_screen_replay_gives_a_failed_pad_and_no_template(bio):
    result = bio.process(_sample(Modality.FACE, make_face_image(7, moire=60)), subject_id=uuid4())
    assert not result.pad_ok and result.template is None


def test_liveness_is_checked_when_an_instruction_is_given(bio):
    moved = _sample(Modality.FACE, make_face_image(7), extra=[make_face_image(7, yaw=-0.3)])
    assert bio.process(moved, subject_id=uuid4(), liveness_instruction="turn_left").pad_ok
    still = _sample(Modality.FACE, make_face_image(7), extra=[make_face_image(7)])
    result = bio.process(still, subject_id=uuid4(), liveness_instruction="turn_left")
    assert not result.pad_ok and "movement_not_performed" in result.reasons


def test_missing_liveness_frame_is_an_acquisition_error(bio):
    with pytest.raises(AcquisitionError) as error:
        bio.process(
            _sample(Modality.FACE, make_face_image(7)),
            subject_id=uuid4(),
            liveness_instruction="blink",
        )
    assert "liveness_frame_missing" in error.value.reasons


def test_unavailable_backend_is_reported_as_service_down(services):
    from app.biometric.face import UnavailableFaceBackend

    down = BiometricService(
        UnavailableFaceBackend("no model"), FakeFingerprintExtractor(), services.clock
    )
    with pytest.raises(BiometricUnavailable):
        down.process(_sample(Modality.FACE, make_face_image(7)), subject_id=uuid4())


# ---- raw data: memory only, purged at once ----


def test_decoded_images_are_zeroed_after_extraction(bio, monkeypatch):
    captured = []
    real_decode = service_module.decode_image

    def spy(payload):
        array = real_decode(payload)
        captured.append(array)
        return array

    monkeypatch.setattr(service_module, "decode_image", spy)
    bio.process(_sample(Modality.FACE, make_face_image(7)), subject_id=uuid4())
    bio.process(_sample(Modality.FINGERPRINT, make_finger_image(7)), subject_id=uuid4())
    assert captured and all(not array.any() for array in captured)


def test_images_are_purged_even_when_extraction_is_refused(bio, monkeypatch):
    captured = []
    real_decode = service_module.decode_image
    monkeypatch.setattr(
        service_module, "decode_image", lambda p: captured.append(real_decode(p)) or captured[-1]
    )
    with pytest.raises(AcquisitionError):
        bio.process(_sample(Modality.FACE, make_face_image(7, blur=4)), subject_id=uuid4())
    assert captured and all(not array.any() for array in captured)


def test_no_image_is_written_to_disk(bio, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    tmp_before = set(os.listdir(tempfile.gettempdir()))
    bio.process(_sample(Modality.FACE, make_face_image(7)), subject_id=uuid4())
    bio.process(_sample(Modality.FINGERPRINT, make_finger_image(7)), subject_id=uuid4())
    assert list(Path(tmp_path).iterdir()) == []
    assert set(os.listdir(tempfile.gettempdir())) == tmp_before


def test_processing_leaves_no_trace_in_the_audit_log_or_template_store(bio, services):
    sample = _sample(Modality.FACE, make_face_image(7))
    bio.process(sample, subject_id=uuid4())
    assert services.templates.count() == 0
    assert sample.image_b64[:60] not in repr(services.audit.events(limit=500))


# ---- binding of samples to the user's key and the challenge ----


def _signed(key, sample, challenge="c-1"):
    return b64e(sign_raw(key, sample_message(challenge, sample.modality.value, sample)))


def test_sample_signed_by_the_user_key_is_accepted():
    key = generate_private_key()
    sample = _sample(Modality.FACE, make_face_image(7))
    signed = sample.model_copy(update={"workstation_signature": _signed(key, sample)})
    verify_sample_binding(signed, key.public_key())


@pytest.mark.parametrize(
    "tamper", ["image", "challenge", "modality", "extra", "garbage", "other_key"]
)
def test_unsigned_or_altered_samples_are_refused(tamper):
    key = generate_private_key()
    sample = _sample(Modality.FACE, make_face_image(7), extra=[make_face_image(7, yaw=-0.3)])
    good = sample.model_copy(update={"workstation_signature": _signed(key, sample)})
    changed = {
        "image": {"image_b64": png_b64(make_face_image(8))},
        "challenge": {"challenge_id": "c-2"},
        "modality": {"modality": Modality.FINGERPRINT},
        "extra": {"extra_images_b64": [png_b64(make_face_image(7, yaw=0.3))]},
        "garbage": {"workstation_signature": "AAAA"},
        "other_key": {"workstation_signature": _signed(generate_private_key(), sample)},
    }[tamper]
    with pytest.raises(SampleBindingError):
        verify_sample_binding(good.model_copy(update=changed), key.public_key())


def test_sample_digest_covers_the_image_and_the_extra_frames():
    base = _sample(Modality.FACE, make_face_image(7))
    other = _sample(Modality.FACE, make_face_image(7), extra=[make_face_image(7, yaw=-0.3)])
    assert sample_digest(base) != sample_digest(other)
    raw = base64.b64decode(base.image_b64)
    assert sample_digest(base) == hashlib.sha256(len(raw).to_bytes(8, "big") + raw).hexdigest()


def test_moving_bytes_between_frames_changes_the_digest():
    """Limits list S3 P3: frames are length-prefixed, so the same bytes split differently
    (part of the image moved into an extra frame) no longer hash the same."""
    base = _sample(Modality.FACE, make_face_image(7), extra=[make_face_image(7, yaw=-0.3)])
    image, extra = base64.b64decode(base.image_b64), base64.b64decode(base.extra_images_b64[0])
    moved = base.model_copy(
        update={
            "image_b64": base64.b64encode(image[:-10]).decode(),
            "extra_images_b64": [base64.b64encode(image[-10:] + extra).decode()],
        }
    )
    assert sample_digest(moved) != sample_digest(base)


def test_a_signature_over_the_old_message_format_is_refused():
    key = generate_private_key()
    sample = _sample(Modality.FACE, make_face_image(7))
    raw = base64.b64decode(sample.image_b64)
    old_digest = hashlib.sha256(raw).hexdigest()
    old = f"sample|c-1|{sample.modality.value}|{old_digest}".encode()
    signed = sample.model_copy(update={"workstation_signature": b64e(sign_raw(key, old))})
    with pytest.raises(SampleBindingError):
        verify_sample_binding(signed, key.public_key())


# ---- real face model (skipped when the weights are not downloaded) ----


MODEL_DIR = os.environ.get("PHARMATRUST_FACE_MODEL_DIR")
needs_models = pytest.mark.skipif(
    not (MODEL_DIR and Path(MODEL_DIR, "w600k_mbf.onnx").exists()),
    reason="face model not downloaded (python scripts/download_models.py)",
)


@pytest.fixture(scope="module")
def real_backend():
    from app.biometric.face import InsightFaceBackend

    return InsightFaceBackend(Path(MODEL_DIR))


def _astronaut():
    import cv2
    from skimage import data

    return cv2.cvtColor(data.astronaut(), cv2.COLOR_RGB2BGR)


@needs_models
def test_real_model_detects_one_face_with_five_landmarks(real_backend):
    faces = real_backend.detect(_astronaut())
    assert len(faces) == 1 and faces[0].kps.shape == (5, 2) and faces[0].score > 0.6


@needs_models
def test_real_model_embedding_is_a_unit_vector_of_512_values(real_backend):
    image = _astronaut()
    vector = real_backend.embed(image, real_backend.detect(image)[0])
    assert vector.shape == (512,) and abs(float(np.linalg.norm(vector)) - 1) < 1e-3


@needs_models
def test_real_embedding_is_stable_under_a_brightness_change(real_backend):
    image = _astronaut()
    brighter = np.clip(image.astype(np.int16) + 25, 0, 255).astype(np.uint8)
    a = real_backend.embed(image, real_backend.detect(image)[0])
    b = real_backend.embed(brighter, real_backend.detect(brighter)[0])
    assert float(a @ b) > 0.9


@needs_models
def test_real_model_finds_no_face_in_a_cat_photo(real_backend):
    import cv2
    from skimage import data

    assert real_backend.detect(cv2.cvtColor(data.chelsea(), cv2.COLOR_RGB2BGR)) == []


@needs_models
def test_real_good_photo_passes_the_real_quality_and_pad_checks(real_backend):
    image = _astronaut()
    detections = real_backend.detect(image)
    assert face_quality(image, detections).ok
    assert face_pad_baseline(image, detections[0]).ok
