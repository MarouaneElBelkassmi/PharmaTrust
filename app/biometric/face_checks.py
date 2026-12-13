"""Face quality, screen-replay baseline and head-turn liveness.

All thresholds are HEURISTIC and unvalidated on a face dataset in this project: they are chosen
to refuse obviously bad captures. The PAD here is a BASELINE: a periodic-pattern test for
screen replay plus a requested head movement. It does not stop a good deepfake or a mask.
"""

import cv2
import numpy as np

from app.biometric.types import FaceDetection, PadResult, QualityReport

MIN_FACE_SIDE = 80
MAX_YAW = 0.35
MOVEMENT_MIN_DELTA = 0.12
SAME_PERSON_MIN_COSINE = 0.3
SCREEN_PEAK_RATIO = 30.0


def yaw_ratio(kps: np.ndarray) -> float:
    """Nose offset from the eye midpoint over eye distance: ~0 frontal, signed by direction."""
    eye_distance = max(abs(float(kps[1, 0] - kps[0, 0])), 1e-6)
    return float((kps[2, 0] - (kps[0, 0] + kps[1, 0]) / 2) / eye_distance)


def _crop_gray(image: np.ndarray, box, size: int) -> np.ndarray:
    h, w = image.shape[:2]
    x0, y0 = max(0, int(box[0])), max(0, int(box[1]))
    x1, y1 = min(w, int(box[2])), min(h, int(box[3]))
    gray = cv2.cvtColor(image[y0:y1, x0:x1], cv2.COLOR_BGR2GRAY)
    return cv2.resize(gray, (size, size), interpolation=cv2.INTER_AREA).astype(np.float32)


def _largest(detections: list[FaceDetection]) -> FaceDetection:
    return max(detections, key=lambda d: (d.box[2] - d.box[0]) * (d.box[3] - d.box[1]))


def face_quality(image: np.ndarray, detections: list[FaceDetection]) -> QualityReport:
    if not detections:
        return QualityReport(False, 0.0, ["no_face"])
    reasons = ["multiple_faces"] if len(detections) > 1 else []
    face = _largest(detections)
    side = min(face.box[2] - face.box[0], face.box[3] - face.box[1])
    crop = _crop_gray(image, face.box, 112)
    sharpness = float(cv2.Laplacian(crop, cv2.CV_32F).var())
    brightness, contrast = float(crop.mean()), float(crop.std())
    yaw = yaw_ratio(face.kps)
    if side < MIN_FACE_SIDE:
        reasons.append("face_too_small")
    if sharpness < 40:
        reasons.append("blurry")
    if brightness < 50:
        reasons.append("too_dark")
    if brightness > 215:
        reasons.append("too_bright")
    if contrast < 20:
        reasons.append("low_contrast")
    if abs(yaw) > MAX_YAW:
        reasons.append("face_not_frontal")
    score = float(
        np.mean(
            [
                min(1.0, sharpness / 200),
                max(0.0, 1 - abs(brightness - 128) / 128),
                min(1.0, contrast / 50),
                max(0.0, 1 - abs(yaw) / MAX_YAW),
                min(1.0, side / 160),
            ]
        )
    )
    metrics = {"sharpness": sharpness, "brightness": brightness, "contrast": contrast, "yaw": yaw}
    return QualityReport(not reasons, score, reasons, metrics)


def face_pad_baseline(image: np.ndarray, face: FaceDetection) -> PadResult:
    """BASELINE screen-replay check: strong periodic peaks in the high-frequency band."""
    crop = _crop_gray(image, face.box, 128)
    window = np.outer(np.hanning(128), np.hanning(128))
    magnitude = np.abs(np.fft.fftshift(np.fft.fft2((crop - crop.mean()) * window)))
    freq = np.fft.fftshift(np.fft.fftfreq(128))
    radius = np.hypot(*np.meshgrid(freq, freq))
    band = magnitude[(radius >= 0.25) & (radius <= 0.5)]
    peak_ratio = float(band.max() / (band.mean() + 1e-9))
    ok = peak_ratio < SCREEN_PEAK_RATIO
    return PadResult(ok, [] if ok else ["screen_replay_suspected"], {"peak_ratio": peak_ratio})


def face_liveness(backend, instruction: str, neutral: np.ndarray, moved: np.ndarray) -> PadResult:
    """The user must turn the head as asked, and stay the same person in both frames.

    `turn_left` means the nose moves toward the left of the image.
    """
    if instruction not in ("turn_left", "turn_right"):
        return PadResult(False, ["unsupported_instruction"])
    first, second = backend.detect(neutral), backend.detect(moved)
    if len(first) != 1 or len(second) != 1:
        return PadResult(False, ["liveness_face_not_found"])
    delta = yaw_ratio(second[0].kps) - yaw_ratio(first[0].kps)
    reasons = []
    performed = (
        delta <= -MOVEMENT_MIN_DELTA if instruction == "turn_left" else delta >= MOVEMENT_MIN_DELTA
    )
    if not performed:
        reasons.append("movement_not_performed")
    similarity = float(backend.embed(neutral, first[0]) @ backend.embed(moved, second[0]))
    if similarity < SAME_PERSON_MIN_COSINE:
        reasons.append("different_person")
    return PadResult(not reasons, reasons, {"yaw_delta": delta, "similarity": similarity})
