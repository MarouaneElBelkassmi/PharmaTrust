"""Fingerprint pipeline: quality, PAD baseline, minutiae extraction, matcher.

The synthetic patterns test the MECHANICS (extraction runs, matcher aligns, separation is
possible). They are not real fingerprints and these tests make no claim about performance.
"""

import math

import numpy as np
import pytest

from app.biometric.fingerprint import (
    MIN_MINUTIAE,
    FingerprintExtractor,
    fingerprint_pad,
    fingerprint_quality,
    match_minutiae,
    minutiae_from_b64,
    minutiae_to_b64,
)
from app.biometric.types import Minutia
from evaluation.synthetic import impression, synth_fingerprint


@pytest.fixture(scope="module")
def extractor():
    return FingerprintExtractor()


@pytest.fixture(scope="module")
def finger_a():
    return synth_fingerprint(1)


def _points(n=40, seed=0):
    rng = np.random.default_rng(seed)
    return [
        Minutia(float(x), float(y), float(a), "e" if i % 2 else "b")
        for i, (x, y, a) in enumerate(
            zip(
                rng.uniform(20, 220, n),
                rng.uniform(20, 220, n),
                rng.uniform(0, np.pi, n),
                strict=True,
            )
        )
    ]


def _transform(points, rotation, dx, dy):
    c, s = math.cos(rotation), math.sin(rotation)
    return [
        Minutia(
            c * m.x - s * m.y + dx, s * m.x + c * m.y + dy, (m.theta + rotation) % math.pi, m.kind
        )
        for m in points
    ]


# ---- synthetic generator (test support) ----


def test_synthetic_patterns_are_deterministic_and_distinct():
    assert np.array_equal(synth_fingerprint(5), synth_fingerprint(5))
    assert not np.array_equal(synth_fingerprint(5), synth_fingerprint(6))


# ---- matcher ----


def test_identical_minutiae_sets_match_almost_perfectly():
    a = _points()
    assert match_minutiae(a, a) > 0.9


def test_rotated_and_shifted_copy_still_matches():
    a = _points()
    assert match_minutiae(a, _transform(a, math.radians(25), 17, -9)) > 0.6


def test_unrelated_sets_score_low():
    assert match_minutiae(_points(seed=1), _points(seed=2)) < 0.15


def test_matcher_is_symmetric():
    a, b = _points(seed=1), _transform(_points(seed=1), 0.3, 5, 5)
    assert match_minutiae(a, b) == pytest.approx(match_minutiae(b, a), abs=0.05)


def test_too_few_minutiae_never_match():
    few = _points(n=MIN_MINUTIAE - 1)
    assert match_minutiae(few, few) == 0.0


def test_minutiae_serialisation_round_trips():
    points = _points(10)
    back = minutiae_from_b64(minutiae_to_b64(points))
    assert len(back) == 10 and all(
        (p.kind == q.kind and abs(p.x - q.x) < 0.01 for p, q in zip(points, back, strict=True))
    )


# ---- extraction on synthetic ridges ----


def test_extraction_finds_minutiae_on_a_ridge_pattern(extractor, finger_a):
    minutiae = extractor.extract(finger_a)
    assert len(minutiae) >= 15
    assert {m.kind for m in minutiae} <= {"e", "b"}
    assert all(0 <= m.theta < math.pi + 1e-6 for m in minutiae)


def test_extraction_is_deterministic(extractor, finger_a):
    first, second = extractor.extract(finger_a), extractor.extract(finger_a)
    assert minutiae_to_b64(first) == minutiae_to_b64(second)


def test_second_impressions_outscore_other_fingers(extractor):
    """Mechanics only, on synthetic ridges: 3 fingers, each re-captured rotated, shifted, noisy.

    Every genuine score must beat the best impostor score by a clear margin. This says nothing
    about accuracy on real fingerprints: this baseline is weak (about 15 minutiae per synthetic
    image) and must be measured on real datasets (evaluation campaign).
    """
    fingers = [synth_fingerprint(seed) for seed in (1, 2, 3)]
    references = [extractor.extract(f) for f in fingers]
    others = [extractor.extract(synth_fingerprint(seed)) for seed in (11, 12, 13, 14, 15)]
    genuine = [
        match_minutiae(
            ref,
            extractor.extract(impression(f, rotation_deg=5, shift=(-5, 3), noise_std=6, seed=3)),
        )
        for ref, f in zip(references, fingers, strict=True)
    ]
    impostors = [match_minutiae(ref, other) for ref in references for other in others]
    assert min(genuine) > max(impostors) + 0.05, (genuine, max(impostors))


# ---- quality and baseline PAD ----


def test_good_ridge_image_passes_quality(finger_a):
    report = fingerprint_quality(finger_a)
    assert report.ok and 0.0 <= report.score <= 1.0 and not report.reasons


def test_tiny_image_is_refused():
    assert "too_small" in fingerprint_quality(synth_fingerprint(1)[:100, :100]).reasons


def test_blurred_image_is_refused(finger_a):
    import cv2

    blurred = cv2.GaussianBlur(finger_a, (0, 0), 6)
    assert not fingerprint_quality(blurred).ok


def test_dark_low_contrast_image_is_refused(finger_a):
    dark = (finger_a.astype(np.float32) * 0.15 + 20).astype(np.uint8)
    assert "low_contrast" in fingerprint_quality(dark).reasons


def test_blank_image_is_refused():
    assert not fingerprint_quality(np.full((200, 200), 128, np.uint8)).ok


def test_ridge_like_image_passes_the_baseline_pad(finger_a):
    assert fingerprint_pad(finger_a).ok


def test_noise_is_not_fingerprint_like_for_the_baseline_pad():
    noise = np.random.default_rng(0).integers(0, 255, (200, 200)).astype(np.uint8)
    result = fingerprint_pad(noise)
    assert not result.ok and "not_fingerprint_like" in result.reasons
