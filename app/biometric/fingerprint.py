"""Fingerprint baseline: quality, PAD baseline, minutiae extraction and matching.

BASELINE, NOT A CERTIFIED MATCHER. The extractor enhances ridges with an oriented Gabor bank,
thins them and detects endings and bifurcations (crossing number). The matcher aligns minutiae
with a Hough vote on rotation and translation, then counts one-to-one matches. It was checked on
synthetic ridge patterns only; its accuracy on real fingerprints is unmeasured here (no dataset
could be downloaded in the build sandbox). The PAD is a ridge-periodicity check, not a
presentation attack detector: a silicone fake finger would pass it.
"""

import base64
import json
import math

import cv2
import numpy as np
from skimage.morphology import skeletonize

from app.biometric.types import Minutia, PadResult, QualityReport

MIN_SIZE = 128
MIN_MINUTIAE = 6
MAX_MINUTIAE = 120
BLOCK = 16
DEFAULT_PERIOD = 9.0
MODEL_VERSION = "baseline-minutiae-v1"


def to_gray(image: np.ndarray) -> np.ndarray:
    return cv2.cvtColor(image, cv2.COLOR_BGR2GRAY) if image.ndim == 3 else image


def _block_stds(gray: np.ndarray) -> np.ndarray:
    h, w = (gray.shape[0] // BLOCK) * BLOCK, (gray.shape[1] // BLOCK) * BLOCK
    blocks = gray[:h, :w].astype(np.float32).reshape(h // BLOCK, BLOCK, w // BLOCK, BLOCK)
    return blocks.std(axis=(1, 3))


def _radial_profile(gray: np.ndarray):
    """Windowed spectrum averaged by radius (cycles/pixel) over the central 128 x 128 crop."""
    h, w = gray.shape
    size = min(128, h, w)
    y0, x0 = (h - size) // 2, (w - size) // 2
    crop = gray[y0 : y0 + size, x0 : x0 + size].astype(np.float32)
    crop = (crop - crop.mean()) * np.outer(np.hanning(size), np.hanning(size))
    spectrum = np.abs(np.fft.fftshift(np.fft.fft2(crop))) ** 2
    freq = np.fft.fftshift(np.fft.fftfreq(size))
    radius = np.hypot(*np.meshgrid(freq, freq))
    bins = np.linspace(0.02, 0.5, 49)
    which = np.digitize(radius.ravel(), bins)
    flat = spectrum.ravel()
    profile = np.array(
        [flat[which == i].mean() if (which == i).any() else 0.0 for i in range(1, 49)]
    )
    return (bins[:-1] + bins[1:]) / 2, profile


def ridge_period(gray: np.ndarray) -> float:
    centres, profile = _radial_profile(gray)
    band = (centres >= 1 / 20) & (centres <= 1 / 5)
    if not band.any() or profile[band].max() <= 0:
        return DEFAULT_PERIOD
    return float(np.clip(1 / centres[band][profile[band].argmax()], 6.0, 14.0))


def _ridge_clarity(gray: np.ndarray) -> tuple[float, float]:
    """(share of spectral energy in the ridge band, peak-to-median ratio of the profile)."""
    centres, profile = _radial_profile(gray)
    total = profile.sum()
    band = (centres >= 1 / 20) & (centres <= 1 / 5)
    if total <= 0:
        return 0.0, 0.0
    return float(profile[band].sum() / total), float(
        profile[band].max() / (np.median(profile) + 1e-9)
    )


def fingerprint_quality(image: np.ndarray) -> QualityReport:
    gray = to_gray(image)
    if min(gray.shape[:2]) < MIN_SIZE:
        return QualityReport(False, 0.0, ["too_small"], {"min_side": min(gray.shape[:2])})
    stds = _block_stds(gray)
    contrast = float(np.percentile(stds, 90))
    area = float((stds >= 12).mean())
    clarity, _ = _ridge_clarity(gray)
    reasons = []
    if contrast < 18:
        reasons.append("low_contrast")
    if area < 0.25:
        reasons.append("insufficient_ridge_area")
    if clarity < 0.12:
        reasons.append("unclear_ridges")
    score = float(np.mean([min(1, contrast / 40), min(1, area / 0.6), min(1, clarity / 0.4)]))
    metrics = {"contrast": contrast, "ridge_area": area, "ridge_clarity": clarity}
    return QualityReport(not reasons, score, reasons, metrics)


def fingerprint_pad(image: np.ndarray) -> PadResult:
    """BASELINE: the image must show ridge periodicity in the range of a 500 dpi fingerprint."""
    gray = to_gray(image)
    _, peak_ratio = _ridge_clarity(gray)
    period = ridge_period(gray)
    ok = peak_ratio >= 3.0
    return PadResult(
        ok, [] if ok else ["not_fingerprint_like"], {"peak_ratio": peak_ratio, "period": period}
    )


# ---- extraction ----


def _orientation(norm: np.ndarray, period: float):
    gx = cv2.Sobel(norm, cv2.CV_32F, 1, 0, ksize=3)
    gy = cv2.Sobel(norm, cv2.CV_32F, 0, 1, ksize=3)
    sigma = period * 1.2
    gxx = cv2.GaussianBlur(gx * gx, (0, 0), sigma)
    gyy = cv2.GaussianBlur(gy * gy, (0, 0), sigma)
    gxy = cv2.GaussianBlur(gx * gy, (0, 0), sigma)
    theta = np.mod(0.5 * np.arctan2(2 * gxy, gxx - gyy) + math.pi / 2, math.pi)
    coherence = np.sqrt((gxx - gyy) ** 2 + 4 * gxy**2) / (gxx + gyy + 1e-6)
    return theta, coherence


def _enhance(norm: np.ndarray, theta: np.ndarray, period: float, n: int = 8) -> np.ndarray:
    ksize = int(np.clip(round(period * 2.5) // 2 * 2 + 1, 15, 31))
    bank = [
        cv2.getGaborKernel(
            (ksize, ksize), period * 0.45, k * math.pi / n + math.pi / 2, period, 0.6, 0
        )
        for k in range(n)
    ]
    response = np.stack([cv2.filter2D(norm, -1, kernel) for kernel in bank])
    index = np.round(theta / (math.pi / n)).astype(int) % n
    return np.take_along_axis(response, index[None], 0)[0]


def _crossing_numbers(skeleton: np.ndarray) -> np.ndarray:
    padded = np.pad(skeleton.astype(np.int8), 1)
    h, w = skeleton.shape
    offsets = [(-1, -1), (-1, 0), (-1, 1), (0, 1), (1, 1), (1, 0), (1, -1), (0, -1)]
    around = np.stack([padded[1 + dy : 1 + dy + h, 1 + dx : 1 + dx + w] for dy, dx in offsets])
    return 0.5 * np.abs(around - np.roll(around, -1, axis=0)).sum(axis=0)


class FingerprintExtractor:
    model_version = MODEL_VERSION

    def __init__(self, cluster_factor: float = 1.1, spur_factor: float = 1.6, smooth: bool = True):
        self.cluster_factor = cluster_factor  # minutiae closer than this x period: keep the best
        self.spur_factor = spur_factor  # ending + bifurcation closer than this x period: a spur
        self.smooth = smooth

    def extract(self, image: np.ndarray) -> list[Minutia]:
        gray = to_gray(image).astype(np.float32)
        period = ridge_period(gray)
        mean = cv2.GaussianBlur(gray, (0, 0), 8)
        std = np.sqrt(cv2.GaussianBlur((gray - mean) ** 2, (0, 0), 8) + 1.0)
        norm = (gray - mean) / std
        stds = cv2.resize(_block_stds(gray), gray.shape[::-1], interpolation=cv2.INTER_NEAREST)
        mask = (
            cv2.resize(
                _block_stds(gray), (gray.shape[1], gray.shape[0]), interpolation=cv2.INTER_NEAREST
            )
            >= 10
        )
        del stds
        mask = cv2.morphologyEx(
            mask.astype(np.uint8), cv2.MORPH_CLOSE, np.ones((BLOCK, BLOCK), np.uint8)
        )
        theta, coherence = _orientation(norm, period)
        enhanced = _enhance(norm, theta, period)
        binary = ((enhanced > 0) & (mask > 0)).astype(np.uint8)
        binary = cv2.morphologyEx(binary, cv2.MORPH_OPEN, np.ones((2, 2), np.uint8))
        if self.smooth:
            binary = (cv2.medianBlur(binary * 255, 3) > 0).astype(np.uint8)
        skeleton = skeletonize(binary > 0)
        crossing = _crossing_numbers(skeleton)
        margin = int(period * 2)
        inner = cv2.erode(mask, np.ones((2 * margin + 1, 2 * margin + 1), np.uint8)) > 0
        found = []
        for kind, value in (("e", 1), ("b", 3)):
            ys, xs = np.nonzero(skeleton & (crossing == value) & inner)
            found += [
                (float(coherence[y, x]), float(x), float(y), float(theta[y, x]), kind)
                for y, x in zip(ys, xs, strict=True)
            ]
        found.sort(key=lambda m: -m[0])
        kept: list[Minutia] = []
        for _, x, y, t, kind in found:
            if all(math.hypot(x - k.x, y - k.y) >= self.cluster_factor * period for k in kept):
                kept.append(Minutia(x, y, t, kind))
        # A short spur shows up as an ending next to a bifurcation: drop both.
        spurious = {
            i
            for i, a in enumerate(kept)
            for j, b in enumerate(kept)
            if a.kind != b.kind and math.hypot(a.x - b.x, a.y - b.y) < self.spur_factor * period
        }
        return [m for i, m in enumerate(kept) if i not in spurious][:MAX_MINUTIAE]


# ---- matching ----


def _match_pairs(A, B, kinds_a, kinds_b, phi, tx, ty, dist_tol, angle_tol) -> list[tuple[int, int]]:
    """One-to-one minutiae pairs under the rigid transform (phi, tx, ty)."""
    c, s = math.cos(phi), math.sin(phi)
    ax = c * A[:, 0] - s * A[:, 1] + tx
    ay = s * A[:, 0] + c * A[:, 1] + ty
    dist = np.hypot(ax[:, None] - B[None, :, 0], ay[:, None] - B[None, :, 1])
    dtheta = np.abs(((A[:, None, 2] + phi) - B[None, :, 2] + math.pi / 2) % math.pi - math.pi / 2)
    ok = (dist < dist_tol) & (dtheta < angle_tol) & (kinds_a[:, None] == kinds_b[None, :])
    used_a, used_b, pairs = set(), set(), []
    for i, j in sorted(zip(*np.nonzero(ok), strict=True), key=lambda p: dist[p]):
        if i not in used_a and j not in used_b:
            used_a.add(i)
            used_b.add(j)
            pairs.append((int(i), int(j)))
    return pairs


def _rigid_fit(P: np.ndarray, Q: np.ndarray):
    """Least-squares rotation and translation taking points P onto Q (Procrustes)."""
    pc, qc = P.mean(axis=0), Q.mean(axis=0)
    u, _, vt = np.linalg.svd((P - pc).T @ (Q - qc))
    rotation = vt.T @ u.T
    if np.linalg.det(rotation) < 0:
        vt[-1] *= -1
        rotation = vt.T @ u.T
    translation = qc - rotation @ pc
    return math.atan2(rotation[1, 0], rotation[0, 0]), translation[0], translation[1]


def match_minutiae(a: list[Minutia], b: list[Minutia], *, dist_tol=12.0, angle_tol=0.35) -> float:
    """Similarity in [0, 1]: matched^2 / (n_a * n_b) under the best alignment.

    The alignment is found by a Hough vote on (rotation, translation) from minutia pairs, then
    refined from matched point positions, which are far less noisy than minutia angles.
    """
    if len(a) < MIN_MINUTIAE or len(b) < MIN_MINUTIAE:
        return 0.0
    A = np.array([[m.x, m.y, m.theta] for m in a])
    B = np.array([[m.x, m.y, m.theta] for m in b])
    ka = np.array([m.kind == "e" for m in a])
    kb = np.array([m.kind == "e" for m in b])
    same_kind = ka[:, None] == kb[None, :]
    base = (B[None, :, 2] - A[:, None, 2]) % math.pi
    keys, params = [], []
    for shift in (0.0, math.pi):
        phi = base + shift
        c, s = np.cos(phi), np.sin(phi)
        tx = B[None, :, 0] - (c * A[:, None, 0] - s * A[:, None, 1])
        ty = B[None, :, 1] - (s * A[:, None, 0] + c * A[:, None, 1])
        key = np.stack([np.round(phi / math.radians(10)), np.round(tx / 10), np.round(ty / 10)], -1)
        keys.append(key[same_kind])
        params.append(np.stack([phi, tx, ty], -1)[same_kind])
    keys, params = np.concatenate(keys), np.concatenate(params)
    if len(keys) == 0:
        return 0.0
    _, inverse, counts = np.unique(keys, axis=0, return_inverse=True, return_counts=True)
    best = 0
    for bin_index in np.argsort(-counts)[:8]:
        phi, tx, ty = params[inverse.ravel() == bin_index].mean(axis=0)
        pairs = _match_pairs(A, B, ka, kb, phi, tx, ty, dist_tol * 1.5, angle_tol * 1.5)
        for _ in range(4):  # refine the alignment from matched positions, then recount
            if len(pairs) < 3:
                break
            idx_a, idx_b = zip(*pairs, strict=True)
            phi, tx, ty = _rigid_fit(A[list(idx_a), :2], B[list(idx_b), :2])
            pairs = _match_pairs(A, B, ka, kb, phi, tx, ty, dist_tol, angle_tol)
        best = max(best, len(pairs))
    return float(min(1.0, best * best / (len(a) * len(b))))


# ---- serialisation ----


def minutiae_to_b64(minutiae: list[Minutia]) -> str:
    rows = [[round(m.x, 2), round(m.y, 2), round(m.theta, 4), m.kind] for m in minutiae]
    return base64.b64encode(json.dumps(rows, separators=(",", ":")).encode()).decode()


def minutiae_from_b64(text: str) -> list[Minutia]:
    return [Minutia(x, y, t, k) for x, y, t, k in json.loads(base64.b64decode(text))]
