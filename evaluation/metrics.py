"""Biometric error metrics (ISO/IEC 19795-1 style): FAR, FRR, EER, DET, confidence intervals.

Convention: a HIGHER score means more similar. FAR(t) = share of impostor scores >= t; FRR(t) =
share of genuine scores < t. Confidence intervals are Clopper-Pearson on the trial counts, which
treats trials as independent: with many trials per person this understates the uncertainty, so
report the number of identities too.
"""

import math
from dataclasses import dataclass

import numpy as np
from scipy.stats import beta


def far_frr_at(genuine, impostor, threshold: float) -> tuple[float, float]:
    return float(np.mean(np.asarray(impostor) >= threshold)), float(
        np.mean(np.asarray(genuine) < threshold)
    )


def eer(genuine, impostor) -> tuple[float, float]:
    """(equal error rate, threshold), at the score where FAR and FRR are closest."""
    g, i = np.sort(np.asarray(genuine)), np.sort(np.asarray(impostor))
    thresholds = np.unique(np.concatenate([g, i]))
    far = 1 - np.searchsorted(i, thresholds, side="left") / len(i)
    frr = np.searchsorted(g, thresholds, side="left") / len(g)
    k = int(np.argmin(np.abs(far - frr)))
    return float((far[k] + frr[k]) / 2), float(thresholds[k])


def threshold_at_far(impostor, far: float) -> float:
    s = np.sort(np.asarray(impostor))
    return float(s[min(int(math.ceil((1 - far) * len(s))), len(s) - 1)])


def clopper_pearson(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    low = 0.0 if k == 0 else float(beta.ppf(alpha / 2, k, n - k + 1))
    high = 1.0 if k == n else float(beta.ppf(1 - alpha / 2, k + 1, n - k))
    return low, high


def required_impostor_comparisons(far: float) -> int:
    """Rule of three: about 3 / FAR impostor comparisons to measure a FAR with 95% confidence."""
    return math.ceil(3 / far)


@dataclass(frozen=True)
class OperatingPoint:
    far_target: float
    threshold: float
    far: float
    far_ci: tuple[float, float]
    frr: float
    frr_ci: tuple[float, float]
    n_genuine: int
    n_impostor: int
    measurable: bool  # False when there are too few impostor comparisons for this FAR target


def operating_point(genuine, impostor, far_target: float) -> OperatingPoint:
    genuine, impostor = np.asarray(genuine), np.asarray(impostor)
    t = threshold_at_far(impostor, far_target)
    far, frr = far_frr_at(genuine, impostor, t)
    return OperatingPoint(
        far_target=far_target,
        threshold=t,
        far=far,
        far_ci=clopper_pearson(round(far * len(impostor)), len(impostor)),
        frr=frr,
        frr_ci=clopper_pearson(round(frr * len(genuine)), len(genuine)),
        n_genuine=len(genuine),
        n_impostor=len(impostor),
        measurable=len(impostor) >= required_impostor_comparisons(far_target),
    )


def det_points(genuine, impostor, n: int = 200) -> tuple[np.ndarray, np.ndarray]:
    both = np.concatenate([genuine, impostor])
    thresholds = np.linspace(both.min(), both.max(), n)
    g, i = np.sort(genuine), np.sort(impostor)
    far = 1 - np.searchsorted(i, thresholds, side="left") / len(i)
    frr = np.searchsorted(g, thresholds, side="left") / len(g)
    return far, frr


def apcer_bpcer(attacks_accepted, bona_fide_rejected) -> tuple[float, float]:
    """ISO/IEC 30107-3: APCER = attacks accepted; BPCER = genuine presentations rejected."""
    return float(np.mean(attacks_accepted)), float(np.mean(bona_fide_rejected))
