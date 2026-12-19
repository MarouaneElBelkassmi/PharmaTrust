"""Biometric error metrics (ISO/IEC 19795-1 style): FMR, FNMR, FTA, FTE, FAR, FRR, EER, DET.

Convention: a HIGHER score means more similar. FMR(t) = share of impostor scores >= t; FNMR(t) =
share of genuine scores < t (comparison level). FTA and FTE count captures and people that never
reach a comparison; FAR and FRR combine them (`system_far_frr`). Confidence intervals are
Clopper-Pearson on the trial counts, which treats trials as independent: with many trials per
person this understates the uncertainty, so report the number of identities too.
"""

import math
from dataclasses import dataclass

import numpy as np
from scipy.stats import beta


def far_frr_at(genuine, impostor, threshold: float) -> tuple[float, float]:
    """Error rates over the comparison scores only, i.e. (FMR, FNMR) in ISO/IEC 19795-1 terms."""
    return float(np.mean(np.asarray(impostor) >= threshold)), float(
        np.mean(np.asarray(genuine) < threshold)
    )


def fmr_fnmr_at(genuine, impostor, threshold: float) -> tuple[float, float]:
    """FMR = share of impostor comparisons accepted, FNMR = share of genuine comparisons rejected.

    They describe the comparison algorithm alone: captures that could not be acquired never
    reach it. `system_far_frr` adds those failures to get the FAR and FRR a user experiences.
    """
    return far_frr_at(genuine, impostor, threshold)


def failure_rate(failed: int, attempted: int) -> float:
    """FTA (captures not acquired / capture attempts) or FTE (people without a reference / people)."""  # noqa: E501
    if attempted <= 0:
        raise ValueError("a failure rate needs at least one attempt")
    if not 0 <= failed <= attempted:
        raise ValueError("failed must be between 0 and attempted")
    return failed / attempted


def system_far_frr(fmr: float, fnmr: float, fta: float) -> tuple[float, float]:
    """ISO/IEC 19795-1, one attempt per transaction: FAR = FMR(1-FTA), FRR = FTA + FNMR(1-FTA).

    A capture that cannot be acquired is a rejection: it can never let an impostor in, and it
    always turns a genuine user away.
    """
    for name, value in (("fmr", fmr), ("fnmr", fnmr), ("fta", fta)):
        if not 0.0 <= value <= 1.0:
            raise ValueError(f"{name} must be a rate between 0 and 1")
    return fmr * (1 - fta), fta + fnmr * (1 - fta)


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
