"""Evaluation protocol: identity splits, chimeric subjects, z-score, fusion weights, trials.

Chimeric subjects pair the face of one dataset identity with the fingerprint of another, so a
multimodal test is possible without a multimodal dataset. LIMIT: this assumes face and
fingerprint are statistically independent, which is plausible but unproven; fusion results on
chimeric subjects are probably optimistic.
"""

import itertools
import json
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression

from app.decision.calibration import Calibration, ThresholdPolicy
from evaluation import metrics

Z_CLIP = 6.0


def split_identities(ids, dev_fraction: float = 0.5, seed: int = 0):
    """Disjoint development and test identities: nobody is in both."""
    ordered = sorted(ids)
    order = np.random.default_rng(seed).permutation(len(ordered))
    n_dev = round(len(ordered) * dev_fraction)
    return [ordered[k] for k in order[:n_dev]], [ordered[k] for k in order[n_dev:]]


def chimeric_pairs(face_ids, finger_ids, seed: int = 0):
    rng = np.random.default_rng(seed)
    faces, fingers = sorted(face_ids), sorted(finger_ids)
    rng.shuffle(faces)
    rng.shuffle(fingers)
    return list(zip(faces, fingers, strict=False))  # truncated to the smaller set


def zscore_params(impostor_scores) -> tuple[float, float]:
    scores = np.asarray(impostor_scores, dtype=float)
    return float(scores.mean()), float(scores.std())


def fit_fusion(genuine, impostor) -> tuple[float, float]:
    """Weights (face, fingerprint) by logistic regression on development trials."""
    x = np.vstack([genuine, impostor])
    y = np.concatenate([np.ones(len(genuine)), np.zeros(len(impostor))])
    model = LogisticRegression(C=1e6, max_iter=1000).fit(x, y)
    return float(model.coef_[0][0]), float(model.coef_[0][1])


def build_trials(
    subjects, face_templates, fp_templates, face_compare, fp_compare, *, max_impostor, seed=0
):
    """Score pairs (face, fingerprint) for genuine and zero-effort impostor trials."""
    rng = np.random.default_rng(seed)
    genuine = []
    for face_id, finger_id in subjects:
        faces, fingers = face_templates[face_id], fp_templates[finger_id]
        for i, j in itertools.combinations(range(min(len(faces), len(fingers))), 2):
            genuine.append([face_compare(faces[j], faces[i]), fp_compare(fingers[j], fingers[i])])
    impostor = []
    while len(impostor) < max_impostor:
        a, b = rng.choice(len(subjects), size=2, replace=False)
        (fa, pa), (fb, pb) = subjects[a], subjects[b]
        impostor.append(
            [
                face_compare(
                    face_templates[fa][rng.integers(len(face_templates[fa]))],
                    face_templates[fb][rng.integers(len(face_templates[fb]))],
                ),
                fp_compare(
                    fp_templates[pa][rng.integers(len(fp_templates[pa]))],
                    fp_templates[pb][rng.integers(len(fp_templates[pb]))],
                ),
            ]
        )
    return np.array(genuine), np.array(impostor)


def fused(trials, params_face, params_fp, weights) -> np.ndarray:
    z_face = np.clip((trials[:, 0] - params_face[0]) / params_face[1], -Z_CLIP, Z_CLIP)
    z_fp = np.clip((trials[:, 1] - params_fp[0]) / params_fp[1], -Z_CLIP, Z_CLIP)
    return weights[0] * z_face + weights[1] * z_fp


def write_calibration(
    out_dir: Path, *, face_impostor, fp_impostor, weights, genuine, impostor, version, z_floor=3.0
):
    """Write calibration.json and threshold_policy.json for the decision module.

    N3 is set at FAR 0.1 % and N4 at FAR 0.01 % on the fused development impostor scores. When
    there are too few impostor trials for these FARs the values are NOT reliable: check the
    `measurable` flags in the evaluation results before using them.
    """
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    face_mean, face_std = zscore_params(face_impostor)
    fp_mean, fp_std = zscore_params(fp_impostor)
    calibration = Calibration(
        version=version,
        status="calibrated-from-evaluation",
        face_mean=face_mean,
        face_std=face_std,
        fp_mean=fp_mean,
        fp_std=fp_std,
        w_face=weights[0],
        w_fp=weights[1],
        z_clip=Z_CLIP,
        z_floor=z_floor,
    )
    scores = fused(np.asarray(impostor), (face_mean, face_std), (fp_mean, fp_std), weights)
    policy = ThresholdPolicy(
        version=version,
        n3=metrics.threshold_at_far(scores, 1e-3),
        n4=metrics.threshold_at_far(scores, 1e-4),
    )
    cal_path, pol_path = out_dir / "calibration.json", out_dir / "threshold_policy.json"
    cal_path.write_text(json.dumps(calibration.__dict__, indent=2), encoding="utf-8", newline="\n")
    pol_path.write_text(json.dumps(policy.__dict__, indent=2), encoding="utf-8", newline="\n")
    return cal_path, pol_path
