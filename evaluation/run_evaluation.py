"""Evaluation campaign runner.

    python -m evaluation.run_evaluation synthetic-scores --out evaluation/results/synthetic_scores
    python -m evaluation.run_evaluation synthetic-ridges --out evaluation/results/synthetic_ridges
    python -m evaluation.run_evaluation real --face-dir LFW --finger-dir FVC \
        --out evaluation/results/real

`synthetic-*` modes check the machinery and say so loudly. `real` needs the public datasets
(evaluation/DATASETS.md): it was NOT run in the build environment (no dataset was reachable), so
that path is tested only through its building blocks.
"""

import argparse
import json
import os
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from scipy.stats import norm  # noqa: E402

from evaluation import metrics, protocol  # noqa: E402

TARGETS = (1e-2, 1e-3, 1e-4)
_COMMAND: list[str] = []  # set by main(): recorded in every results.json (improvements 6.1)


def _git_commit(root: Path) -> str:
    """HEAD commit read from .git (no subprocess); "unknown" outside a git checkout."""
    git = root / ".git"
    try:
        head = (git / "HEAD").read_text(encoding="utf-8").strip()
        if not head.startswith("ref: "):
            return head
        ref = head[5:]
        loose = git / ref
        if loose.is_file():
            return loose.read_text(encoding="utf-8").strip()
        for line in (git / "packed-refs").read_text(encoding="utf-8").splitlines():
            if line.endswith(" " + ref):
                return line.split()[0]
    except OSError:
        pass
    return "unknown"


def provenance() -> dict:
    """Tool versions, command, time and platform, so a result can be traced and re-run."""
    import platform
    from datetime import UTC, datetime
    from importlib.metadata import PackageNotFoundError, version

    versions = {"python": platform.python_version()}
    for package in ("numpy", "scipy", "matplotlib", "scikit-learn", "pharmatrust"):
        try:
            versions[package] = version(package)
        except PackageNotFoundError:
            versions[package] = "not installed"
    commit = _git_commit(Path(__file__).resolve().parent.parent)
    return {
        "command": list(_COMMAND),
        "versions": versions,
        "git_commit": commit,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "platform": platform.platform(),
    }


SYNTHETIC_BANNER = "SYNTHETIC PIPELINE CHECK: NOT BIOMETRIC PERFORMANCE"


NO_ACQUISITION = {
    "fta": 0.0,
    "fte": 0.0,
    "note": "scores drawn directly: no capture step, so FTA = FTE = 0 and FAR = FMR, FRR = FNMR",
}


def acquisition(stats: dict) -> dict:
    """FTA and FTE of one modality from the counts kept by evaluation.datasets."""
    return {
        "fta": metrics.failure_rate(stats["failed_to_acquire"], stats["attempted"]),
        "fte": metrics.failure_rate(stats["failed_to_enrol"], stats["identities"]),
        **stats,
    }


def combined_acquisition(*parts: dict) -> dict:
    """Fusion needs every modality: a transaction fails if any capture fails (independence)."""
    fta_ok, fte_ok = 1.0, 1.0
    for part in parts:
        fta_ok *= 1 - part["fta"]
        fte_ok *= 1 - part["fte"]
    return {
        "fta": 1 - fta_ok,
        "fte": 1 - fte_ok,
        "note": "every modality must be captured; modalities assumed independent",
    }


def _point(genuine, impostor, fmr_target: float, fta: float) -> dict:
    p = metrics.operating_point(genuine, impostor, fmr_target)
    far, frr = metrics.system_far_frr(p.far, p.frr, fta)
    return {
        "fmr_target": fmr_target,
        "threshold": p.threshold,
        "fmr": p.far,
        "fmr_ci": p.far_ci,
        "fnmr": p.frr,
        "fnmr_ci": p.frr_ci,
        "far": far,
        "frr": frr,
        "n_genuine": p.n_genuine,
        "n_impostor": p.n_impostor,
        "measurable": p.measurable,
    }


def _summary(genuine, impostor, acq: dict | None = None) -> dict:
    """EER and operating points. FMR/FNMR are per comparison; FAR/FRR add the FTA (ISO 19795-1)."""
    acq = acq or NO_ACQUISITION
    eer_value, eer_threshold = metrics.eer(genuine, impostor)
    return {
        "eer": eer_value,
        "eer_threshold": eer_threshold,
        "n_genuine": int(len(genuine)),
        "n_impostor": int(len(impostor)),
        "acquisition": acq,
        "operating_points": [_point(genuine, impostor, t, acq["fta"]) for t in TARGETS],
    }


def _det_plot(path: Path, curves: dict, title: str) -> None:
    fig, ax = plt.subplots(figsize=(5, 5))
    for label, (genuine, impostor) in curves.items():
        far, frr = metrics.det_points(np.asarray(genuine), np.asarray(impostor), 300)
        keep = (far > 1e-5) & (frr > 1e-5) & (far < 1) & (frr < 1)
        ax.plot(norm.ppf(far[keep]), norm.ppf(frr[keep]), label=label)
    ticks = [1e-4, 1e-3, 1e-2, 0.1, 0.5]
    ax.set_xticks(norm.ppf(ticks), [f"{t:g}" for t in ticks])
    ax.set_yticks(norm.ppf(ticks), [f"{t:g}" for t in ticks])
    ax.set_xlabel("FAR")
    ax.set_ylabel("FRR")
    ax.set_title(title, fontsize=8)
    ax.legend()
    fig.tight_layout()
    fig.savefig(path, dpi=110)
    plt.close(fig)


def _write(out: Path, result: dict, curves: dict, title: str) -> None:
    result["provenance"] = provenance()
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(
        json.dumps(result, indent=2, default=float), encoding="utf-8", newline="\n"
    )
    _det_plot(out / "det.png", curves, title)


def run_synthetic_scores(out: Path) -> int:
    rng = np.random.default_rng(42)
    n = 20_000
    face_g, face_i = rng.normal(3.0, 1, n), rng.normal(0, 1, n)
    fp_g, fp_i = rng.normal(2.0, 1, n), rng.normal(0, 1, n)
    genuine, impostor = np.column_stack([face_g, fp_g]), np.column_stack([face_i, fp_i])
    weights = protocol.fit_fusion(genuine, impostor)
    fused_g, fused_i = genuine @ weights, impostor @ weights
    result = {
        "synthetic": True,
        "banner": SYNTHETIC_BANNER + ": scores drawn from Gaussians (d'=3 face, d'=2 fingerprint)",
        "face": _summary(face_g, face_i),
        "fingerprint": _summary(fp_g, fp_i),
        "fusion": _summary(fused_g, fused_i),
        "fusion_weights": list(weights),
    }
    _write(
        out,
        result,
        {"face": (face_g, face_i), "fingerprint": (fp_g, fp_i), "fusion": (fused_g, fused_i)},
        SYNTHETIC_BANNER,
    )
    return 0


def run_synthetic_ridges(out: Path, fingers: int = 24) -> int:
    """A REAL run of the fingerprint baseline on SYNTHETIC ridge images (mechanics, not accuracy)."""  # noqa: E501
    from app.biometric.fingerprint import MIN_MINUTIAE, FingerprintExtractor, match_minutiae
    from evaluation.synthetic import impression, synth_fingerprint

    extractor, rng = FingerprintExtractor(), np.random.default_rng(7)
    templates = {}
    stats = {"attempted": 0, "failed_to_acquire": 0, "identities": fingers, "failed_to_enrol": 0}
    for seed in range(fingers):
        base = synth_fingerprint(seed)
        shots = [base] + [
            impression(
                base,
                rotation_deg=float(rng.uniform(-6, 6)),
                shift=(int(rng.integers(-6, 7)), int(rng.integers(-6, 7))),
                noise_std=6,
                seed=int(rng.integers(1_000)),
            )
            for _ in range(2)
        ]
        extracted = [extractor.extract(s) for s in shots]
        stats["attempted"] += len(extracted)
        stats["failed_to_acquire"] += sum(len(m) < MIN_MINUTIAE for m in extracted)
        if len(extracted[0]) < MIN_MINUTIAE:  # the enrolment capture failed: no reference
            stats["failed_to_enrol"] += 1
            continue
        templates[seed] = extracted
    genuine = [
        match_minutiae(t[i], t[j]) for t in templates.values() for i, j in ((0, 1), (0, 2), (1, 2))
    ]
    impostor = [
        match_minutiae(templates[a][0], templates[b][0])
        for a in templates
        for b in templates
        if a < b
    ]
    result = {
        "synthetic": True,
        "banner": SYNTHETIC_BANNER + ": synthetic ridge images, baseline matcher",
        "fingers": fingers,
        "minutiae_per_image_mean": float(np.mean([len(m) for t in templates.values() for m in t])),
        "fingerprint": _summary(np.array(genuine), np.array(impostor), acquisition(stats)),
    }
    _write(
        out,
        result,
        {"fingerprint baseline": (np.array(genuine), np.array(impostor))},
        SYNTHETIC_BANNER,
    )
    return 0


def run_lab_synthetic(out: Path) -> int:
    """The 1:N experiment on SYNTHETIC unit vectors: shows how FPIR grows with the gallery."""
    from evaluation import identification

    rng = np.random.default_rng(5)
    templates = {}
    for k in range(600):
        base = rng.normal(size=24)
        shots = [base + 0.55 * rng.normal(size=24) for _ in range(3)]
        templates[f"synthetic:p{k:04d}"] = [s / np.linalg.norm(s) for s in shots]
    cos = lambda a, b: float(np.dot(a, b))  # noqa: E731
    impostor = [
        cos(templates[f"synthetic:p{a:04d}"][1], templates[f"synthetic:p{b:04d}"][0])
        for a in range(0, 600, 3)
        for b in range(1, 600, 7)
        if a != b
    ]
    threshold = float(np.quantile(impostor, 0.99))
    sizes = [2, 4, 8, 16, 32, 64, 128, 256]
    rows = identification.run_experiment(templates, cos, sizes=sizes, threshold=threshold, seed=1)
    result = {
        "synthetic": True,
        "banner": SYNTHETIC_BANNER + ": random unit vectors, 1:N lab experiment",
        "threshold_far_1pct": threshold,
        "rows": rows,
        "provenance": provenance(),
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(
        json.dumps(result, indent=2, default=float), encoding="utf-8", newline="\n"
    )
    fig, ax = plt.subplots(figsize=(5, 3.5))
    ax.plot(sizes, [r["false_identification_rate"] for r in rows], "o-", label="FPIR (measured)")
    ax.plot(sizes, [r["expected_fpir_from_far"] for r in rows], "--", label="1-(1-FAR)^N")
    ax.plot(sizes, [r["rank1_identification_rate"] for r in rows], "s-", label="rank-1 rate")
    ax.set_xscale("log", base=2)
    ax.set_xlabel("gallery size N")
    ax.set_title(SYNTHETIC_BANNER, fontsize=7)
    ax.legend(fontsize=7)
    fig.tight_layout()
    fig.savefig(out / "fpir_vs_gallery.png", dpi=110)
    plt.close(fig)
    return 0


def run_real(face_dir: Path, finger_dir: Path, out: Path) -> int:
    if not (face_dir.is_dir() and finger_dir.is_dir()):
        print("Datasets not found. See evaluation/DATASETS.md for what to download and how:")
        print(f"  face (LFW layout):        {face_dir}")
        print(f"  fingerprint (FVC layout): {finger_dir}")
        return 2
    from app.biometric.face import InsightFaceBackend
    from app.biometric.fingerprint import FingerprintExtractor, match_minutiae
    from app.decision.service import cosine  # noqa: F401  (documented comparison: cosine)
    from evaluation import datasets

    model_dir = os.environ.get("PHARMATRUST_FACE_MODEL_DIR")
    if not model_dir:
        print("Set PHARMATRUST_FACE_MODEL_DIR (python scripts/download_models.py).")
        return 2
    faces, face_stats = datasets.extract_face_templates(
        datasets.index_lfw(face_dir), InsightFaceBackend(Path(model_dir))
    )
    fingers, fp_stats = datasets.extract_finger_templates(
        datasets.index_fvc(finger_dir), FingerprintExtractor()
    )
    subjects = protocol.chimeric_pairs(list(faces), list(fingers))
    dev, test = protocol.split_identities(range(len(subjects)), 0.5)
    pick = lambda ids: [subjects[i] for i in ids]  # noqa: E731
    face_cmp = lambda a, b: float(np.dot(a, b))  # noqa: E731
    g_dev, i_dev = protocol.build_trials(
        pick(dev), faces, fingers, face_cmp, match_minutiae, max_impostor=50_000, seed=1
    )
    weights = protocol.fit_fusion(g_dev, i_dev)
    cal, pol = protocol.write_calibration(
        out,
        face_impostor=i_dev[:, 0],
        fp_impostor=i_dev[:, 1],
        weights=weights,
        genuine=g_dev,
        impostor=i_dev,
        version="evaluation-run",
    )
    g_test, i_test = protocol.build_trials(
        pick(test), faces, fingers, face_cmp, match_minutiae, max_impostor=100_000, seed=2
    )
    face_acq, fp_acq = acquisition(face_stats), acquisition(fp_stats)
    params = ((i_dev[:, 0].mean(), i_dev[:, 0].std()), (i_dev[:, 1].mean(), i_dev[:, 1].std()))
    fg, fi = protocol.fused(g_test, *params, weights), protocol.fused(i_test, *params, weights)
    result = {
        "synthetic": False,
        "face_stats": face_stats,
        "fingerprint_stats": fp_stats,
        "identities": {"dev": len(dev), "test": len(test)},
        "fusion_weights": list(weights),
        "face": _summary(g_test[:, 0], i_test[:, 0], face_acq),
        "fingerprint": _summary(g_test[:, 1], i_test[:, 1], fp_acq),
        "fusion": _summary(fg, fi, combined_acquisition(face_acq, fp_acq)),
        "limits": "chimeric subjects assume independence of face and fingerprint",
        "calibration_files": [str(cal), str(pol)],
    }
    _write(
        out,
        result,
        {
            "face": (g_test[:, 0], i_test[:, 0]),
            "fingerprint": (g_test[:, 1], i_test[:, 1]),
            "fusion": (fg, fi),
        },
        "real run (chimeric fusion)",
    )
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="mode", required=True)
    for name in ("synthetic-scores", "synthetic-ridges", "lab-synthetic", "real"):
        p = sub.add_parser(name)
        p.add_argument("--out", type=Path, required=True)
        if name == "real":
            p.add_argument("--face-dir", type=Path, required=True)
            p.add_argument("--finger-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    _COMMAND[:] = list(argv if argv is not None else sys.argv[1:])
    # 6.1: synthetic and real results never share a folder
    in_real_folder = "real" in Path(args.out).resolve().parts
    if args.mode == "real" and not in_real_folder:
        print("Real results go to a folder named 'real' (e.g. evaluation/results/real).")
        return 2
    if args.mode != "real" and in_real_folder:
        print("Synthetic results never go to a folder named 'real'.")
        return 2
    if args.mode == "synthetic-scores":
        return run_synthetic_scores(args.out)
    if args.mode == "synthetic-ridges":
        return run_synthetic_ridges(args.out)
    if args.mode == "lab-synthetic":
        return run_lab_synthetic(args.out)
    return run_real(args.face_dir, args.finger_dir, args.out)


if __name__ == "__main__":
    sys.exit(main())
