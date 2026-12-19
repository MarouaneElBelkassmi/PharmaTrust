"""Evaluation pipeline: metrics checked against known analytic values, protocol, loaders, CLI.

These tests validate the MACHINERY. Numbers computed on synthetic scores say nothing about the
biometric performance of the system: that needs the real datasets (evaluation/DATASETS.md).
"""

import json

import numpy as np
import pytest
from scipy.stats import norm

from app.decision.calibration import Calibration, ThresholdPolicy
from evaluation import datasets, metrics, protocol
from evaluation.run_evaluation import main as run_cli


def _gaussians(d_prime=3.0, n=200_000, seed=0):
    rng = np.random.default_rng(seed)
    return rng.normal(d_prime, 1, n), rng.normal(0, 1, n)


# ---- metrics against analytic values ---------------------------------------------------------------  # noqa: E501


def test_eer_matches_the_analytic_value_for_two_gaussians():
    genuine, impostor = _gaussians(3.0)
    eer, _ = metrics.eer(genuine, impostor)
    assert eer == pytest.approx(norm.cdf(-1.5), abs=0.004)  # 0.0668


def test_far_and_frr_follow_the_gaussian_formulas_at_a_threshold():
    genuine, impostor = _gaussians(3.0)
    far, frr = metrics.far_frr_at(genuine, impostor, 2.0)
    assert far == pytest.approx(1 - norm.cdf(2.0), abs=0.002)
    assert frr == pytest.approx(norm.cdf(2.0 - 3.0), abs=0.004)


def test_operating_point_at_a_target_far():
    genuine, impostor = _gaussians(3.0)
    point = metrics.operating_point(genuine, impostor, 0.01)
    assert point.far <= 0.0101 and point.far == pytest.approx(0.01, abs=0.002)
    assert point.frr == pytest.approx(norm.cdf(norm.ppf(0.99) - 3.0), abs=0.01)
    assert point.measurable and point.far_ci[0] <= point.far <= point.far_ci[1]


def test_clopper_pearson_known_values():
    low, high = metrics.clopper_pearson(5, 100)
    assert (low, high) == pytest.approx((0.0164, 0.1128), abs=0.0005)
    low, high = metrics.clopper_pearson(0, 3000)
    assert low == 0.0 and 0.0010 < high < 0.0013  # the rule of three: about 3 / n


def test_rule_of_three_requires_enough_impostor_comparisons():
    assert metrics.required_impostor_comparisons(0.0001) == 30_000
    assert metrics.required_impostor_comparisons(0.01) == 300


def test_a_far_target_with_too_few_impostors_is_flagged_unmeasurable():
    genuine, impostor = _gaussians(3.0, n=2000)
    assert not metrics.operating_point(genuine, impostor, 0.0001).measurable
    assert metrics.operating_point(genuine, impostor, 0.01).measurable


def test_apcer_and_bpcer():
    attacks_accepted = np.array([True, False, False, False])
    bona_fide_rejected = np.array([True, True, False, False, False])
    assert metrics.apcer_bpcer(attacks_accepted, bona_fide_rejected) == (0.25, 0.4)


def test_det_points_are_monotone():
    genuine, impostor = _gaussians(2.0, n=5000)
    far, frr = metrics.det_points(genuine, impostor, 50)
    assert np.all(np.diff(far) <= 1e-12) and np.all(np.diff(frr) >= -1e-12)


# ---- protocol ----------------------------------------------------------------------------------------------------  # noqa: E501


def test_split_has_no_identity_in_both_sets_and_is_reproducible():
    ids = [f"p{i}" for i in range(50)]
    dev, test = protocol.split_identities(ids, 0.4, seed=3)
    assert not set(dev) & set(test) and set(dev) | set(test) == set(ids) and len(dev) == 20
    assert protocol.split_identities(ids, 0.4, seed=3) == (dev, test)
    assert protocol.split_identities(ids, 0.4, seed=4) != (dev, test)


def test_chimeric_subjects_never_reuse_an_identity():
    pairs = protocol.chimeric_pairs(
        [f"f{i}" for i in range(10)], [f"p{i}" for i in range(8)], seed=1
    )
    assert len(pairs) == 8
    assert len({f for f, _ in pairs}) == 8 and len({p for _, p in pairs}) == 8


def test_zscore_normalisation_centres_the_development_impostors():
    impostor = np.random.default_rng(0).normal(0.3, 0.2, 10_000)
    mean, std = protocol.zscore_params(impostor)
    z = (impostor - mean) / std
    assert abs(z.mean()) < 1e-9 and z.std() == pytest.approx(1.0, abs=1e-9)


def _synthetic_trials(seed=0, n=4000):
    rng = np.random.default_rng(seed)
    g = np.column_stack([rng.normal(2, 1, n), rng.normal(2, 1, n)])
    i = np.column_stack([rng.normal(0, 1, n), rng.normal(0, 1, n)])
    return g, i


def test_logistic_regression_fusion_beats_each_modality_alone():
    g, i = _synthetic_trials()
    w_face, w_fp = protocol.fit_fusion(g, i)
    assert w_face > 0 and w_fp > 0
    fused_eer, _ = metrics.eer(g @ [w_face, w_fp], i @ [w_face, w_fp])
    single = [metrics.eer(g[:, k], i[:, k])[0] for k in (0, 1)]
    assert fused_eer < min(single)


def test_trials_are_built_from_templates_without_mixing_identities():
    rng = np.random.default_rng(0)
    faces = {f"f{k}": [rng.normal(size=8) + k * 5 for _ in range(3)] for k in range(6)}
    fingers = {f"p{k}": [rng.normal(size=8) + k * 5 for _ in range(3)] for k in range(6)}
    subjects = [(f"f{k}", f"p{k}") for k in range(6)]
    g, i = protocol.build_trials(
        subjects,
        faces,
        fingers,
        lambda a, b: -float(np.linalg.norm(a - b)),
        lambda a, b: -float(np.linalg.norm(a - b)),
        max_impostor=200,
        seed=0,
    )
    assert g.shape[1] == 2 and i.shape[1] == 2 and len(i) == 200
    assert len(g) == 6 * 3  # 3 impressions per identity -> 3 ordered genuine pairs each
    assert g.mean() > i.mean()


# ---- calibration files -------------------------------------------------------------------------------------------  # noqa: E501


def test_calibration_and_threshold_files_load_in_the_decision_module(tmp_path):
    g, i = _synthetic_trials()
    cal_path, pol_path = protocol.write_calibration(
        tmp_path,
        face_impostor=i[:, 0],
        fp_impostor=i[:, 1],
        weights=(1.2, 0.8),
        genuine=g,
        impostor=i,
        version="eval-test",
    )
    cal, pol = Calibration.load(cal_path), ThresholdPolicy.load(pol_path)
    assert cal.status == "calibrated-from-evaluation" and cal.version == "eval-test"
    assert (cal.w_face, cal.w_fp) == (1.2, 0.8) and pol.n4 >= pol.n3


# ---- datasets ---------------------------------------------------------------------------------------------------------  # noqa: E501


def test_the_registry_documents_licence_and_access_for_every_dataset():
    for key in (
        "lfw",
        "celeba-spoof",
        "rfw",
        "fvc",
        "socofing",
        "livdet",
        "nist-sd302",
        "neurotechnology",
    ):
        info = datasets.REGISTRY[key]
        assert info.licence and info.access and info.url.startswith("http")


def test_socofing_is_flagged_as_unusable_for_verification():
    assert datasets.REGISTRY["socofing"].has_genuine_pairs is False
    assert datasets.REGISTRY["fvc"].has_genuine_pairs is True


def test_lfw_layout_is_indexed_by_person(tmp_path):
    for person, count in (("Ada_Lovelace", 3), ("Alan_Turing", 2), ("Solo_Person", 1)):
        folder = tmp_path / person
        folder.mkdir()
        for n in range(1, count + 1):
            (folder / f"{person}_{n:04d}.jpg").write_bytes(b"x")
    index = datasets.index_lfw(tmp_path, min_images=2)
    assert set(index) == {"Ada_Lovelace", "Alan_Turing"} and len(index["Ada_Lovelace"]) == 3


def test_fvc_layout_is_indexed_by_finger(tmp_path):
    for finger in (101, 102):
        for impression in (1, 2, 3):
            (tmp_path / f"{finger}_{impression}.tif").write_bytes(b"x")
    index = datasets.index_fvc(tmp_path)
    assert set(index) == {"101", "102"} and len(index["101"]) == 3


def test_templates_are_extracted_with_failures_to_acquire_counted(tmp_path):
    import cv2

    from tests.fakes import FakeFaceBackend, make_face_image

    index = {"a": [], "b": []}
    for person, identity in (("a", 5), ("b", 6)):
        for n, kwargs in enumerate(({}, {}, {"blur": 4})):
            path = tmp_path / f"{person}{n}.png"
            cv2.imwrite(str(path), make_face_image(identity, **kwargs))
            index[person].append(path)
    templates, stats = datasets.extract_face_templates(index, FakeFaceBackend())
    assert [len(v) for v in templates.values()] == [2, 2]
    assert stats["attempted"] == 6 and stats["failed_to_acquire"] == 2


# ---- command line -------------------------------------------------------------------------------------------------------  # noqa: E501


def test_synthetic_scores_run_writes_results_with_a_loud_banner(tmp_path):
    assert run_cli(["synthetic-scores", "--out", str(tmp_path)]) == 0
    result = json.loads((tmp_path / "results.json").read_text())
    assert result["synthetic"] is True and "NOT BIOMETRIC PERFORMANCE" in result["banner"]
    assert (tmp_path / "det.png").stat().st_size > 1000
    assert result["fusion"]["eer"] < min(result["face"]["eer"], result["fingerprint"]["eer"])


def test_real_run_without_datasets_explains_what_to_download(tmp_path, capsys):
    code = run_cli(
        [
            "real",
            "--face-dir",
            str(tmp_path / "nope"),
            "--finger-dir",
            str(tmp_path / "nope2"),
            "--out",
            str(tmp_path / "real"),
        ]
    )
    assert code == 2
    assert "DATASETS.md" in capsys.readouterr().out


# ---- improvements 6.1: provenance on every result, synthetic and real kept apart --------------


def test_every_result_records_its_tools_parameters_and_banner(tmp_path):
    import json

    out = tmp_path / "synthetic_scores"
    assert run_cli(["synthetic-scores", "--out", str(out)]) == 0
    result = json.loads((out / "results.json").read_text(encoding="utf-8"))
    provenance = result["provenance"]
    assert provenance["command"][:1] == ["synthetic-scores"]
    for tool in ("python", "numpy", "scipy", "matplotlib", "pharmatrust"):
        assert provenance["versions"][tool], tool
    assert provenance["generated_at"].endswith("Z") and provenance["platform"]
    assert result["synthetic"] is True and "NOT BIOMETRIC PERFORMANCE" in result["banner"]


def test_synthetic_results_cannot_be_written_into_a_real_results_folder(tmp_path):
    assert run_cli(["synthetic-scores", "--out", str(tmp_path / "real" / "scores")]) == 2
    assert not (tmp_path / "real").exists()


def test_real_results_must_go_to_a_real_results_folder(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PHARMATRUST_FACE_MODEL_DIR", str(tmp_path))
    face, finger = tmp_path / "lfw", tmp_path / "fvc"
    face.mkdir()
    finger.mkdir()
    code = run_cli(
        ["real", "--face-dir", str(face), "--finger-dir", str(finger), "--out", str(tmp_path / "x")]
    )
    assert code == 2 and "folder named 'real'" in capsys.readouterr().out


# ---- ISO/IEC 19795-1: FMR, FNMR, FTA, FTE and the FAR/FRR built from them ------------------------


def test_fmr_and_fnmr_are_the_comparison_level_rates():
    genuine, impostor = [0.9, 0.8, 0.4, 0.2], [0.1, 0.3, 0.6, 0.7, 0.05]
    fmr, fnmr = metrics.fmr_fnmr_at(genuine, impostor, 0.5)
    assert fmr == pytest.approx(2 / 5) and fnmr == pytest.approx(2 / 4)


def test_failure_rates_are_failures_over_attempts():
    assert metrics.failure_rate(3, 60) == pytest.approx(0.05)
    assert metrics.failure_rate(0, 10) == 0.0
    for failed, attempted in ((1, 0), (-1, 5), (6, 5)):
        with pytest.raises(ValueError):
            metrics.failure_rate(failed, attempted)


def test_far_and_frr_include_the_failures_to_acquire():
    far, frr = metrics.system_far_frr(fmr=0.01, fnmr=0.05, fta=0.1)
    assert far == pytest.approx(0.009)  # an unacquired capture never lets an impostor in
    assert frr == pytest.approx(0.1 + 0.05 * 0.9)  # and always turns a genuine user away
    assert metrics.system_far_frr(0.01, 0.05, 0.0) == pytest.approx((0.01, 0.05))
    with pytest.raises(ValueError):
        metrics.system_far_frr(0.01, 0.05, 1.5)


def test_a_person_whose_enrolment_capture_fails_counts_as_a_failure_to_enrol(tmp_path):
    import cv2

    from tests.fakes import FakeFaceBackend, make_face_image

    index = {}
    for person, identity, first in (("ok", 5, {}), ("ko", 6, {"blur": 4})):
        index[person] = []
        for n, kwargs in enumerate((first, {}, {})):
            path = tmp_path / f"{person}{n}.png"
            cv2.imwrite(str(path), make_face_image(identity, **kwargs))
            index[person].append(path)
    templates, stats = datasets.extract_face_templates(index, FakeFaceBackend())
    assert list(templates) == ["ok"]  # never enrolled: no reference, no genuine trial
    assert stats["identities"] == 2 and stats["failed_to_enrol"] == 1
    assert stats["attempted"] == 6 and stats["failed_to_acquire"] == 1


def test_a_fingerprint_capture_without_enough_minutiae_is_a_failure_to_acquire(tmp_path):
    import cv2

    from app.biometric.fingerprint import FingerprintExtractor
    from evaluation.synthetic import synth_fingerprint

    blank = np.full((300, 300), 255, np.uint8)
    paths = []
    for n, image in enumerate((synth_fingerprint(1), synth_fingerprint(1), blank)):
        paths.append(tmp_path / f"f{n}.png")
        cv2.imwrite(str(paths[-1]), image)
    templates, stats = datasets.extract_finger_templates({"f1": paths}, FingerprintExtractor())
    assert stats["attempted"] == 3 and stats["failed_to_acquire"] == 1
    assert stats["failed_to_enrol"] == 0 and len(templates["f1"]) == 2


def test_every_operating_point_reports_fmr_fnmr_far_and_frr(tmp_path):
    out = tmp_path / "synthetic_ridges"
    assert run_cli(["synthetic-ridges", "--out", str(out)]) == 0
    result = json.loads((out / "results.json").read_text(encoding="utf-8"))
    summary = result["fingerprint"]
    acq = summary["acquisition"]
    assert {"fta", "fte", "attempted", "failed_to_acquire", "failed_to_enrol"} <= set(acq)
    for point in summary["operating_points"]:
        far, frr = metrics.system_far_frr(point["fmr"], point["fnmr"], acq["fta"])
        assert point["far"] == pytest.approx(far) and point["frr"] == pytest.approx(frr)
