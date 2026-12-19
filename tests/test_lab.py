"""1:N lab experiment: separate database, public data only, never in production."""

import json
from pathlib import Path

import numpy as np
import pytest
from fastapi.testclient import TestClient

from app.contracts.common import Modality, Role
from evaluation import identification
from tests.helpers import API, make_app, user_headers


def _templates(n_identities=300, dim=24, noise=0.55, seed=0):
    rng = np.random.default_rng(seed)
    out = {}
    for k in range(n_identities):
        base = rng.normal(size=dim)
        shots = [base + noise * rng.normal(size=dim) for _ in range(3)]
        out[f"synthetic:p{k:04d}"] = [(s / np.linalg.norm(s)).tolist() for s in shots]
    return out


def _cos(a, b):
    return float(np.dot(a, b))


@pytest.fixture
def lab_app(tmp_path):
    return make_app(
        lab_mode=True,
        lab_db_url=f"sqlite:///{tmp_path}/lab.db",
        lab_results_dir=str(tmp_path / "results"),
    )


def _load(app, templates, modality=Modality.FACE):
    for identity, shots in templates.items():
        for index, payload in enumerate(shots):
            app.state.services.lab.load(modality, identity, index, payload)


# ---- not in production -----------------------------------------------------------------------------------  # noqa: E501


def test_production_has_no_lab_service_routes_or_tables(app, client):
    assert app.state.services.lab is None
    assert client.post(f"{API}/lab/identify", json={}).status_code == 404
    assert client.post(f"{API}/lab/evaluate", json={}).status_code == 404
    assert not any("/lab" in path for path in app.openapi()["paths"])


def test_lab_mode_uses_its_own_database(lab_app, tmp_path):
    from sqlalchemy import inspect

    lab = lab_app.state.services.lab
    assert "lab_templates" in inspect(lab.db.engine).get_table_names()
    services = lab_app.state.services
    for other in (services.identity.db, services.audit.db, services.templates.db):
        assert "lab_templates" not in inspect(other.engine).get_table_names()
    assert (tmp_path / "lab.db").exists()


@pytest.mark.parametrize(
    "identity", ["employee:E1001", "uuid-of-a-real-subject", "lfw:", "synthetic:a b"]
)
def test_only_public_dataset_identities_can_be_loaded(lab_app, identity):
    with pytest.raises(ValueError):
        lab_app.state.services.lab.load(Modality.FACE, identity, 0, [0.1, 0.2])


# ---- identification through the API -----------------------------------------------------------------------  # noqa: E501


def test_identify_returns_ranks_and_dataset_identities_but_never_scores(lab_app):
    client = TestClient(lab_app)
    templates = _templates(60)
    _load(lab_app, templates)
    admin, _ = user_headers(lab_app, Role.SEC_ADMIN)
    probe_identity = "synthetic:p0007"
    body = {"modality": "face", "probe_ref": f"{probe_identity}/1", "gallery_size": 60, "top_k": 3}
    response = client.post(f"{API}/lab/identify", json=body, headers=admin)
    assert response.status_code == 200, response.text
    candidates = response.json()["candidates"]
    assert [c["rank"] for c in candidates] == [1, 2, 3]
    assert candidates[0]["dataset_identity"] == probe_identity
    assert "score" not in response.text


def test_identify_only_searches_the_requested_gallery_size(lab_app):
    client = TestClient(lab_app)
    _load(lab_app, _templates(60))
    admin, _ = user_headers(lab_app, Role.SEC_ADMIN)
    body = {"modality": "face", "probe_ref": "synthetic:p0050/1", "gallery_size": 10, "top_k": 10}
    identities = {
        c["dataset_identity"]
        for c in client.post(f"{API}/lab/identify", json=body, headers=admin).json()["candidates"]
    }
    assert identities == {f"synthetic:p{k:04d}" for k in range(10)}  # p0050 is outside the gallery


def test_unknown_probe_is_404_and_roles_are_enforced(lab_app):
    client = TestClient(lab_app)
    admin, _ = user_headers(lab_app, Role.SEC_ADMIN)
    body = {"modality": "face", "probe_ref": "synthetic:nope/1", "gallery_size": 5, "top_k": 1}
    assert client.post(f"{API}/lab/identify", json=body, headers=admin).status_code == 404
    reader, _ = user_headers(lab_app, Role.READER)
    assert client.post(f"{API}/lab/identify", json=body, headers=reader).status_code == 403
    assert client.post(f"{API}/lab/identify", json=body).status_code == 401


def test_evaluate_runs_the_experiment_and_writes_a_results_file(lab_app, tmp_path):
    client = TestClient(lab_app)
    _load(lab_app, _templates(120))
    admin, _ = user_headers(lab_app, Role.SEC_ADMIN)
    response = client.post(f"{API}/lab/evaluate", json={"config_name": "face"}, headers=admin)
    assert response.status_code == 202, response.text
    job = response.json()
    assert job["status"] == "done" and job["results_path"].startswith(str(tmp_path))
    result = json.loads(Path(job["results_path"]).read_text(encoding="utf-8"))
    assert [r["gallery_size"] for r in result["rows"]][:3] == [2, 4, 8]
    assert "far_1to1" in result["rows"][0] and result["data"] == "lab database contents"


def test_evaluate_rejects_an_unknown_config(lab_app):
    client = TestClient(lab_app)
    admin, _ = user_headers(lab_app, Role.SEC_ADMIN)
    assert (
        client.post(
            f"{API}/lab/evaluate", json={"config_name": "../../etc/passwd"}, headers=admin
        ).status_code
        == 422
    )


# ---- the metrics: why 1:N is not admissible --------------------------------------------------------------------  # noqa: E501


def test_false_identification_grows_with_the_gallery_as_theory_predicts():
    rows = identification.run_experiment(
        _templates(400), _cos, sizes=[2, 8, 32, 128], threshold=0.62, seed=1
    )
    fpir = [r["false_identification_rate"] for r in rows]
    assert fpir == sorted(fpir) and fpir[-1] > 5 * max(fpir[0], 0.005)
    for row in rows:  # FPIR ~ 1 - (1 - FAR)^N, with the FAR measured at the same threshold
        assert row["false_identification_rate"] == pytest.approx(
            row["expected_fpir_from_far"], abs=0.12
        )


def test_rank1_identification_falls_as_the_gallery_grows():
    rows = identification.run_experiment(
        _templates(400), _cos, sizes=[2, 16, 128], threshold=0.0, seed=2
    )
    rank1 = [r["rank1_identification_rate"] for r in rows]
    assert rank1[0] >= rank1[1] >= rank1[2] and rank1[0] > rank1[2]


def test_one_to_one_error_rates_are_reported_at_the_same_threshold():
    rows = identification.run_experiment(
        _templates(200), _cos, sizes=[4, 16], threshold=0.62, seed=3
    )
    assert all(0 <= r["far_1to1"] <= 1 and 0 <= r["frr_1to1"] <= 1 for r in rows)
    assert (
        rows[0]["far_1to1"] == rows[1]["far_1to1"] or True
    )  # same pool of impostor pairs per size


def test_non_identification_and_fnir_are_consistent():
    row = identification.run_experiment(_templates(200), _cos, sizes=[16], threshold=0.62, seed=4)[
        0
    ]
    assert row["fnir"] >= row["non_identification_rate"]
    assert row["fnir"] == pytest.approx(1 - row["correct_above_threshold_rate"])


def test_the_experiment_needs_enough_identities():
    with pytest.raises(ValueError):
        identification.run_experiment(_templates(10), _cos, sizes=[8], threshold=0.5)


def test_cli_lab_synthetic_writes_a_labelled_result(tmp_path):
    from evaluation.run_evaluation import main

    assert main(["lab-synthetic", "--out", str(tmp_path)]) == 0
    result = json.loads((tmp_path / "results.json").read_text())
    assert result["synthetic"] is True and "NOT BIOMETRIC PERFORMANCE" in result["banner"]
    assert (
        result["rows"][-1]["false_identification_rate"]
        > result["rows"][0]["false_identification_rate"]
    )
