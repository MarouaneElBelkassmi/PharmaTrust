"""Release archive: required content, nothing secret, and a guard against leaked keys."""

import importlib.util
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location(
    "build_release", ROOT / "scripts" / "build_release.py"
)  # noqa: E501
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


def _names(archive: Path) -> list[str]:
    with zipfile.ZipFile(archive) as zf:
        return zf.namelist()


def test_the_release_archive_has_the_required_content_and_no_secret(tmp_path):
    archive = release.build(ROOT, tmp_path, "7")
    assert archive.name == "projet_final_Groupe7_v1.0.0.zip"
    names = _names(archive)
    top = "projet_final_Groupe7_v1.0.0/"
    for required in (
        "README.md",
        "app/main.py",
        "frontend/index.html",
        "docs/compliance_matrix.md",
        "docs/report/01_use_case.md",
        "docs/report/07_limits_and_perspectives.md",
        "docs/security_campaign_results.md",
        "evaluation/DATASETS.md",
        ".env.example",
        "evaluation/results/synthetic_scores/results.json",
        "scripts/demo.py",
        "docs/final_checklist.md",
        "Dockerfile",
        "docker-compose.yml",
        "docs/presentation_outline.md",
    ):
        assert top + required in names, required
    for name in names:
        lowered = name.lower()
        assert not lowered.endswith((".pem", ".key", ".onnx", ".db", ".bmp", ".tif", ".pyc")), name
        assert (
            "/models/" not in lowered and "/secrets/" not in lowered and "/.git/" not in lowered
        ), name  # noqa: E501
        assert not lowered.endswith("/.env"), name


def test_forbidden_files_are_left_out_of_a_project_tree(tmp_path):
    project = tmp_path / "project"
    for rel in (
        "README.md",
        "app/ok.py",
        ".env",
        "secrets/master.key",
        "models/a.onnx",
        "datasets/x.bmp",
        "pki/out/online/intermediate.key",
        "docs/ok.md",
        "x/y/cert.pem",
        "demo/accounts.txt",  # demo passphrases written by seed_demo.py
        "demo/face.png",
        "pharmatrust.egg-info/PKG-INFO",
    ):
        file = project / rel
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text("harmless")
    names = _names(release.build(project, tmp_path / "out", "1"))
    kept = {n.split("/", 1)[1] for n in names}
    assert kept == {"README.md", "app/ok.py", "docs/ok.md"}


def test_the_build_refuses_a_private_key_hidden_in_an_included_file(tmp_path):
    project = tmp_path / "project"
    (project / "app").mkdir(parents=True)
    header = (
        "-----BEGIN " + "PRIVATE KEY-----"
    )  # built at runtime so this file is not itself a leak  # noqa: E501
    (project / "app" / "leak.py").write_text(f'KEY = """{header}\nabc"""\n')
    with pytest.raises(release.ReleaseError, match="private key"):
        release.build(project, tmp_path / "out", "1")
