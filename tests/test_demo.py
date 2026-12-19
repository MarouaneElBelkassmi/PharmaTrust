"""The demo and the seed script must really run (they are shown in the defence)."""

import os
import subprocess
import sys
from pathlib import Path

from app.portable import private_file_problem

ROOT = Path(__file__).resolve().parent.parent


def test_the_demo_runs_every_check(tmp_path):
    run = subprocess.run(  # noqa: S603 - fixed command
        [sys.executable, str(ROOT / "scripts" / "demo.py")],
        capture_output=True,
        text=True,
        timeout=280,
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(ROOT)},
    )
    assert run.returncode == 0, run.stdout[-800:] + run.stderr[-800:]
    assert "ALL DEMO CHECKS PASSED" in run.stdout
    assert run.stdout.count("[OK]") >= 19 and "FAILED" not in run.stdout


def test_the_seed_script_creates_keys_formulas_and_public_images(tmp_path):
    run = subprocess.run(  # noqa: S603 - fixed command
        [sys.executable, str(ROOT / "scripts" / "seed_demo.py"), "--out", "demo"],
        capture_output=True,
        text=True,
        timeout=280,
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(ROOT)},
    )
    assert run.returncode == 0, run.stdout[-600:] + run.stderr[-800:]
    demo = tmp_path / "demo"
    key_file = demo / "sec_admin.key.json"
    assert private_file_problem(key_file) is None and not list(demo.glob("*.key.pem"))
    from app.crypto.keyfile import decrypt_private_key

    accounts = (demo / "accounts.txt").read_text(encoding="utf-8")
    passphrase = accounts.split("key passphrase (all demo accounts): ")[1].split()[0]
    assert decrypt_private_key(key_file.read_text(encoding="utf-8"), passphrase)
    assert private_file_problem(tmp_path / "pki" / "out" / "online" / "intermediate.key") is None
    assert {"face_astronaut_public_domain.png", "finger_synthetic_1.png", "accounts.txt"} <= {
        p.name for p in demo.iterdir()
    }
    assert (tmp_path / "data" / "mes.db").exists() and (
        tmp_path / "secrets" / "master.key"
    ).exists()
    assert "sec_admin" in (demo / "accounts.txt").read_text(encoding="utf-8")
