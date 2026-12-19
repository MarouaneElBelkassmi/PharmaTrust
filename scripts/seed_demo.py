"""Prepare a local demo: keys, formulas, privileged accounts and public-domain / synthetic images.

    python scripts/seed_demo.py [--out demo]

Creates (if missing) the PKI and the vault master key, seeds two fictional formulas, and creates
non-biometric privileged accounts (sec_admin, auditor, enroller, enroll_validator, MES service) with
a key and a certificate each in <out>/. Also writes demo images: a public-domain photo
(scikit-image's astronaut portrait, NASA) and SYNTHETIC ridge patterns for the fingerprint:
no real person's data.
Biometric users are enrolled through the UI with these images or your own public-dataset images.
Run with the server settings in the environment (see .env.example); defaults keep everything
under ./data and ./secrets.
"""

import argparse
import os
import secrets
import sys
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import cv2  # noqa: E402

from app.config import Settings  # noqa: E402
from app.contracts.common import LifecycleState, Role  # noqa: E402
from app.crypto.ecdsa import generate_private_key  # noqa: E402
from app.crypto.keyfile import encrypt_private_key  # noqa: E402
from app.pki.ca import write_hierarchy  # noqa: E402
from app.portable import write_image, write_private_file  # noqa: E402
from app.services import build_services  # noqa: E402
from app.vault.service import generate_master_key_file  # noqa: E402
from evaluation.synthetic import impression, synth_fingerprint  # noqa: E402
from scripts.make_user_keys import main as _unused  # noqa: E402,F401

ACCOUNTS = {
    "sec_admin": [Role.SEC_ADMIN],
    "auditor": [Role.AUDITOR],
    "enroller": [Role.ENROLLER],
    "validator": [Role.ENROLL_VALIDATOR],
    "mes_service": [Role.MES_SERVICE],
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="demo", type=Path)
    out = parser.parse_args().out
    out.mkdir(parents=True, exist_ok=True)
    Path("data").mkdir(exist_ok=True)
    if not Path("pki/out/online/intermediate.key").exists():
        write_hierarchy(Path("pki/out"))
    if not Path("secrets/master.key").exists():
        generate_master_key_file(Path("secrets/master.key"))
    defaults = {
        "PHARMATRUST_PKI_DIR": "pki/out/online",
        "PHARMATRUST_VAULT_MASTER_KEY_FILE": "secrets/master.key",
        "PHARMATRUST_IDENTITY_DB_URL": "sqlite:///data/identity.db",
        "PHARMATRUST_TEMPLATE_DB_URL": "sqlite:///data/templates.db",
        "PHARMATRUST_AUDIT_DB_URL": "sqlite:///data/audit.db",
        "PHARMATRUST_MES_DB_URL": "sqlite:///data/mes.db",
        "PHARMATRUST_PKI_DB_URL": "sqlite:///data/pki.db",
        "PHARMATRUST_VAULT_DB_URL": "sqlite:///data/vault.db",
        "PHARMATRUST_STATE_DB_URL": "sqlite:///data/state.db",
        "PHARMATRUST_ALLOW_DEMO_ACCOUNTS": "true",  # it creates them (a re-seed must start)
        "PHARMATRUST_AUDIT_ANCHOR_PATH": "anchor/audit.anchor",
    }
    for key, value in defaults.items():
        os.environ.setdefault(key, value)
    services = build_services(Settings())
    services.formula.seed_demo()
    from tests.helpers import make_csr_pem  # the CSR builder used by the tests

    # Demo key files are encrypted (A5) with a passphrase drawn at each seed and written only to
    # the git-ignored accounts.txt. Real users choose theirs with scripts/make_user_keys.py.
    passphrase = secrets.token_urlsafe(12)
    lines = []
    for name, roles in ACCOUNTS.items():
        key = generate_private_key()
        record = services.identity.create_subject(
            employee_number=f"DEMO-{name}",
            display_name=f"Demo {name}",
            function="demo account",
            roles=roles,
            authorisation_end=date.today() + timedelta(days=365),
            enroller_id=None,
            pin="493027",
        )
        issued = services.pki.issue_user_certificate(record.subject_id, make_csr_pem(key))
        services.identity.transition(
            record.subject_id, LifecycleState.ACTIVE, actor="bootstrap", reason="demo seed"
        )
        path = out / f"{name}.key.json"
        path.unlink(missing_ok=True)  # a re-seed replaces the demo key
        write_private_file(path, encrypt_private_key(key, passphrase).encode() + b"\n")
        lines.append(f"{name:12} serial {issued.serial}  key {path}")
    from skimage import data

    write_image(
        out / "face_astronaut_public_domain.png",
        cv2.cvtColor(data.astronaut(), cv2.COLOR_RGB2BGR),
    )
    base = synth_fingerprint(1)
    write_image(out / "finger_synthetic_1.png", base)
    write_image(
        out / "finger_synthetic_1_second_capture.png",
        impression(base, rotation_deg=4, shift=(3, -2), noise_std=5, seed=1),
    )
    lines.append(f"key passphrase (all demo accounts): {passphrase}  PIN: 493027")
    (out / "accounts.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(lines))
    print(
        f"\nImages and accounts in {out}/. Start: uvicorn app.main:create_app --factory (see README)."  # noqa: E501
    )
    print(
        "Face model: python scripts/download_models.py "
        "&& export PHARMATRUST_FACE_MODEL_DIR=models/buffalo_sc"
    )


if __name__ == "__main__":
    main()
