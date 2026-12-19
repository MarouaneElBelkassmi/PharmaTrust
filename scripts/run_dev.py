"""Local development server, same on Linux, macOS and Windows (after: python scripts/seed_demo.py).

    python scripts/run_dev.py [--host 127.0.0.1] [--port 8000] [--no-reload]

Uses persistent files under ./data, ./pki/out/online and ./secrets unless the matching
PHARMATRUST_* variables are already set. Run it from the project root.
"""

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODULE_DATABASES = ("IDENTITY", "TEMPLATE", "AUDIT", "MES", "PKI", "VAULT", "STATE")
FACE_MODEL_DIR = "models/buffalo_sc"


def dev_environment(environ: dict[str, str]) -> dict[str, str]:
    """The PHARMATRUST_* defaults of the dev server; values already set are kept."""
    defaults = {
        "PHARMATRUST_PKI_DIR": "pki/out/online",
        "PHARMATRUST_VAULT_MASTER_KEY_FILE": "secrets/master.key",
        "PHARMATRUST_AUDIT_ANCHOR_PATH": "anchor/audit.anchor",
        "PHARMATRUST_ALLOW_DEMO_ACCOUNTS": "true",  # local demo only (scripts/seed_demo.py)
    }
    for module in MODULE_DATABASES:
        defaults[f"PHARMATRUST_{module}_DB_URL"] = f"sqlite:///data/{module.lower()}.db"
    # The real face model, when scripts/download_models.py has fetched it: without it the server
    # starts with an "unavailable" face backend and every face enrolment / N3 / N4 is refused.
    if (ROOT / FACE_MODEL_DIR / "w600k_mbf.onnx").exists():
        defaults["PHARMATRUST_FACE_MODEL_DIR"] = FACE_MODEL_DIR
    return {**defaults, **environ}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", default=8000, type=int)
    parser.add_argument("--no-reload", action="store_true")
    args = parser.parse_args()
    os.chdir(ROOT)
    sys.path.insert(0, str(ROOT))
    os.environ.update(dev_environment(dict(os.environ)))

    import uvicorn

    uvicorn.run(
        "app.main:create_app",
        factory=True,
        host=args.host,
        port=args.port,
        reload=not args.no_reload,
    )


if __name__ == "__main__":
    main()
