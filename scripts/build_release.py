"""Build projet_final_GroupeNUM_v1.0.0.zip: code, README, report material, evaluation results.

    python scripts/build_release.py --group 7 [--out dist]

Excluded: git history, caches, model weights, datasets, secrets, keys, certificates, local
databases. Before zipping, every included file is scanned for private key material and the build
refuses to continue if any is found.
"""

import argparse
import re
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION = "1.0.0"
EXCLUDED_DIRS = {
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    ".pytest_cache",
    ".ruff_cache",
    ".superpowers",
    "models",
    "secrets",
    "datasets",
    "data",
    "dist",
    "node_modules",
    "out",
    "raw",
}
EXCLUDED_SUFFIXES = {
    ".pem",
    ".key",
    ".crt",
    ".crl",
    ".p12",
    ".pfx",
    ".onnx",
    ".db",
    ".sqlite",
    ".pyc",  # noqa: E501
    ".bmp",
    ".tif",
    ".tiff",
    ".wav",
}
EXCLUDED_NAMES = {".env", "lab.db"}
PRIVATE_KEY = re.compile(rb"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")


class ReleaseError(Exception):
    pass


def included_files(root: Path):
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if not path.is_file() or set(relative.parts) & EXCLUDED_DIRS:
            continue
        if path.suffix.lower() in EXCLUDED_SUFFIXES or path.name in EXCLUDED_NAMES:
            continue
        yield path, relative


def build(root: Path, out_dir: Path, group: str) -> Path:
    files = list(included_files(root))
    for path, relative in files:
        if PRIVATE_KEY.search(path.read_bytes()[:200_000]):
            raise ReleaseError(f"private key material found in {relative}")
    out_dir.mkdir(parents=True, exist_ok=True)
    archive = out_dir / f"projet_final_Groupe{group}_v{VERSION}.zip"
    top = f"projet_final_Groupe{group}_v{VERSION}"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, relative in files:
            zf.write(path, f"{top}/{relative.as_posix()}")
    return archive


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--group", default="NUM")
    parser.add_argument("--out", default="dist", type=Path)
    args = parser.parse_args()
    print(f"Wrote {build(ROOT, args.out, args.group)}")


if __name__ == "__main__":
    main()
