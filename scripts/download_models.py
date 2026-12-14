"""Download the face model pack (InsightFace buffalo_sc) and verify its SHA-256.

    python scripts/download_models.py [--out models/buffalo_sc]
    export PHARMATRUST_FACE_MODEL_DIR=models/buffalo_sc

LICENCE: InsightFace pretrained models are for NON-COMMERCIAL research use only. This is an
academic project; a commercial deployment would need a different, licensed model.
The pinned hash was computed from the pack downloaded when this script was written
(trust on first use): if the hash differs, the script refuses to extract.
"""

import argparse
import hashlib
import urllib.request
import zipfile
from pathlib import Path

URL = "https://github.com/deepinsight/insightface/releases/download/v0.7/buffalo_sc.zip"
SHA256 = "57d31b56b6ffa911c8a73cfc1707c73cab76efe7f13b675a05223bf42de47c72"
FILES = ("det_500m.onnx", "w600k_mbf.onnx")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="models/buffalo_sc", type=Path)
    out = parser.parse_args().out
    out.mkdir(parents=True, exist_ok=True)
    archive = out / "buffalo_sc.zip"
    urllib.request.urlretrieve(URL, archive)  # noqa: S310  # nosec B310
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest != SHA256:
        archive.unlink()
        raise SystemExit(f"SHA-256 mismatch: got {digest}")
    with zipfile.ZipFile(archive) as pack:
        for name in FILES:
            pack.extract(name, out)
    archive.unlink()
    print(f"Models in {out}. Set PHARMATRUST_FACE_MODEL_DIR={out}")


if __name__ == "__main__":
    main()
