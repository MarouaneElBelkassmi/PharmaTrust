"""Dataset registry (licences and access) and loaders for the public datasets' layouts.

Nothing is downloaded by this project. Check each dataset's CURRENT terms before use: the
entries below summarise what was found when this file was written.
"""

import re
from dataclasses import dataclass
from pathlib import Path

import cv2
import numpy as np

from app.biometric.face_checks import face_quality
from app.biometric.fingerprint import MIN_MINUTIAE, fingerprint_quality
from app.portable import read_image


@dataclass(frozen=True)
class DatasetInfo:
    name: str
    modality: str
    use: str
    access: str
    licence: str
    url: str
    has_genuine_pairs: bool
    notes: str = ""


REGISTRY = {
    "lfw": DatasetInfo(
        "Labeled Faces in the Wild",
        "face",
        "verification, EER, chimeric fusion",
        "free download",
        "no formal licence; for research on unconstrained face recognition (check terms)",
        "https://vis-www.cs.umass.edu/lfw/",
        True,
        "layout: <root>/<Person_Name>/<Person_Name_0001.jpg>",
    ),
    "celeba-spoof": DatasetInfo(
        "CelebA-Spoof",
        "face",
        "presentation attack detection (APCER/BPCER)",
        "request through the authors' repository",
        "research use; verify the current agreement",
        "https://github.com/ZhangYuanhan-AI/CelebA-Spoof",
        True,
    ),
    "rfw": DatasetInfo(
        "Racial Faces in the Wild",
        "face",
        "bias by ethnicity",
        "request form",
        "research use only; verify the current agreement",
        "http://whdeng.cn/RFW/index.html",
        True,
    ),
    "fvc": DatasetInfo(
        "FVC2002 / FVC2004",
        "fingerprint",
        "verification, EER; FVC2004 includes dry and wet fingers",
        "set B (10 fingers x 8 impressions) free; set A (100 fingers) is sold with a book",
        "BioLab terms; research",
        "https://biolab.csr.unibo.it/databasesoftware.asp",
        True,
        "layout: <root>/<finger>_<impression>.tif",
    ),
    "neurotechnology": DatasetInfo(
        "Neurotechnology fingerprint samples",
        "fingerprint",
        "verification (small)",
        "free download of two sample sets (51 and 65 fingers x 8 impressions)",
        "check the page terms",
        "https://www.neurotechnology.com/free-fingerprint-verification-sdk.html#samples",
        True,
    ),
    "nist-sd302": DatasetInfo(
        "NIST Special Database 302",
        "fingerprint",
        "verification at larger scale",
        "free on request, under confidentiality rules",
        "NIST data use terms",
        "https://www.nist.gov/itl/iad/image-group/nist-special-database-302",
        True,
    ),
    "socofing": DatasetInfo(
        "SOCOFing (Sokoto Coventry Fingerprint)",
        "fingerprint",
        "robustness to alteration, subgroup (gender)",
        "free (Kaggle)",
        "non-commercial, not-for-profit research",
        "https://arxiv.org/abs/1807.10609",
        False,
        "ONE impression per finger at about 96x103 px: no genuine pairs, so NO FRR/EER from it",
    ),
    "livdet": DatasetInfo(
        "LivDet",
        "fingerprint",
        "fingerprint presentation attack detection",
        "licence agreement required",
        "sign the agreement that states the proper usage of the data",
        "https://livdet.diee.unica.it/",
        True,
    ),
}


def index_lfw(root: Path, min_images: int = 2) -> dict[str, list[Path]]:
    index = {}
    for folder in sorted(Path(root).iterdir()):
        if folder.is_dir():
            images = sorted(p for p in folder.iterdir() if p.suffix.lower() == ".jpg")
            if len(images) >= min_images:
                index[folder.name] = images
    return index


_FVC = re.compile(r"^(\d+)_(\d+)\.(tif|bmp|png)$", re.IGNORECASE)


def index_fvc(root: Path) -> dict[str, list[Path]]:
    found: dict[str, list[tuple[int, Path]]] = {}
    for path in Path(root).iterdir():
        match = _FVC.match(path.name)
        if match:
            found.setdefault(match.group(1), []).append((int(match.group(2)), path))
    return {k: [p for _, p in sorted(v)] for k, v in sorted(found.items())}


def _new_stats() -> dict:
    return {"attempted": 0, "failed_to_acquire": 0, "identities": 0, "failed_to_enrol": 0}


def _enrol(templates: dict, stats: dict, key: str, extracted: list) -> None:
    """The first capture of an identity is its enrolment: if it fails, there is no reference.

    Such an identity counts as a failure to enrol (FTE) and gives no genuine trial: the later
    captures of someone who was never enrolled cannot be verified.
    """
    stats["identities"] += 1
    if not extracted or extracted[0] is None:
        stats["failed_to_enrol"] += 1
        return
    usable = [t for t in extracted if t is not None]
    templates[key] = usable


def extract_face_templates(index, backend):
    """Embeddings per person. Captures refused by the quality check count as failures to acquire."""
    templates, stats = {}, _new_stats()
    for person, paths in index.items():
        extracted = []
        for path in paths:
            stats["attempted"] += 1
            image = read_image(path)
            detections = backend.detect(image) if image is not None else []
            if image is None or not face_quality(image, detections).ok:
                stats["failed_to_acquire"] += 1
                extracted.append(None)
                continue
            face = max(detections, key=lambda d: (d.box[2] - d.box[0]) * (d.box[3] - d.box[1]))
            extracted.append(np.asarray(backend.embed(image, face)))
        _enrol(templates, stats, person, extracted)
    return templates, stats


def extract_finger_templates(index, extractor):
    """Minutiae per finger. A capture with too few minutiae to compare is a failure to acquire."""
    templates, stats = {}, _new_stats()
    for finger, paths in index.items():
        extracted = []
        for path in paths:
            stats["attempted"] += 1
            image = read_image(path, cv2.IMREAD_GRAYSCALE)
            minutiae = (
                extractor.extract(image)
                if image is not None and fingerprint_quality(image).ok
                else []
            )
            if len(minutiae) < MIN_MINUTIAE:
                stats["failed_to_acquire"] += 1
                extracted.append(None)
                continue
            extracted.append(minutiae)
        _enrol(templates, stats, finger, extracted)
    return templates, stats
