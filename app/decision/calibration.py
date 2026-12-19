"""Calibration (z-score and fusion weights) and versioned thresholds.

The PLACEHOLDER values below let the system run before the evaluation campaign has produced
real ones: they are NOT measured on real data. The evaluation (step 12) writes a calibration
file; load it with PHARMATRUST_CALIBRATION_FILE. Audit events record which version decided.
"""

import json
from dataclasses import dataclass, fields
from pathlib import Path


@dataclass(frozen=True)
class Calibration:
    """Impostor statistics of the development set per modality, fusion weights, z clipping."""

    version: str
    status: str
    face_mean: float
    face_std: float
    fp_mean: float
    fp_std: float
    w_face: float
    w_fp: float
    # Normalised scores are clipped to +/- z_clip so that no single modality can carry the
    # decision alone: both must contribute (design choice, see docs).
    z_clip: float
    # Each modality must ALSO reach this normalised score on its own: a strong face match cannot
    # be completed by a chance fingerprint score. Placeholder value, to be set by the evaluation.
    z_floor: float = 0.0

    @classmethod
    def load(cls, path: Path) -> "Calibration":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(**{f.name: data[f.name] for f in fields(cls) if f.name in data})


@dataclass(frozen=True)
class ThresholdPolicy:
    version: str
    n3: float
    n4: float

    def threshold(self, level: str) -> float:
        return {"N3": self.n3, "N4": self.n4}[level]

    @classmethod
    def load(cls, path: Path) -> "ThresholdPolicy":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(**{f.name: data[f.name] for f in fields(cls) if f.name in data})


PLACEHOLDER_CALIBRATION = Calibration(
    version="placeholder-v0",
    status="placeholder-uncalibrated",
    face_mean=0.02,
    face_std=0.10,
    fp_mean=0.03,
    fp_std=0.03,
    w_face=1.0,
    w_fp=1.0,
    z_clip=6.0,
    z_floor=3.0,
)
PLACEHOLDER_POLICY = ThresholdPolicy(version="placeholder-v0", n3=8.0, n4=9.5)
