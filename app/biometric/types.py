from dataclasses import dataclass, field

import numpy as np

from app.contracts.biometric import TemplateRecord
from app.contracts.common import Modality


@dataclass(frozen=True)
class Minutia:
    x: float
    y: float
    theta: float  # ridge direction in radians, modulo pi
    kind: str  # "e" ending, "b" bifurcation


@dataclass(frozen=True)
class FaceDetection:
    box: tuple[float, float, float, float]  # x0, y0, x1, y1
    score: float
    kps: np.ndarray  # 5 x 2: left eye, right eye, nose, left mouth, right mouth (image coords)


@dataclass(frozen=True)
class QualityReport:
    ok: bool
    score: float  # heuristic 0..1, not a calibrated measure
    reasons: list[str] = field(default_factory=list)
    metrics: dict = field(default_factory=dict)


@dataclass(frozen=True)
class PadResult:
    ok: bool
    reasons: list[str] = field(default_factory=list)
    metrics: dict = field(default_factory=dict)


@dataclass
class ExtractionResult:
    modality: Modality
    quality: float
    pad_ok: bool
    reasons: list[str]
    template: TemplateRecord | None
