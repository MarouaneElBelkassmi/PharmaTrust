"""Decision module: 1:1 comparison, z-score normalisation, fusion, versioned thresholds.

Only `accepted` / `refused` leaves this module (hard rule 3): scores exist as local variables
inside `decide_detailed` and are never returned, logged or stored.
"""

from dataclasses import dataclass
from uuid import UUID, uuid4

import numpy as np

from app.audit.log import AuditLog
from app.auth.proofs import AuthRefused
from app.biometric.binding import SampleBindingError, verify_sample_binding
from app.biometric.errors import BiometricUnavailable
from app.biometric.fingerprint import match_minutiae, minutiae_from_b64
from app.biometric.service import BiometricService
from app.biometric.types import ExtractionResult
from app.contracts.audit import AuditEventType
from app.contracts.biometric import DecisionResult, TemplateRecord, VerifyRequest
from app.contracts.common import Decision, Modality
from app.crypto.clock import Clock
from app.decision.calibration import Calibration, ThresholdPolicy
from app.template_store.store import TemplateNotFound, TemplateStore
from app.vault.service import KeyDestroyed

BOTH = [Modality.FACE, Modality.FINGERPRINT]


def cosine(a: TemplateRecord, b: TemplateRecord) -> float:
    return float(np.dot(np.asarray(a.vector), np.asarray(b.vector)))


def minutiae_score(a: TemplateRecord, b: TemplateRecord) -> float:
    return match_minutiae(minutiae_from_b64(a.minutiae_b64), minutiae_from_b64(b.minutiae_b64))


@dataclass(frozen=True)
class DecisionOutcome:
    """The result plus the INTERNAL cause (for degraded-scenario handling and the audit log)."""

    result: DecisionResult
    cause: str


class DecisionService:
    def __init__(
        self,
        templates: TemplateStore,
        biometric: BiometricService,
        calibration: Calibration,
        policy: ThresholdPolicy,
        audit: AuditLog,
        clock: Clock,
        *,
        compare_face=cosine,
        compare_fingerprint=minutiae_score,
        degraded=None,
    ):
        self.templates, self.biometric = templates, biometric
        self.calibration, self.policy = calibration, policy
        self.audit, self.clock = audit, clock
        self.degraded = degraded
        self._compare_face, self._compare_fingerprint = compare_face, compare_fingerprint

    # ---- scoring (internal) ---------------------------------------------------------------

    def _z(self, raw: float, mean: float, std: float) -> float:
        z = (raw - mean) / std
        return float(np.clip(z, -self.calibration.z_clip, self.calibration.z_clip))

    def _zs(self, face_raw: float, fp_raw: float) -> tuple[float, float]:
        c = self.calibration
        return self._z(face_raw, c.face_mean, c.face_std), self._z(fp_raw, c.fp_mean, c.fp_std)

    def fuse(self, face_raw: float, fp_raw: float) -> float:
        """S = w_face * z_face + w_fp * z_fp (internal: never exposed)."""
        z_face, z_fp = self._zs(face_raw, fp_raw)
        return self.calibration.w_face * z_face + self.calibration.w_fp * z_fp

    # ---- decision ---------------------------------------------------------------------------

    def decide_detailed(
        self, subject_id: UUID, level: str, face: ExtractionResult, finger: ExtractionResult
    ) -> DecisionOutcome:
        cause = "below_threshold"
        accepted = False
        if not (face.pad_ok and finger.pad_ok and face.template and finger.template):
            cause = "pad_failed"
        else:
            try:
                refs = {}
                for modality in BOTH:
                    template_id = self.templates.active_template_id(subject_id, modality)
                    if template_id is None:
                        raise TemplateNotFound(modality.value)
                    refs[modality] = self.templates.get(template_id)
            except TemplateNotFound:
                cause = "no_reference"
            except KeyDestroyed:
                cause = "reference_destroyed"
            else:
                face_raw = self._compare_face(face.template, refs[Modality.FACE])
                fp_raw = self._compare_fingerprint(finger.template, refs[Modality.FINGERPRINT])
                fused = self.fuse(face_raw, fp_raw)
                floor_ok = min(self._zs(face_raw, fp_raw)) >= self.calibration.z_floor
                accepted = fused >= self.policy.threshold(level) and floor_ok
                cause = "accepted" if accepted else "below_threshold"
        result = DecisionResult(
            decision=Decision.ACCEPTED if accepted else Decision.REFUSED,
            decision_id=uuid4(),
            modalities_used=list(BOTH),
        )
        self.audit.append(
            AuditEventType.ACCESS_DECISION,
            str(subject_id),
            result.decision.value,
            subject=str(subject_id),
            details={
                "level": level,
                "modalities": "face,fingerprint",
                "policy": self.policy.version,
                "calibration": self.calibration.version,
                "cause": cause,
            },
        )
        return DecisionOutcome(result, cause)

    def decide(self, subject_id, level, face, finger) -> DecisionResult:
        return self.decide_detailed(subject_id, level, face, finger).result

    # ---- end to end: signed samples -> decision -------------------------------------------------

    def verify_detailed(
        self, request: VerifyRequest, *, public_keys: list, liveness_instruction: str | None
    ) -> DecisionOutcome:
        if self.degraded is not None and self.degraded.is_locked(request.subject_id):
            return self._locked(request.subject_id, request.level)
        for sample in request.samples:
            bound = False
            for key in public_keys:
                try:
                    verify_sample_binding(sample, key)
                    bound = True
                    break
                except SampleBindingError:
                    continue
            if not bound:
                self.audit.append(
                    AuditEventType.AUTH_ATTEMPT,
                    str(request.subject_id),
                    "refused",
                    details={"cause": "unsigned_sample", "modality": sample.modality.value},
                )
                raise AuthRefused("unsigned_sample")
        try:
            results = {
                s.modality: self.biometric.process(
                    s,
                    subject_id=request.subject_id,
                    liveness_instruction=liveness_instruction
                    if s.modality == Modality.FACE
                    else None,
                )
                for s in request.samples
            }
        except BiometricUnavailable:
            self.audit.append(
                AuditEventType.AUTH_ATTEMPT,
                str(request.subject_id),
                "biometric_unavailable",
                details={"cause": "service_down"},
            )
            raise
        outcome = self.decide_detailed(
            request.subject_id, request.level, results[Modality.FACE], results[Modality.FINGERPRINT]
        )
        if self.degraded is not None:
            self.degraded.record(request.subject_id, outcome)
        return outcome

    def _locked(self, subject_id: UUID, level: str) -> DecisionOutcome:
        result = DecisionResult(
            decision=Decision.REFUSED, decision_id=uuid4(), modalities_used=list(BOTH)
        )
        self.audit.append(
            AuditEventType.ACCESS_DECISION,
            str(subject_id),
            "refused",
            subject=str(subject_id),
            details={"level": level, "cause": "biometric_locked"},
        )
        return DecisionOutcome(result, "biometric_locked")

    def verify(self, request, *, public_keys, liveness_instruction) -> DecisionResult:
        return self.verify_detailed(
            request, public_keys=public_keys, liveness_instruction=liveness_instruction
        ).result
