"""Biometric service: capture to template. Stateless; raw data in memory only.

Pipeline: decode, quality check, PAD baseline (and head-turn liveness for N3/N4), extraction.
Decoded images are zeroed in a `finally`. Nothing is written to disk, database or log.
"""

from uuid import UUID, uuid4

import numpy as np

from app.biometric.errors import AcquisitionError
from app.biometric.face_checks import face_liveness, face_pad_baseline, face_quality
from app.biometric.fingerprint import (
    MIN_MINUTIAE,
    fingerprint_pad,
    fingerprint_quality,
    minutiae_to_b64,
)
from app.biometric.images import decode_image, purge
from app.biometric.types import ExtractionResult
from app.contracts.biometric import BiometricSample, TemplateRecord
from app.contracts.common import Modality
from app.crypto.clock import Clock


class BiometricService:
    def __init__(self, face_backend, fingerprint_extractor, clock: Clock):
        self.face = face_backend
        self.fingerprint = fingerprint_extractor
        self.clock = clock

    def available(self) -> bool:
        """False when a backend is down or not installed (the alternative method applies)."""
        return not getattr(self.face, "unavailable", False)

    def process(
        self,
        sample: BiometricSample,
        *,
        subject_id: UUID,
        liveness_instruction: str | None = None,
    ) -> ExtractionResult:
        arrays: list[np.ndarray] = []
        try:
            if sample.modality == Modality.FACE:
                return self._face(sample, subject_id, liveness_instruction, arrays)
            return self._fingerprint(sample, subject_id, arrays)
        finally:
            purge(*arrays)

    def _template(self, modality, subject_id, model_version, quality, **payload) -> TemplateRecord:
        return TemplateRecord(
            template_id=uuid4(),
            subject_id=subject_id,
            modality=modality,
            model_version=model_version,
            quality=min(1.0, max(0.0, quality)),
            created_at=self.clock.now(),
            **payload,
        )

    def _face(self, sample, subject_id, instruction, arrays) -> ExtractionResult:
        image = decode_image(sample.image_b64)
        arrays.append(image)
        detections = self.face.detect(image)
        quality = face_quality(image, detections)
        if not quality.ok:
            raise AcquisitionError(quality.reasons)
        face = max(detections, key=lambda d: (d.box[2] - d.box[0]) * (d.box[3] - d.box[1]))
        pad = face_pad_baseline(image, face)
        if not pad.ok:
            return ExtractionResult(Modality.FACE, quality.score, False, pad.reasons, None)
        sequence = instruction.split(",") if instruction else []
        if len(sample.extra_images_b64) < len(sequence):
            raise AcquisitionError(["liveness_frame_missing"])
        for prompt, frame in zip(sequence, sample.extra_images_b64, strict=False):
            # A19: one frame per prompt, in order, each turned as asked relative to the front.
            moved = decode_image(frame)
            arrays.append(moved)
            live = face_liveness(self.face, prompt, image, moved)
            if not live.ok:
                return ExtractionResult(Modality.FACE, quality.score, False, live.reasons, None)
        vector = self.face.embed(image, face)
        template = self._template(
            Modality.FACE,
            subject_id,
            self.face.model_version,
            quality.score,
            format="embedding",
            vector=[float(v) for v in vector],
        )
        return ExtractionResult(Modality.FACE, quality.score, True, [], template)

    def _fingerprint(self, sample, subject_id, arrays) -> ExtractionResult:
        image = decode_image(sample.image_b64)
        arrays.append(image)
        quality = fingerprint_quality(image)
        if not quality.ok:
            raise AcquisitionError(quality.reasons)
        pad = fingerprint_pad(image)
        if not pad.ok:
            return ExtractionResult(Modality.FINGERPRINT, quality.score, False, pad.reasons, None)
        minutiae = self.fingerprint.extract(image)
        if len(minutiae) < MIN_MINUTIAE:
            raise AcquisitionError(["too_few_minutiae"])
        template = self._template(
            Modality.FINGERPRINT,
            subject_id,
            self.fingerprint.model_version,
            quality.score,
            format="minutiae",
            minutiae_b64=minutiae_to_b64(minutiae),
        )
        return ExtractionResult(Modality.FINGERPRINT, quality.score, True, [], template)
