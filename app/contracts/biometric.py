"""Biometric data contracts.

Public (API) types: BiometricSample, VerifyRequest, DecisionResult, ReferenceMetadata.
Internal types (never in an API schema, checked by tests): TemplateRecord, EncryptedTemplate,
ScoreResult. Scores exist only inside the decision module (hard rule 3).
"""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import Field, model_validator

from app.contracts.common import Decision, Modality, StrictModel

# About 2 MB of image once decoded. Raw images stay in memory only (hard rule 2).
MAX_IMAGE_B64_CHARS = 2_800_000


class BiometricSample(StrictModel):
    """One capture, bound to a one-time challenge so it cannot be replayed."""

    modality: Modality
    image_b64: str = Field(min_length=1, max_length=MAX_IMAGE_B64_CHARS)
    challenge_id: str = Field(min_length=1)
    captured_at: datetime
    extra_images_b64: list[str] = Field(
        default_factory=list,
        max_length=2,
        description="Face only: the frame taken after the requested head movement (N3/N4).",
    )
    workstation_signature: str = Field(
        min_length=1,
        description="User-key signature (raw r||s, base64) over "
        "'sample-v2|challenge_id|modality|digest', digest = SHA-256 of the image and extra "
        "frames, each prefixed with its length on 8 bytes big-endian.",
    )

    @model_validator(mode="after")
    def _extra_frames_are_bounded(self) -> "BiometricSample":
        if any(len(frame) > MAX_IMAGE_B64_CHARS for frame in self.extra_images_b64):
            raise ValueError("liveness frame too large")
        return self


class VerifyRequest(StrictModel):
    """Internal 1:1 verification request: one face and one fingerprint, same challenge."""

    subject_id: UUID
    challenge_id: str = Field(min_length=1)
    level: Literal["N3", "N4"]
    samples: list[BiometricSample] = Field(min_length=2, max_length=2)

    @model_validator(mode="after")
    def _one_sample_per_modality_on_this_challenge(self) -> "VerifyRequest":
        if {s.modality for s in self.samples} != {Modality.FACE, Modality.FINGERPRINT}:
            raise ValueError("exactly one face sample and one fingerprint sample are required")
        if any(s.challenge_id != self.challenge_id for s in self.samples):
            raise ValueError("every sample must be bound to the request challenge")
        return self


class DecisionResult(StrictModel):
    """The only biometric outcome that leaves the decision module: no score, ever."""

    decision: Decision
    decision_id: UUID
    modalities_used: list[Modality]


class ReferenceMetadata(StrictModel):
    """What an authorised consultation returns about a reference: never the template itself."""

    modality: Modality
    quality: float = Field(ge=0.0, le=1.0)
    created_at: datetime
    model_version: str
    reference_version: int = Field(ge=1)


# Internal types below: used between modules, never exposed by the API.


class TemplateRecord(StrictModel):
    """A decrypted template, in memory only, inside the biometric and decision modules."""

    template_id: UUID
    subject_id: UUID
    modality: Modality
    model_version: str
    format: Literal["embedding", "minutiae"]
    vector: list[float] | None = None
    minutiae_b64: str | None = None
    quality: float = Field(ge=0.0, le=1.0)
    created_at: datetime

    @model_validator(mode="after")
    def _payload_matches_format(self) -> "TemplateRecord":
        if self.format == "embedding" and (self.vector is None or self.minutiae_b64 is not None):
            raise ValueError("an embedding template carries a vector and no minutiae")
        if self.format == "minutiae" and (self.minutiae_b64 is None or self.vector is not None):
            raise ValueError("a minutiae template carries minutiae and no vector")
        return self


class EncryptedTemplate(StrictModel):
    """What the template store keeps at rest. The data key lives in the vault, not here:
    destroying it makes the ciphertext unreadable even if a backup of this record survives."""

    template_id: UUID
    subject_id: UUID
    modality: Modality
    ciphertext_b64: str
    nonce_b64: str
    key_id: str = Field(description="Reference of the per-template data key held by the vault.")
    master_key_id: str
    aad: str = Field(description="Authenticated data: template_id, subject_id, modality, version.")
    created_at: datetime


class ScoreResult(StrictModel):
    """Per-modality comparison result. Exists only inside the decision module."""

    modality: Modality
    raw_score: float
    normalised_score: float
    quality_ok: bool
    pad_ok: bool
