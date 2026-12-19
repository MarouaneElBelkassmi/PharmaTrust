"""Audit log contracts: append-only, hash-chained events.

Events hold decisions and pseudonymous IDs only (hard rule 4): the validator rejects any detail
key that looks like a score or biometric data, and caps value length so nothing bulky
(an image, a template) can be smuggled in.
"""

from datetime import datetime
from enum import StrEnum
from uuid import UUID

from pydantic import Field, field_validator

from app.contracts.common import Sha256Hex, StrictModel

FORBIDDEN_DETAIL_FRAGMENTS = (
    "score",
    "image",
    "template",
    "vector",
    "embedding",
    "minutiae",
    "raw",
)
MAX_DETAIL_VALUE_CHARS = 256


class AuditEventType(StrEnum):
    ENROLMENT = "enrolment"
    ENROLMENT_VALIDATION = "enrolment_validation"
    AUTH_ATTEMPT = "auth_attempt"
    ACCESS_DECISION = "access_decision"
    ADMIN_ACTION = "admin_action"
    LIFECYCLE_TRANSITION = "lifecycle_transition"
    REVOCATION = "revocation"
    REPLAY_REJECTED = "replay_rejected"
    ATTACK_ALERT = "attack_alert"
    FALLBACK_EXCEPTION = "fallback_exception"
    CHECKPOINT = "checkpoint"


class AuditEvent(StrictModel):
    seq: int = Field(ge=1)
    event_id: UUID
    ts: datetime
    type: AuditEventType
    actor: str = Field(min_length=1, description="Pseudonymous ID (UUID) or service account.")
    subject: str | None = Field(default=None, description="Pseudonymous ID of the person acted on.")
    outcome: str = Field(min_length=1)
    reason: str | None = Field(default=None, max_length=MAX_DETAIL_VALUE_CHARS)
    details: dict[str, str | int | bool] = Field(default_factory=dict)
    prev_hash: Sha256Hex
    hash: Sha256Hex

    @field_validator("details")
    @classmethod
    def _no_score_or_biometric_data(cls, details: dict) -> dict:
        for key, value in details.items():
            lowered = key.lower()
            if any(fragment in lowered for fragment in FORBIDDEN_DETAIL_FRAGMENTS):
                raise ValueError(f"audit details may not contain '{key}'")
            if isinstance(value, str) and len(value) > MAX_DETAIL_VALUE_CHARS:
                raise ValueError(f"audit detail '{key}' is too long")
        return details


class AuditEventPage(StrictModel):
    events: list[AuditEvent]
    next_seq: int | None = Field(default=None, description="Pass as since_seq for the next page.")


class AuditStats(StrictModel):
    """Operational counts for the auditor: no person, score or biometric data."""

    attack_alerts: int = Field(ge=0)
    alerts_by_cause: dict[str, int]
    biometric_lockouts: int = Field(ge=0)
    suspensions: int = Field(ge=0)


class ChainVerification(StrictModel):
    valid: bool
    checked_events: int = Field(ge=0)
    first_broken_seq: int | None = None
    last_checkpoint_seq: int | None = None
    anchor_seq: int | None = Field(
        default=None,
        description="Highest event recorded in the external anchor (None: no anchor configured).",
    )
    truncated: bool = Field(
        default=False,
        description="True when anchored events are missing from the log (tail deleted).",
    )
    anchor_missing: bool = Field(
        default=False,
        description="True when an anchor is configured but its file is gone or empty.",
    )
