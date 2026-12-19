"""Formula (simulated MES) API schemas.

SIMULATED: the MES is a stand-in for a real manufacturing execution system (hard rule 7).
Formulas and values are fictional.
"""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import Field, SecretStr

from app.contracts.auth import SignedProof
from app.contracts.biometric import BiometricSample
from app.contracts.common import Level, Sha256Hex, StrictModel


class FormulaParameter(StrictModel):
    name: str
    value: str = Field(description="Decimal value as a string, to avoid float rounding.")
    unit: str
    critical: bool = Field(description="Critical parameters need N3/N4 (biometrics).")


class FormulaOut(StrictModel):
    formula_id: str
    name: str
    active_version: int = Field(ge=1)
    parameters: list[FormulaParameter]


class ChangeRequestCreate(StrictModel):
    base_version: int = Field(ge=1, description="Active version the change was written against.")
    parameter: str = Field(min_length=1)
    new_value: str = Field(min_length=1)
    unit: str = Field(min_length=1)
    reason: str = Field(min_length=3, max_length=512)
    change_reference: str = Field(min_length=1, max_length=64)
    proof: SignedProof
    samples: list[BiometricSample] | None = Field(
        default=None, description="Required for a critical parameter (N3): face + fingerprint."
    )
    pin: SecretStr | None = Field(
        default=None, description="Required for a non-critical parameter (N2)."
    )


class ApprovalRequest(StrictModel):
    proof: SignedProof
    samples: list[BiometricSample] = Field(min_length=2, max_length=2)


class FallbackCosign(StrictModel):
    """Non-biometric alternative: certificate + PIN for the signer, plus a countersignature."""

    signer_proof: SignedProof
    signer_pin: SecretStr
    cosigner_proof: SignedProof
    cosigner_pin: SecretStr
    reason: str = Field(min_length=3, max_length=512)


class FallbackAuthorisationRequest(StrictModel):
    """A sec_admin allows ONE locked approver to use the alternative method for ONE request."""

    subject_id: UUID
    reason: str = Field(min_length=3, max_length=512)


class FallbackAuthorisationOut(StrictModel):
    authorisation_id: UUID
    subject_id: UUID
    change_request_id: UUID
    expires_at: datetime


class FallbackRequestCreate(StrictModel):
    """A LOCKED approver asks a sec_admin for an exception (improvements 4.2)."""

    reason: str = Field(min_length=3, max_length=512)


class FallbackRequestOut(StrictModel):
    request_id: UUID
    change_request_id: UUID
    status: Literal["pending"]


class FallbackRequestItem(StrictModel):
    """What the sec_admin needs to decide: the change, who asks, and whether they ARE locked."""

    request_id: UUID
    change_request_id: UUID
    formula_id: str
    parameter: str
    new_value: str
    unit: str
    subject_id: UUID = Field(description="Pseudonymous ID of the approver who asks.")
    requester_locked: bool = Field(
        description="True when the approver's biometrics are locked (otherwise: no reason)."
    )
    reason: str
    requested_at: datetime


class FallbackRequestPage(StrictModel):
    items: list[FallbackRequestItem]


ChangeStatus = Literal["pending_approval", "approved_active", "applied", "refused"]


class ChangeRequestDetail(StrictModel):
    """What an approver needs to SEE and RECOMPUTE before signing: every hashed field."""

    change_request_id: UUID
    formula_id: str
    base_version: int
    parameter: str
    current_value: str | None = Field(
        description="Value in the base version, for context (not part of the hash)."
    )
    new_value: str
    unit: str
    reason: str
    change_reference: str
    level: Level
    status: ChangeStatus
    request_hash: Sha256Hex = Field(
        description="Recompute it from the fields above (same canonical JSON as the proposal) "
        "and refuse to sign if it differs."
    )
    author_id: UUID
    created_at: datetime
    exception: bool = False
    proposal_assertion_jws: str | None = None


class ChangeRequestList(StrictModel):
    items: list[ChangeRequestDetail]


class ChangeRequestOut(StrictModel):
    change_request_id: UUID
    formula_id: str
    status: ChangeStatus
    level: Level
    request_hash: Sha256Hex
    created_at: datetime
    exception: bool = Field(
        default=False, description="True when the alternative method was used (QA review)."
    )
    assertion_jws: str | None = Field(
        default=None, description="Signed approval assertion sent to the MES, once approved."
    )
    proposal_assertion_jws: str | None = Field(
        default=None, description="Signed assertion of the proposal (N3)."
    )
