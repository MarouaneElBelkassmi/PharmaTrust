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


class ChangeRequestOut(StrictModel):
    change_request_id: UUID
    formula_id: str
    status: Literal["pending_approval", "approved_active", "applied", "refused"]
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
