"""Claims of the signed assertion (JWS, ES256) that the server sends to the MES.

The assertion carries the user's own signature over the request hash, so any change to the
request after signing makes the assertion invalid.
"""

from typing import Literal

from pydantic import Field, model_validator

from app.contracts.common import Modality, Role, Sha256Hex, StrictModel


class AssertionClaims(StrictModel):
    iss: str = Field(min_length=1)
    iat: int = Field(ge=0, description="Issued-at, seconds since epoch.")
    jti: str = Field(min_length=1, description="Unique assertion ID, for replay detection.")
    sub: str = Field(min_length=1, description="Pseudonymous ID of the signer.")
    role: Role
    level: Literal["N3", "N4"]
    modalities: list[Modality] = Field(default_factory=list)
    method: Literal["biometric", "fallback"] = "biometric"
    cosigner: str | None = Field(default=None, description="Countersigner, fallback method only.")
    request_hash: Sha256Hex
    user_signature: str = Field(
        min_length=1, description="User's ECDSA P-256 signature, base64 DER."
    )
    change_request_id: str = Field(min_length=1)
    decision_id: str = Field(min_length=1)

    @model_validator(mode="after")
    def _method_matches_modalities(self) -> "AssertionClaims":
        if self.method == "biometric" and len(self.modalities) < 2:
            raise ValueError("a biometric assertion lists at least two modalities")
        if self.method == "fallback" and (self.modalities or not self.cosigner):
            raise ValueError("a fallback assertion has no modalities and names its countersigner")
        return self
