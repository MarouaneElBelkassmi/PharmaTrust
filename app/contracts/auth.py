"""Authentication API schemas: one-time challenge, signed proof, session."""

from datetime import datetime
from typing import Literal

from pydantic import Field

from app.contracts.common import Role, Sha256Hex, StrictModel


class ChallengeRequest(StrictModel):
    purpose: Literal["session", "N2", "N3", "N4"]


class ChallengeResponse(StrictModel):
    challenge_id: str
    nonce_b64: str = Field(description="Random nonce the client must sign. Single use.")
    expires_at: datetime = Field(description="Challenge validity: 60 s after issue.")
    server_time: datetime = Field(
        description=(
            "Server clock at issue. The workstation timestamps its proof with this clock "
            "(local time + measured offset), so a wrong local clock does not refuse it."
        )
    )
    liveness_instruction: Literal["turn_left", "turn_right", "blink"] | None = Field(
        default=None,
        description="Face movement challenge, set for N3 and N4 only: the FIRST prompt of "
        "liveness_sequence (kept for clients that know a single prompt).",
    )
    liveness_sequence: list[Literal["turn_left", "turn_right"]] = Field(
        default_factory=list,
        description="Every head turn asked, in order (LIVENESS_PROMPTS, default 1). The face "
        "sample carries one extra frame per prompt, in this order.",
    )


class SignedProof(StrictModel):
    """Proof of possession of the user's private key (ECDSA P-256).

    The user signs: nonce || timestamp || request_hash. The server checks the certificate chain,
    validity and revocation, the signature, that the challenge is unused and not expired.
    """

    certificate_serial: str = Field(min_length=1)
    challenge_id: str = Field(min_length=1)
    timestamp: datetime
    request_hash: Sha256Hex = Field(description="SHA-256 (hex) of the canonical request body.")
    signature_b64: str = Field(min_length=1, description="ECDSA P-256 signature, base64 DER.")


class SessionRequest(StrictModel):
    proof: SignedProof


class SessionResponse(StrictModel):
    session_token: str
    expires_at: datetime
    roles: list[Role]
