"""Internal 1:1 verification route (service account only).

INTERNAL: called by the MES/auth side, not by workstations. Returns only accepted or refused.
"""

from cryptography import x509
from fastapi import APIRouter, Depends, Request

from app.auth.proofs import AuthRefused
from app.auth.rbac import require_roles
from app.contracts.biometric import DecisionResult, VerifyRequest
from app.contracts.common import Role
from app.gateway.errors import ERROR_RESPONSES

router = APIRouter(prefix="/biometric", tags=["internal"], responses=ERROR_RESPONSES)


@router.post(
    "/verify",
    response_model=DecisionResult,
    dependencies=[Depends(require_roles(Role.MES_SERVICE))],
)
def verify(body: VerifyRequest, request: Request) -> DecisionResult:
    """Quality, PAD, 1:1 comparison, fusion. Returns accepted or refused, never a score."""
    services = request.app.state.services
    certificates = [c for c in services.pki.certificates_of(body.subject_id) if c.status == "valid"]
    if not certificates:
        raise AuthRefused("no_valid_certificate")
    keys = [x509.load_pem_x509_certificate(c.pem.encode()).public_key() for c in certificates]
    challenge = services.challenges.peek(body.challenge_id)
    return services.decision.verify(
        body,
        public_keys=keys,
        liveness_instruction=challenge.liveness_instruction if challenge else None,
    )
