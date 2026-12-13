"""PKI routes: certificate issuance, revocation or suspension, CRL."""

from fastapi import APIRouter, Depends, Request, Response, status

from app.auth.rbac import require_roles
from app.auth.sessions import Principal
from app.contracts.audit import AuditEventType
from app.contracts.common import LifecycleState, Role
from app.contracts.pki import (
    CertificateOut,
    CertificateRequest,
    CertificateStatus,
    RevocationRequest,
)
from app.gateway.errors import ERROR_RESPONSES, Conflict

router = APIRouter(prefix="/pki", tags=["pki"], responses=ERROR_RESPONSES)


class CrlResponse(Response):
    media_type = "application/pkix-crl"


@router.post("/certificates", response_model=CertificateOut, status_code=status.HTTP_201_CREATED)
def issue_certificate(
    body: CertificateRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.SEC_ADMIN)),
) -> CertificateOut:
    """Sign a user CSR with the online intermediate CA (role: sec_admin). Valid one year.

    Used to replace a lost token: the subject must be ACTIVE and identity-checked beforehand.
    """
    services = request.app.state.services
    if services.identity.get(body.subject_id).state != LifecycleState.ACTIVE:
        raise Conflict
    issued = services.pki.issue_user_certificate(body.subject_id, body.csr_pem)
    services.audit.append(
        AuditEventType.ADMIN_ACTION,
        str(principal.subject_id),
        "certificate_issued",
        subject=str(body.subject_id),
        details={"serial": issued.serial},
    )
    return CertificateOut(
        serial=issued.serial,
        subject_id=body.subject_id,
        not_before=issued.not_before,
        not_after=issued.not_after,
        certificate_pem=issued.pem,
        status=issued.status,
    )


@router.post("/certificates/{serial}/revoke", response_model=CertificateStatus)
def revoke_certificate(
    serial: str,
    body: RevocationRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.SEC_ADMIN)),
) -> CertificateStatus:
    """Revoke, or suspend with certificate_hold (role: sec_admin)."""
    services = request.app.state.services
    changed = (
        services.pki.hold(serial)
        if body.reason == "certificate_hold"
        else services.pki.revoke(serial, body.reason)
    )
    services.audit.append(
        AuditEventType.REVOCATION,
        str(principal.subject_id),
        changed.status,
        subject=str(changed.subject_id) if changed.subject_id else None,
        reason=body.reason,
        details={"serial": serial},
    )
    return CertificateStatus(serial=serial, status=changed.status, changed_at=services.clock.now())


@router.get(
    "/crl",
    response_class=CrlResponse,
    responses={
        200: {
            "description": "Current certificate revocation list (DER).",
            "content": {"application/pkix-crl": {"schema": {"type": "string", "format": "binary"}}},
        }
    },
)
def get_crl(request: Request) -> CrlResponse:
    """Publish the current CRL, signed by the intermediate CA (public by design)."""
    return CrlResponse(content=request.app.state.services.pki.crl_der())
