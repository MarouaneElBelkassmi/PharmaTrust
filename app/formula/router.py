"""Formula routes on the simulated MES (N1 to N4).

SIMULATED: this module stands in for a real manufacturing execution system (hard rule 7).
"""

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status

from app.auth.rbac import require_roles
from app.auth.sessions import Principal
from app.contracts.common import Role
from app.contracts.formulas import (
    ApprovalRequest,
    ChangeRequestCreate,
    ChangeRequestList,
    ChangeRequestOut,
    ChangeStatus,
    FallbackAuthorisationOut,
    FallbackAuthorisationRequest,
    FallbackCosign,
    FallbackRequestCreate,
    FallbackRequestOut,
    FallbackRequestPage,
    FormulaOut,
)
from app.gateway.errors import ERROR_RESPONSES, NotFound

router = APIRouter(tags=["formulas"], responses=ERROR_RESPONSES)

READ_ROLES = (Role.READER, Role.AUTHOR, Role.QA_APPROVER, Role.QP_APPROVER)
APPROVER_ROLES = (Role.QA_APPROVER, Role.QP_APPROVER)
LIST_ROLES = (*APPROVER_ROLES, Role.AUDITOR)  # the auditor reads, it cannot approve


def _mes(request: Request):
    return request.app.state.services.formula


@router.get(
    "/formulas/{formula_id}",
    response_model=FormulaOut,
    dependencies=[Depends(require_roles(*READ_ROLES))],
)
def read_formula(formula_id: str, request: Request) -> FormulaOut:
    """N1: read the active formula (account + certificate, no biometrics)."""
    from app.formula.service import NotFoundError

    try:
        return _mes(request).read(formula_id)
    except NotFoundError as exc:
        raise NotFound from exc


@router.post(
    "/formulas/{formula_id}/change-requests",
    response_model=ChangeRequestOut,
    status_code=status.HTTP_201_CREATED,
)
def propose_change(
    formula_id: str,
    body: ChangeRequestCreate,
    request: Request,
    principal: Principal = Depends(require_roles(Role.AUTHOR)),
) -> ChangeRequestOut:
    """N2 (certificate + PIN) or N3 (certificate + face + fingerprint), by parameter criticality."""
    from app.formula.service import NotFoundError

    try:
        return _mes(request).propose(principal, formula_id, body)
    except NotFoundError as exc:
        raise NotFound from exc


@router.get(
    "/change-requests",
    response_model=ChangeRequestList,
    dependencies=[Depends(require_roles(*LIST_ROLES))],
)
def list_change_requests(
    request: Request,
    status: ChangeStatus = Query(default="pending_approval"),
    limit: int = Query(default=200, ge=1, le=500),
) -> ChangeRequestList:
    """Change requests to review (approvers, auditor). Each item carries every hashed field: the
    workstation recomputes `request_hash` and refuses to sign if it does not match."""
    return ChangeRequestList(items=_mes(request).list_change_requests(status, limit))


@router.post("/change-requests/{change_request_id}/approve", response_model=ChangeRequestOut)
def approve_change(
    change_request_id: UUID,
    body: ApprovalRequest,
    request: Request,
    principal: Principal = Depends(require_roles(*APPROVER_ROLES)),
) -> ChangeRequestOut:
    """N4: approve and activate. The approver must differ from the author."""
    from app.formula.service import NotFoundError

    try:
        return _mes(request).approve(principal, change_request_id, body)
    except NotFoundError as exc:
        raise NotFound from exc


@router.post(
    "/change-requests/{change_request_id}/fallback-cosign", response_model=ChangeRequestOut
)
def fallback_cosign(
    change_request_id: UUID,
    body: FallbackCosign,
    request: Request,
    principal: Principal = Depends(require_roles(*APPROVER_ROLES)),
) -> ChangeRequestOut:
    """Non-biometric alternative: certificate + PIN + countersignature, logged as an exception."""
    from app.formula.service import NotFoundError

    try:
        return _mes(request).fallback_cosign(principal, change_request_id, body)
    except NotFoundError as exc:
        raise NotFound from exc


@router.post(
    "/change-requests/{change_request_id}/fallback-requests",
    response_model=FallbackRequestOut,
    status_code=status.HTTP_201_CREATED,
)
def request_fallback(
    change_request_id: UUID,
    body: FallbackRequestCreate,
    request: Request,
    principal: Principal = Depends(require_roles(*APPROVER_ROLES)),
) -> FallbackRequestOut:
    """A locked approver asks a sec_admin for the alternative method on this request."""
    from app.formula.service import NotFoundError

    try:
        return _mes(request).request_fallback(principal, change_request_id, body)
    except NotFoundError as exc:
        raise NotFound from exc


@router.get(
    "/fallback-requests",
    response_model=FallbackRequestPage,
    dependencies=[Depends(require_roles(Role.SEC_ADMIN))],
)
def list_fallback_requests(request: Request) -> FallbackRequestPage:
    """sec_admin: unanswered requests, with whether each approver is actually locked."""
    return _mes(request).list_fallback_requests()


@router.post(
    "/change-requests/{change_request_id}/fallback-authorisations",
    response_model=FallbackAuthorisationOut,
    status_code=status.HTTP_201_CREATED,
)
def authorise_fallback(
    change_request_id: UUID,
    body: FallbackAuthorisationRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.SEC_ADMIN)),
) -> FallbackAuthorisationOut:
    """sec_admin: let one LOCKED approver use the alternative method for this request, once,
    within 30 minutes (not needed when the biometric service itself is down)."""
    from app.formula.service import NotFoundError

    try:
        return _mes(request).authorise_fallback(principal, change_request_id, body)
    except NotFoundError as exc:
        raise NotFound from exc
