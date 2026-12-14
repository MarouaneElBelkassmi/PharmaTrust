"""Formula routes on the simulated MES (N1 to N4).

SIMULATED: this module stands in for a real manufacturing execution system (hard rule 7).
"""

from uuid import UUID

from fastapi import APIRouter, Depends, Request, status

from app.auth.rbac import require_roles
from app.auth.sessions import Principal
from app.contracts.common import Role
from app.contracts.formulas import (
    ApprovalRequest,
    ChangeRequestCreate,
    ChangeRequestOut,
    FallbackCosign,
    FormulaOut,
)
from app.gateway.errors import ERROR_RESPONSES, NotFound

router = APIRouter(tags=["formulas"], responses=ERROR_RESPONSES)

READ_ROLES = (Role.READER, Role.AUTHOR, Role.QA_APPROVER, Role.QP_APPROVER)
APPROVER_ROLES = (Role.QA_APPROVER, Role.QP_APPROVER)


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
