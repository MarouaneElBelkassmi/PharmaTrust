"""Audit routes and the data subject's own events."""

from fastapi import APIRouter, Depends, Query, Request

from app.auth.rbac import any_authenticated, require_roles
from app.auth.sessions import Principal
from app.contracts.audit import AuditEventPage, AuditEventType, AuditStats, ChainVerification
from app.contracts.common import Role
from app.gateway.errors import ERROR_RESPONSES

router = APIRouter(tags=["audit"], responses=ERROR_RESPONSES)


def _page(events, limit: int) -> AuditEventPage:
    return AuditEventPage(
        events=events, next_seq=events[-1].seq if len(events) == limit and events else None
    )


@router.get(
    "/audit/events",
    response_model=AuditEventPage,
    dependencies=[Depends(require_roles(Role.AUDITOR))],
)
def list_events(
    request: Request,
    since_seq: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    type: AuditEventType | None = None,  # noqa: A002 - query parameter name in the contract
) -> AuditEventPage:
    """Read the hash-chained log (role: auditor)."""
    audit = request.app.state.services.audit
    return _page(audit.events(since_seq=since_seq, limit=limit, type=type), limit)


@router.get(
    "/audit/verify",
    response_model=ChainVerification,
    dependencies=[Depends(require_roles(Role.AUDITOR))],
)
def verify_chain(request: Request) -> ChainVerification:
    """Recompute the hash chain and check the signed checkpoints (role: auditor)."""
    return request.app.state.services.audit.verify()


@router.get(
    "/audit/stats",
    response_model=AuditStats,
    dependencies=[Depends(require_roles(Role.AUDITOR))],
)
def audit_stats(request: Request) -> AuditStats:
    """Attack alerts by cause, biometric lockouts and suspensions (role: auditor)."""
    return AuditStats(**request.app.state.services.audit.stats())


@router.get("/me/events", response_model=AuditEventPage)
def my_events(
    request: Request,
    since_seq: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    principal: Principal = Depends(any_authenticated),
) -> AuditEventPage:
    """Right of access: the caller's own events only."""
    audit = request.app.state.services.audit
    events = audit.events(since_seq=since_seq, limit=limit, involving=str(principal.subject_id))
    return _page(events, limit)
