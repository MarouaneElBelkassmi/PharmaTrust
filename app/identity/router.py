"""Subject and reference routes: enrolment, consultation, update, lifecycle, deletion.

Implemented so far: create, suspend, reactivate (step 2). Reference enrolment, validation and
deletion arrive in steps 5 and 8.
"""

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status

from app.auth.rbac import require_roles
from app.auth.sessions import Principal
from app.contracts.audit import AuditEventType
from app.contracts.biometric import BiometricSample, ReferenceMetadata
from app.contracts.common import LifecycleState, Modality, Role
from app.contracts.subjects import (
    DeletionReceipt,
    SubjectCreate,
    SubjectOut,
    TransitionRequest,
    ValidationDecision,
)
from app.gateway.errors import ERROR_RESPONSES, Conflict

router = APIRouter(prefix="/subjects", tags=["subjects"], responses=ERROR_RESPONSES)

ENROLLER = [Depends(require_roles(Role.ENROLLER))]
VALIDATOR = [Depends(require_roles(Role.ENROLL_VALIDATOR))]
SEC_ADMIN = [Depends(require_roles(Role.SEC_ADMIN))]


def _out(record) -> SubjectOut:
    return SubjectOut(subject_id=record.subject_id, state=record.state, roles=list(record.roles))


@router.post("", response_model=SubjectOut, status_code=status.HTTP_201_CREATED)
def create_subject(
    body: SubjectCreate,
    request: Request,
    principal: Principal = Depends(require_roles(Role.ENROLLER)),
) -> SubjectOut:
    """Create a pseudonymous subject (role: enroller). State: pending_enrolment."""
    services = request.app.state.services
    try:
        record = services.identity.create_subject(
            employee_number=body.employee_number,
            display_name=body.display_name,
            function=body.function,
            roles=body.roles,
            authorisation_end=body.authorisation_end,
            enroller_id=principal.subject_id,
            pin=body.initial_pin.get_secret_value(),
        )
    except ValueError as exc:
        raise Conflict from exc
    services.audit.append(
        AuditEventType.ENROLMENT,
        str(principal.subject_id),
        "subject_created",
        subject=str(record.subject_id),
        details={"roles": ",".join(r.value for r in record.roles)},
    )
    return _out(record)


@router.post(
    "/{subject_id}/references/{modality}",
    response_model=ReferenceMetadata,
    status_code=status.HTTP_201_CREATED,
)
def enrol_reference(
    subject_id: UUID,
    modality: Modality,
    body: BiometricSample,
    request: Request,
    principal: Principal = Depends(require_roles(Role.ENROLLER)),
) -> ReferenceMetadata:
    """Enrol one reference: quality check, extraction, raw-data purge, encryption."""
    return request.app.state.services.enrolment.enrol_reference(
        subject_id, modality, body, principal.subject_id, update=False
    )


@router.post("/{subject_id}/validate", response_model=SubjectOut)
def validate_enrolment(
    subject_id: UUID,
    body: ValidationDecision,
    request: Request,
    principal: Principal = Depends(require_roles(Role.ENROLL_VALIDATOR)),
) -> SubjectOut:
    """Four-eyes validation (role: enroll_validator, never the enroller). Refusal deletes."""
    record, issued = request.app.state.services.enrolment.validate(
        subject_id,
        principal.subject_id,
        approve=body.approve,
        reason=body.reason,
        csr_pem=body.csr_pem,
    )
    out = _out(record)
    if issued:
        out = out.model_copy(
            update={"certificate_serial": issued.serial, "certificate_pem": issued.pem}
        )
    return out


@router.get(
    "/{subject_id}/references", response_model=list[ReferenceMetadata], dependencies=SEC_ADMIN
)
def list_references(subject_id: UUID, request: Request) -> list[ReferenceMetadata]:
    """Authorised consultation (role: sec_admin): metadata only, never vectors."""
    services = request.app.state.services
    services.identity.get(subject_id)  # 404 for an unknown subject
    return services.templates.metadata(subject_id)


@router.put("/{subject_id}/references/{modality}", response_model=ReferenceMetadata)
def update_reference(
    subject_id: UUID,
    modality: Modality,
    body: BiometricSample,
    request: Request,
    principal: Principal = Depends(require_roles(Role.ENROLLER)),
) -> ReferenceMetadata:
    """Re-enrol a reference (for example after a model change). Needs validation again."""
    return request.app.state.services.enrolment.enrol_reference(
        subject_id, modality, body, principal.subject_id, update=True
    )


def _transition(request: Request, principal: Principal, subject_id: UUID, to_state, reason: str):
    record = request.app.state.services.identity.transition(
        subject_id, to_state, actor=str(principal.subject_id), reason=reason
    )
    return _out(record)


@router.post("/{subject_id}/suspend", response_model=SubjectOut)
def suspend_subject(
    subject_id: UUID,
    body: TransitionRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.SEC_ADMIN)),
) -> SubjectOut:
    """Block all authentication without destroying references (role: sec_admin)."""
    return _transition(request, principal, subject_id, LifecycleState.SUSPENDED, body.reason)


@router.post("/{subject_id}/reactivate", response_model=SubjectOut)
def reactivate_subject(
    subject_id: UUID,
    body: TransitionRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.SEC_ADMIN)),
) -> SubjectOut:
    """Return a suspended subject to active (role: sec_admin)."""
    return _transition(request, principal, subject_id, LifecycleState.ACTIVE, body.reason)


@router.delete("/{subject_id}/references/{modality}", response_model=DeletionReceipt)
def delete_reference(
    subject_id: UUID,
    modality: Modality,
    request: Request,
    reason: str = Query(min_length=3, max_length=256),
    principal: Principal = Depends(require_roles(Role.SEC_ADMIN)),
) -> DeletionReceipt:
    """Revoke one reference by destroying its data key (role: sec_admin)."""
    services = request.app.state.services
    services.templates.delete_modality(subject_id, modality)
    event = services.audit.append(
        AuditEventType.REVOCATION,
        str(principal.subject_id),
        "reference_deleted",
        subject=str(subject_id),
        reason=reason,
        details={"modality": modality.value},
    )
    return DeletionReceipt(
        subject_id=subject_id,
        modality=modality,
        deleted_at=services.clock.now(),
        key_destroyed=True,
        audit_event_id=event.event_id,
    )


@router.delete("/{subject_id}", response_model=DeletionReceipt)
def delete_subject(
    subject_id: UUID,
    request: Request,
    reason: str = Query(min_length=3, max_length=256),
    principal: Principal = Depends(require_roles(Role.SEC_ADMIN)),
) -> DeletionReceipt:
    """Revoke the certificate and destroy every template key of the subject (role: sec_admin)."""
    services = request.app.state.services
    services.erase_subject(subject_id, str(principal.subject_id), reason)
    event = services.audit.append(
        AuditEventType.REVOCATION,
        str(principal.subject_id),
        "subject_deleted",
        subject=str(subject_id),
        reason=reason,
    )
    return DeletionReceipt(
        subject_id=subject_id,
        deleted_at=services.clock.now(),
        key_destroyed=True,
        audit_event_id=event.event_id,
    )
