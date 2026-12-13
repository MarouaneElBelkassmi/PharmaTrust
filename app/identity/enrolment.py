"""Enrolment flow with the four-eyes principle.

1. An enroller creates the subject and captures face + fingerprint references (state PENDING).
2. A DIFFERENT person (enroll_validator) approves with the user's CSR: the certificate is issued
   and the person becomes ACTIVE. A refusal deletes the subject and destroys its template keys.
3. Updating a reference suspends the person until another validator approves again.
   A refused update revokes the identity (the previous reference was already replaced).

The enrolment samples are not signed by the user (the user has no key yet): the enroller is
present and accountable, and every step is in the audit log.
"""

from uuid import UUID

from app.audit.log import AuditLog
from app.biometric.errors import AcquisitionError
from app.biometric.service import BiometricService
from app.contracts.audit import AuditEventType
from app.contracts.biometric import BiometricSample, ReferenceMetadata
from app.contracts.common import LifecycleState as S
from app.contracts.common import Modality
from app.domain_errors import Conflict, InvalidRequest
from app.identity.rules import check_enroller_not_validator
from app.identity.service import IdentityService, SubjectRecord
from app.pki.ca import CertificateAuthority, IssuedCertificate
from app.template_store.store import TemplateStore


class EnrolmentService:
    def __init__(
        self,
        identity: IdentityService,
        templates: TemplateStore,
        biometric: BiometricService,
        pki: CertificateAuthority,
        audit: AuditLog,
    ):
        self.identity, self.templates, self.biometric = identity, templates, biometric
        self.pki, self.audit = pki, audit

    def enrol_reference(
        self,
        subject_id: UUID,
        modality: Modality,
        sample: BiometricSample,
        enroller_id: UUID,
        *,
        update: bool,
    ) -> ReferenceMetadata:
        record = self.identity.get(subject_id)
        if sample.modality != modality:
            raise InvalidRequest("the sample modality does not match the route")
        if update:
            if not (
                record.state == S.ACTIVE or (record.state == S.SUSPENDED and record.update_pending)
            ):
                raise Conflict
        elif record.state != S.PENDING_ENROLMENT:
            raise Conflict
        result = self.biometric.process(sample, subject_id=subject_id)  # quality: AcquisitionError
        if not result.pad_ok:
            self.audit.append(
                AuditEventType.ATTACK_ALERT,
                str(enroller_id),
                "enrolment_pad_failed",
                subject=str(subject_id),
                details={"modality": modality.value},
            )
            raise AcquisitionError(result.reasons)
        if update:
            if record.state == S.ACTIVE:
                self.identity.transition(
                    subject_id,
                    S.SUSPENDED,
                    actor=str(enroller_id),
                    reason="reference update pending validation",
                )
            self.identity.mark_update_pending(subject_id, enroller_id)
        self.templates.put(result.template)
        metadata = next(m for m in self.templates.metadata(subject_id) if m.modality == modality)
        self.audit.append(
            AuditEventType.ENROLMENT,
            str(enroller_id),
            "reference_enrolled",
            subject=str(subject_id),
            details={
                "modality": modality.value,
                "version": metadata.reference_version,
                "update": update,
            },
        )
        return metadata

    def _delete(self, subject_id: UUID, actor: str, reason: str, record: SubjectRecord) -> None:
        if record.state != S.PENDING_ENROLMENT:
            self.identity.transition(subject_id, S.REVOKED, actor=actor, reason=reason)
        self.identity.transition(subject_id, S.DELETED, actor=actor, reason=reason)

    def validate(
        self,
        subject_id: UUID,
        validator_id: UUID,
        *,
        approve: bool,
        reason: str,
        csr_pem: str | None,
    ) -> tuple[SubjectRecord, IssuedCertificate | None]:
        record = self.identity.get(subject_id)
        check_enroller_not_validator(record.enroller_id, validator_id)  # rule 2
        is_new = record.state == S.PENDING_ENROLMENT
        is_update = record.state == S.SUSPENDED and record.update_pending
        if not (is_new or is_update):
            raise Conflict
        actor = str(validator_id)
        if not approve:
            self._delete(subject_id, actor, reason, record)
            self.audit.append(
                AuditEventType.ENROLMENT_VALIDATION,
                actor,
                "refused",
                subject=str(subject_id),
                reason=reason,
            )
            return self.identity.get(subject_id), None
        modalities = {m.modality for m in self.templates.metadata(subject_id)}
        if modalities != {Modality.FACE, Modality.FINGERPRINT}:
            raise Conflict
        issued = None
        if is_new:
            if not csr_pem:
                raise InvalidRequest("a certificate request is required to approve an enrolment")
            issued = self.pki.issue_user_certificate(subject_id, csr_pem)
        else:
            self.identity.clear_update_pending(subject_id)
        self.identity.transition(subject_id, S.ACTIVE, actor=actor, reason=reason)
        self.audit.append(
            AuditEventType.ENROLMENT_VALIDATION,
            actor,
            "approved",
            subject=str(subject_id),
            reason=reason,
        )
        return self.identity.get(subject_id), issued
