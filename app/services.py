"""Service container: builds every module once and wires them together.

Structured monolith: modules talk through these objects, each with its own database.
Lifecycle hooks connect the modules: audit logging, certificate state, template key destruction.
"""

import logging
from dataclasses import dataclass, field
from pathlib import Path
from uuid import UUID

from fastapi import Request

from app.audit.log import AuditLog
from app.auth.challenges import ChallengeStore
from app.auth.proofs import AuthService
from app.auth.sessions import Principal, SessionStore
from app.biometric.face import InsightFaceBackend, UnavailableFaceBackend
from app.biometric.fingerprint import FingerprintExtractor
from app.biometric.service import BiometricService
from app.config import Settings
from app.contracts.audit import AuditEventType
from app.contracts.common import LifecycleState as S
from app.crypto.clock import Clock
from app.db import Database
from app.decision.calibration import (
    PLACEHOLDER_CALIBRATION,
    PLACEHOLDER_POLICY,
    Calibration,
    ThresholdPolicy,
)
from app.decision.degraded import DegradedPolicy
from app.decision.service import DecisionService
from app.formula.service import FormulaService
from app.identity.enrolment import EnrolmentService
from app.identity.service import IdentityService, TransitionEvent
from app.pki.ca import CertificateAuthority
from app.template_store.store import TemplateStore
from app.vault.service import Vault

log = logging.getLogger(__name__)


@dataclass
class Services:
    settings: Settings
    clock: Clock
    identity: IdentityService
    sessions: SessionStore
    audit: AuditLog
    pki: CertificateAuthority
    vault: Vault
    templates: TemplateStore
    biometric: BiometricService
    decision: DecisionService
    degraded: DegradedPolicy
    enrolment: EnrolmentService
    formula: FormulaService
    challenges: ChallengeStore
    auth: AuthService
    extras: dict = field(default_factory=dict)
    lab: object | None = None  # only in LAB_MODE

    def on_denied(self, request: Request, principal: Principal, allowed) -> None:
        """Hook called on every RBAC refusal: logged as a refused access decision."""
        self.audit.append(
            AuditEventType.ACCESS_DECISION,
            str(principal.subject_id),
            "refused",
            details={"route": request.url.path, "method": request.method},
        )

    def erase_subject(self, subject_id: UUID, actor: str, reason: str):
        """Revoke (certificate, template keys) then delete. PENDING goes straight to DELETED."""
        record = self.identity.get(subject_id)
        if record.state in (S.ACTIVE, S.SUSPENDED):
            self.identity.transition(subject_id, S.REVOKED, actor=actor, reason=reason)
        return self.identity.transition(subject_id, S.DELETED, actor=actor, reason=reason)


def _build_pki(settings: Settings, clock: Clock) -> CertificateAuthority:
    db = Database(settings.pki_db_url)
    if settings.pki_dir:
        return CertificateAuthority.load(Path(settings.pki_dir), db, clock)
    if settings.allow_ephemeral_keys:
        log.warning("PKI: using an EPHEMERAL CA (development only)")
        return CertificateAuthority.ephemeral(db, clock)
    raise RuntimeError(
        "PKI key material missing: run scripts/pki_init.py and set PHARMATRUST_PKI_DIR "
        "(or set PHARMATRUST_ALLOW_EPHEMERAL_KEYS=true for development)"
    )


def _build_vault(settings: Settings, clock: Clock) -> Vault:
    db = Database(settings.vault_db_url)
    if settings.vault_master_key_file:
        return Vault.from_file(Path(settings.vault_master_key_file), db, clock)
    if settings.allow_ephemeral_keys:
        log.warning("vault: using an EPHEMERAL master key (development only)")
        return Vault.ephemeral(db, clock)
    raise RuntimeError(
        "vault master key missing: run scripts/vault_init.py and set "
        "PHARMATRUST_VAULT_MASTER_KEY_FILE (or allow ephemeral keys for development)"
    )


def _build_face_backend(settings: Settings):
    model_dir = Path(settings.face_model_dir) if settings.face_model_dir else None
    if model_dir and (model_dir / "w600k_mbf.onnx").exists():
        return InsightFaceBackend(model_dir)
    log.warning(
        "face model not found: run scripts/download_models.py; face checks will report unavailable"
    )
    return UnavailableFaceBackend("face model files not found")


def build_services(
    settings: Settings,
    clock: Clock | None = None,
    *,
    face_backend=None,
    fingerprint_extractor=None,
) -> Services:
    clock = clock or Clock()
    identity = IdentityService(Database(settings.identity_db_url), clock)
    sessions = SessionStore(identity, clock, settings.session_ttl_seconds)
    pki = _build_pki(settings, clock)
    vault = _build_vault(settings, clock)
    audit = AuditLog(Database(settings.audit_db_url), clock, vault.signer("audit"))
    templates = TemplateStore(Database(settings.template_db_url), vault, clock)

    def log_transition(event: TransitionEvent) -> None:
        audit.append(
            AuditEventType.LIFECYCLE_TRANSITION,
            event.actor,
            event.to_state.value,
            subject=str(event.subject_id),
            reason=event.reason,
            details={"from": event.from_state.value, "to": event.to_state.value},
        )

    def certificate_follows_state(event: TransitionEvent) -> None:
        """The certificate state follows the identity state."""
        for cert in pki.certificates_of(event.subject_id):
            if event.to_state == S.SUSPENDED and cert.status == "valid":
                pki.hold(cert.serial)
            elif event.to_state == S.ACTIVE and cert.status == "suspended":
                pki.unhold(cert.serial)
            elif event.to_state in (S.REVOKED, S.DELETED) and cert.status != "revoked":
                pki.revoke(cert.serial, "cessation_of_operation")

    def keys_follow_state(event: TransitionEvent) -> None:
        """Revocation or deletion destroys every template key of the person."""
        if event.to_state in (S.REVOKED, S.DELETED):
            templates.destroy_subject(event.subject_id)

    identity.hooks.extend([log_transition, certificate_follows_state, keys_follow_state])

    biometric = BiometricService(
        face_backend or _build_face_backend(settings),
        fingerprint_extractor or FingerprintExtractor(),
        clock,
    )
    if settings.calibration_file:
        calibration = Calibration.load(Path(settings.calibration_file))
    else:
        log.warning("decision: using PLACEHOLDER calibration (not measured on real data)")
        calibration = PLACEHOLDER_CALIBRATION
    policy = (
        ThresholdPolicy.load(Path(settings.threshold_policy_file))
        if settings.threshold_policy_file
        else PLACEHOLDER_POLICY
    )
    degraded = DegradedPolicy(
        identity, audit, clock, settings.max_biometric_attempts, settings.biometric_lockout_seconds
    )
    decision = DecisionService(
        templates, biometric, calibration, policy, audit, clock, degraded=degraded
    )
    enrolment = EnrolmentService(identity, templates, biometric, pki, audit)
    challenges = ChallengeStore(clock, settings.challenge_ttl_seconds)
    auth = AuthService(challenges, pki, identity, audit, clock, settings.challenge_ttl_seconds)
    formula = FormulaService(
        Database(settings.mes_db_url),
        identity,
        auth,
        decision,
        pki,
        vault.signer("assertion"),
        audit,
        clock,
        challenges,
        degraded,
    )
    lab = None
    if settings.lab_mode:  # the 1:N experiment exists only in the lab configuration
        from app.lab.service import LabService

        lab = LabService(Database(settings.lab_db_url), Path(settings.lab_results_dir))
    return Services(
        settings=settings,
        clock=clock,
        identity=identity,
        sessions=sessions,
        audit=audit,
        pki=pki,
        vault=vault,
        templates=templates,
        biometric=biometric,
        decision=decision,
        degraded=degraded,
        enrolment=enrolment,
        formula=formula,
        challenges=challenges,
        auth=auth,
        lab=lab,
    )
