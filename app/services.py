"""Service container: builds every module once and wires them together.

Structured monolith: modules talk through these objects, each with its own database.
Lifecycle hooks connect the modules: audit logging, certificate state, template key destruction.
"""

import logging
from dataclasses import dataclass, field
from pathlib import Path
from uuid import UUID

from fastapi import Request

from app.audit.alerts import build_alert_sinks
from app.audit.log import AuditLog
from app.auth.challenges import ChallengeStore
from app.auth.proofs import AuthService
from app.auth.sessions import Principal, SessionStore
from app.biometric.face import InsightFaceBackend, UnavailableFaceBackend
from app.biometric.fingerprint import FingerprintExtractor
from app.biometric.service import BiometricService
from app.config import Settings, in_memory_database_settings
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
from app.state.memory import MemoryAttemptTracker, MemoryRateLimitBackend, MemorySessionBackend
from app.state.sql import (
    SqlAttemptTracker,
    SqlChallengeStore,
    SqlRateLimitBackend,
    SqlSessionBackend,
)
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
    rate_limit_backend: object | None = None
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
        key_file = (
            Path(settings.pki_intermediate_key_file) if settings.pki_intermediate_key_file else None
        )
        return CertificateAuthority.load(
            Path(settings.pki_dir), db, clock, intermediate_key_file=key_file
        )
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


def _build_state(settings: Settings, clock: Clock) -> dict:
    """Short-lived security state: in memory by default, SQL when STATE_DB_URL is set (A3)."""
    caps = {
        "max_active": settings.max_active_challenges,
        "max_per_client": settings.max_challenges_per_client,
        "liveness_prompts": settings.liveness_prompts,
    }
    if settings.state_db_url is None:
        return {
            "challenges": ChallengeStore(clock, settings.challenge_ttl_seconds, **caps),
            "sessions": MemorySessionBackend(),
            "attempts": MemoryAttemptTracker(),
            "rate_limit": MemoryRateLimitBackend(),
        }
    db = Database(settings.state_db_url)
    return {
        "challenges": SqlChallengeStore(db, clock, settings.challenge_ttl_seconds, **caps),
        "sessions": SqlSessionBackend(db),
        "attempts": SqlAttemptTracker(db),
        "rate_limit": SqlRateLimitBackend(db),
    }


def _check_persistent_databases(settings: Settings) -> None:
    """Outside development, an in-memory database would silently lose identities, templates and
    the audit trail at every restart: refuse to start instead."""
    if settings.allow_ephemeral_keys:
        return  # development and tests: in-memory databases are the intended default
    missing = in_memory_database_settings(settings)
    if missing:
        raise RuntimeError(
            "in-memory database configured outside development: set "
            + ", ".join(missing)
            + " to a file or server database (e.g. sqlite:///data/identity.db), "
            "or set PHARMATRUST_ALLOW_EPHEMERAL_KEYS=true for development"
        )
    if not settings.audit_anchor_path:
        raise RuntimeError(
            "audit anchor missing outside development: set PHARMATRUST_AUDIT_ANCHOR_PATH to an "
            "append-only file outside the audit database (another disk or host), so that "
            "deleted or rewritten audit events are detected"
        )


def _check_no_demo_accounts(settings: Settings, identity: IdentityService) -> None:
    if settings.allow_ephemeral_keys or settings.allow_demo_accounts:
        return
    count = identity.demo_account_count()
    if count:
        raise RuntimeError(
            f"{count} demo account(s) (DEMO-*) in the identity database outside development: "
            "use a database without the demo seed, or set PHARMATRUST_ALLOW_DEMO_ACCOUNTS=true "
            "for a local demonstration only"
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
    _check_no_demo_accounts(settings, identity)
    state = _build_state(settings, clock)
    sessions = SessionStore(identity, clock, settings.session_ttl_seconds, state["sessions"])
    pki = _build_pki(settings, clock)
    vault = _build_vault(settings, clock)
    _check_persistent_databases(settings)
    audit = AuditLog(
        Database(settings.audit_db_url),
        clock,
        vault.signer("audit"),
        anchor_path=settings.audit_anchor_path,
    )
    audit.alert_hooks.extend(build_alert_sinks(settings))
    for rotation in vault.unaudited_rotations():  # improvements 3.4: rotations are audited
        details = {**rotation, "old_key_ids": ",".join(rotation["old_key_ids"])}
        audit.append(AuditEventType.ADMIN_ACTION, "system", "master_key_rotated", details=details)
        vault.mark_rotation_audited(rotation["rotation_id"])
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
        identity,
        audit,
        clock,
        settings.max_biometric_attempts,
        settings.biometric_lockout_seconds,
        tracker=state["attempts"],
        pad_repeat_window_seconds=settings.pad_repeat_window_seconds,
    )

    def reactivation_lifts_the_lock(event: TransitionEvent) -> None:
        if event.from_state == S.SUSPENDED and event.to_state == S.ACTIVE:
            degraded.clear_lock(event.subject_id)

    identity.hooks.append(reactivation_lifts_the_lock)
    decision = DecisionService(
        templates, biometric, calibration, policy, audit, clock, degraded=degraded
    )
    enrolment = EnrolmentService(identity, templates, biometric, pki, audit)
    challenges = state["challenges"]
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
        version_signer=vault.signer("formula"),
        fallback_authorisation_seconds=settings.fallback_authorisation_seconds,
    )
    lab = None
    if settings.lab_mode:  # the 1:N experiment exists only in the lab configuration
        from app.lab.service import LabService

        lab = LabService(
            Database(settings.lab_db_url),
            Path(settings.lab_results_dir),
            max_gallery_size=settings.lab_max_gallery_size,
        )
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
        rate_limit_backend=state["rate_limit"],
    )
