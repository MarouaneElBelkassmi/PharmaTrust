"""Simulated MES: formulas, versions, change requests, approvals (N1 to N4).

SIMULATED: this stands in for a real manufacturing execution system; formulas are fictional.
Sensitivity levels: N1 read (session), N2 non-critical change (certificate + PIN),
N3 propose a dose change (certificate + face + fingerprint), N4 approve it (same, by a
different person). Each N3/N4 step issues a server-signed JWS assertion that carries the user's
own signature over the request hash: change the request and the signatures no longer match.
"""

import json
import threading
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from cryptography import x509
from sqlalchemy import func, select, update

from app.audit.log import AuditLog
from app.auth.challenges import ChallengeStore
from app.auth.proofs import AuthRefused, AuthService, VerifiedProof
from app.auth.sessions import Principal
from app.contracts.assertion import AssertionClaims
from app.contracts.audit import AuditEventType
from app.contracts.biometric import VerifyRequest
from app.contracts.common import Decision, Modality, Role
from app.contracts.formulas import (
    ApprovalRequest,
    ChangeRequestCreate,
    ChangeRequestDetail,
    ChangeRequestOut,
    FallbackAuthorisationOut,
    FallbackCosign,
    FallbackRequestItem,
    FallbackRequestOut,
    FallbackRequestPage,
    FormulaOut,
    FormulaParameter,
)
from app.crypto.clock import Clock
from app.crypto.ecdsa import b64d, b64e, verify_raw
from app.crypto.jws import sign_jws, verify_jws
from app.db import Database
from app.decision.service import DecisionService
from app.domain_errors import Conflict, InvalidRequest, PolicyViolation
from app.formula.hashing import approval_request_hash, proposal_request_hash
from app.formula.integrity import FormulaIntegrityError, FormulaSigner, migrate
from app.formula.models import (
    Base,
    ChangeRequestRow,
    FallbackAuthorisationRow,
    FallbackRequestRow,
    FormulaRow,
    VersionRow,
)
from app.identity.rules import check_approver_not_author
from app.identity.service import IdentityService
from app.pki.ca import CertificateAuthority

DEMO_FORMULAS = {
    "F-001": (
        "Paracetamol 500 mg tablets (demo)",
        [
            ("active_ingredient_dose", "500", "mg", True),
            ("tablet_weight", "650", "mg", True),
            ("mixing_time", "15", "min", True),
            ("label_text", "v3", "text", False),
        ],
    ),
    "F-002": (
        "Amoxicillin 250 mg capsules (demo)",
        [
            ("active_ingredient_dose", "250", "mg", True),
            ("drying_temperature", "45", "C", True),
            ("packaging_note", "blister x10", "text", False),
        ],
    ),
}


# Audit outcomes that activate a new formula version (their details carry "version").
ACTIVATION_OUTCOMES = {"change_applied", "change_approved", "fallback_cosign"}


class NotFoundError(LookupError):
    pass


class FormulaService:
    def __init__(
        self,
        db: Database,
        identity: IdentityService,
        auth: AuthService,
        decision: DecisionService,
        pki: CertificateAuthority,
        signer,
        audit: AuditLog,
        clock: Clock,
        challenges: ChallengeStore,
        degraded,
        *,
        version_signer,
        fallback_authorisation_seconds: int = 1800,
    ):
        self.fallback_authorisation_ttl = timedelta(seconds=fallback_authorisation_seconds)
        self.db, self.identity, self.auth, self.decision = db, identity, auth, decision
        self.pki, self.signer, self.audit = pki, signer, audit
        self.clock, self.challenges, self.degraded = clock, challenges, degraded
        self.integrity = FormulaSigner(version_signer)
        self._marks: dict[str, int] = {}  # highest activated version per formula (4.4)
        self._marks_lock = threading.Lock()
        tables = set(__import__("sqlalchemy").inspect(db.engine).get_table_names())
        if "formula_versions" in tables:
            migrated = migrate(db, self.integrity, FormulaRow, VersionRow)
            if migrated:
                audit.append(
                    AuditEventType.ADMIN_ACTION,
                    "system",
                    "formula_versions_signed_on_migration",
                    details={"versions": migrated},
                )
        Base.metadata.create_all(db.engine)

    # ---- data -------------------------------------------------------------------------------

    def seed_demo(self) -> None:
        with self.db.session() as s:
            for formula_id, (name, params) in DEMO_FORMULAS.items():
                if s.get(FormulaRow, formula_id):
                    continue
                formula = FormulaRow(formula_id=formula_id, name=name, active_version=1)
                version = VersionRow(
                    formula_id=formula_id,
                    version=1,
                    parameters=json.dumps(
                        [dict(name=n, value=v, unit=u, critical=c) for n, v, u, c in params]
                    ),
                    created_at=self.clock.now(),
                )
                self.integrity.sign_version(version)
                self.integrity.sign_head(formula, version)
                s.add(formula)
                s.add(version)

    def _formula(self, s, formula_id: str) -> tuple[FormulaRow, list[dict]]:
        """The active version, VERIFIED against its signatures (fails closed, alerts)."""
        row = s.get(FormulaRow, formula_id)
        if row is None:
            raise NotFoundError(formula_id)
        version = s.get(VersionRow, (formula_id, row.active_version))
        try:
            self.integrity.check(row, version)
        except FormulaIntegrityError:
            self.audit.append(
                AuditEventType.ATTACK_ALERT,
                "system",
                "formula_tampered",
                details={"formula": formula_id},
            )
            raise
        self._check_not_rolled_back(row)
        return row, json.loads(version.parameters)

    # ---- rollback detection (improvements 4.4) -----------------------------------------------
    # Every activation records the new version number in the audit log, which is hash-chained and
    # anchored outside its database. A formula whose active version is BELOW the highest version
    # ever activated was restored from an older state (header and signature both valid): refused.

    def _version_mark(self, formula_id: str) -> int:
        with self._marks_lock:
            if formula_id not in self._marks:
                self._marks[formula_id] = max(
                    (
                        int(d.get("version", 0))
                        for d in self.audit.details_of(ACTIVATION_OUTCOMES)
                        if d.get("formula") == formula_id
                    ),
                    default=0,
                )
            return self._marks[formula_id]

    def _activated(self, formula_id: str, version: int) -> None:
        with self._marks_lock:
            if formula_id in self._marks:
                self._marks[formula_id] = max(self._marks[formula_id], version)

    def forget_version_marks(self) -> None:
        """Drop the in-memory marks (they are rebuilt from the audit log, as after a restart)."""
        with self._marks_lock:
            self._marks.clear()

    def _check_not_rolled_back(self, row: FormulaRow) -> None:
        if row.active_version < self._version_mark(row.formula_id):
            self.audit.append(
                AuditEventType.ATTACK_ALERT,
                "system",
                "formula_rolled_back",
                details={"formula": row.formula_id, "active_version": row.active_version},
            )
            raise FormulaIntegrityError(row.formula_id)

    def _checked_version(self, version: VersionRow) -> None:
        try:
            self.integrity.check_version(version)
        except FormulaIntegrityError:
            self.audit.append(
                AuditEventType.ATTACK_ALERT,
                "system",
                "formula_tampered",
                details={"formula": version.formula_id},
            )
            raise

    def read(self, formula_id: str) -> FormulaOut:
        with self.db.session() as s:
            row, params = self._formula(s, formula_id)
            return FormulaOut(
                formula_id=row.formula_id,
                name=row.name,
                active_version=row.active_version,
                parameters=[FormulaParameter(**p) for p in params],
            )

    def count_change_requests(self) -> int:
        with self.db.session() as s:
            return s.scalar(select(func.count()).select_from(ChangeRequestRow)) or 0

    @staticmethod
    def _out(row: ChangeRequestRow) -> ChangeRequestOut:
        return ChangeRequestOut(
            change_request_id=UUID(row.id),
            formula_id=row.formula_id,
            status=row.status,
            level=row.level,
            request_hash=row.request_hash,
            created_at=row.created_at,
            exception=bool(row.exception),
            assertion_jws=row.approval_assertion,
            proposal_assertion_jws=row.proposal_assertion,
        )

    def list_change_requests(self, status: str, limit: int = 200) -> list[ChangeRequestDetail]:
        """Change requests in a status, oldest first, with every field the hash covers."""
        with self.db.session() as s:
            rows = s.scalars(
                select(ChangeRequestRow)
                .where(ChangeRequestRow.status == status)
                .order_by(ChangeRequestRow.created_at, ChangeRequestRow.id)
                .limit(limit)
            ).all()
            details = []
            for row in rows:
                base = s.get(VersionRow, (row.formula_id, row.base_version))
                if base is not None:
                    self._checked_version(base)
                params = json.loads(base.parameters) if base else []
                current = next((p["value"] for p in params if p["name"] == row.parameter), None)
                details.append(
                    ChangeRequestDetail(
                        change_request_id=UUID(row.id),
                        formula_id=row.formula_id,
                        base_version=row.base_version,
                        parameter=row.parameter,
                        current_value=current,
                        new_value=row.new_value,
                        unit=row.unit,
                        reason=row.reason,
                        change_reference=row.change_reference,
                        level=row.level,
                        status=row.status,
                        request_hash=row.request_hash,
                        author_id=UUID(row.author_id),
                        created_at=row.created_at,
                        exception=bool(row.exception),
                        proposal_assertion_jws=row.proposal_assertion,
                    )
                )
            return details

    # ---- helpers ----------------------------------------------------------------------------

    def _same_person(self, principal: Principal, verified: VerifiedProof) -> None:
        if principal.subject_id != verified.subject_id:
            self.audit.append(
                AuditEventType.AUTH_ATTEMPT,
                str(principal.subject_id),
                "refused",
                details={"cause": "session_certificate_mismatch"},
            )
            raise AuthRefused("session_certificate_mismatch")

    def _check_biometrics(self, verified: VerifiedProof, level: str, samples, challenge_id: str):
        if not samples or len(samples) != 2:
            raise InvalidRequest("face and fingerprint samples are required")
        try:
            request = VerifyRequest(
                subject_id=verified.subject_id,
                challenge_id=challenge_id,
                level=level,
                samples=samples,
            )
        except ValueError as exc:
            raise InvalidRequest("samples do not match the challenge") from exc
        public_key = self.pki.verify(verified.certificate_serial).public_key
        challenge = self.challenges.peek(challenge_id)
        outcome = self.decision.verify_detailed(
            request,
            public_keys=[public_key],
            liveness_instruction=challenge.liveness_instruction if challenge else None,
        )
        if outcome.result.decision != Decision.ACCEPTED:
            raise AuthRefused("biometric_refused")
        return outcome

    def _assertion(
        self,
        subject_id,
        role,
        level,
        request_hash,
        user_signature,
        cr_id,
        decision_id,
        method="biometric",
        cosigner=None,
    ):
        claims = AssertionClaims(
            iss="pharmatrust",
            iat=int(self.clock.now().timestamp()),
            jti=str(uuid4()),
            sub=str(subject_id),
            role=role,
            level=level,
            modalities=[] if method == "fallback" else [Modality.FACE, Modality.FINGERPRINT],
            method=method,
            cosigner=cosigner,
            request_hash=request_hash,
            user_signature=user_signature,
            change_request_id=str(cr_id),
            decision_id=str(decision_id),
        )
        return sign_jws(self.signer, claims.model_dump(mode="json"))

    def _log(
        self,
        outcome: str,
        actor: UUID,
        cr_id: str,
        formula_id: str,
        level: str,
        version: int | None = None,
    ) -> None:
        details = {"change_request": cr_id, "formula": formula_id, "level": level}
        if version is not None:
            details["version"] = version
        self.audit.append(AuditEventType.ADMIN_ACTION, str(actor), outcome, details=details)
        if version is not None:
            self._activated(formula_id, version)

    def _new_version(
        self, s, formula: FormulaRow, params: list[dict], cr_id: str, now: datetime
    ) -> int:
        formula.active_version += 1
        version = VersionRow(
            formula_id=formula.formula_id,
            version=formula.active_version,
            parameters=json.dumps(params),
            created_at=now,
            change_request_id=cr_id,
        )
        self.integrity.sign_version(version)
        self.integrity.sign_head(formula, version)
        s.add(version)
        return formula.active_version

    def _not_pending(self, principal: Principal, cr_id: str) -> None:
        """A second approval of the same request (replay or race): refused and logged."""
        self.audit.append(
            AuditEventType.ACCESS_DECISION,
            str(principal.subject_id),
            "approval_refused",
            details={"change_request": cr_id, "cause": "not_pending"},
        )
        raise Conflict

    # ---- N2 and N3: propose --------------------------------------------------------------------

    def propose(
        self, principal: Principal, formula_id: str, body: ChangeRequestCreate
    ) -> ChangeRequestOut:
        with self.db.session() as s:
            formula, params = self._formula(s, formula_id)
            if body.base_version != formula.active_version:
                raise Conflict
            param = next((p for p in params if p["name"] == body.parameter), None)
            if param is None or param["unit"] != body.unit:
                raise InvalidRequest("unknown parameter or wrong unit")
        level = "N3" if param["critical"] else "N2"
        request_hash = proposal_request_hash(formula_id, body)
        verified = self.auth.verify_proof(
            body.proof, purpose=level, expected_request_hash=request_hash
        )
        self._same_person(principal, verified)
        cr_id = str(uuid4())
        decision_id = None
        if level == "N2":
            if body.pin is None:
                raise InvalidRequest("a PIN is required for a non-critical change")
            self._check_pin(verified.subject_id, body.pin.get_secret_value())
        else:
            outcome = self._check_biometrics(verified, "N3", body.samples, body.proof.challenge_id)
            decision_id = outcome.result.decision_id
        now = self.clock.now()
        with self.db.session() as s:
            formula, params = self._formula(s, formula_id)
            if body.base_version != formula.active_version:
                raise Conflict
            row = ChangeRequestRow(
                id=cr_id,
                formula_id=formula_id,
                base_version=body.base_version,
                parameter=body.parameter,
                new_value=body.new_value,
                unit=body.unit,
                reason=body.reason,
                change_reference=body.change_reference,
                status="applied" if level == "N2" else "pending_approval",
                level=level,
                request_hash=request_hash,
                author_id=str(verified.subject_id),
                created_at=now,
                proposal_message=b64e(verified.message),
                proposal_signature=b64e(verified.signature),
                proposal_serial=verified.certificate_serial,
            )
            if level == "N3":
                row.proposal_assertion = self._assertion(
                    verified.subject_id,
                    Role.AUTHOR,
                    "N3",
                    request_hash,
                    b64e(verified.signature),
                    cr_id,
                    decision_id,
                )
            else:
                updated = [
                    dict(p, value=body.new_value) if p["name"] == body.parameter else p
                    for p in params
                ]
                row.applied_version = self._new_version(s, formula, updated, cr_id, now)
            s.add(row)
            s.flush()
            out = self._out(row)
            applied = row.applied_version
        self._log(
            "change_proposed" if level == "N3" else "change_applied",
            verified.subject_id,
            cr_id,
            formula_id,
            level,
            applied,
        )
        return out

    # ---- N4: approve -----------------------------------------------------------------------------

    def approve(
        self, principal: Principal, change_request_id: UUID, body: ApprovalRequest
    ) -> ChangeRequestOut:
        cr_id = str(change_request_id)
        with self.db.session() as s:
            row = s.get(ChangeRequestRow, cr_id)
            if row is None:
                raise NotFoundError(cr_id)
            if row.status != "pending_approval":
                self._not_pending(principal, cr_id)
            author_id, formula_id, request_hash = (
                UUID(row.author_id),
                row.formula_id,
                row.request_hash,
            )
        if not self.verify_change_request(cr_id):
            self.audit.append(
                AuditEventType.ATTACK_ALERT,
                str(principal.subject_id),
                "tampered_change_request",
                details={"change_request": cr_id},
            )
            raise Conflict
        verified = self.auth.verify_proof(
            body.proof,
            purpose="N4",
            expected_request_hash=approval_request_hash(cr_id, request_hash),
        )
        self._same_person(principal, verified)
        try:
            check_approver_not_author(
                author_id, verified.subject_id
            )  # rule 1, authenticated identities
        except Exception:
            self.audit.append(
                AuditEventType.ACCESS_DECISION,
                str(verified.subject_id),
                "approver_is_author",
                details={"change_request": cr_id},
            )
            raise
        outcome = self._check_biometrics(verified, "N4", body.samples, body.proof.challenge_id)
        role = Role.QA_APPROVER if Role.QA_APPROVER in principal.roles else Role.QP_APPROVER
        now = self.clock.now()
        with self.db.session() as s:
            row = s.get(ChangeRequestRow, cr_id)
            formula, params = self._formula(s, formula_id)
            if row.status != "pending_approval" or row.base_version != formula.active_version:
                raise Conflict
            updated = [
                dict(p, value=row.new_value) if p["name"] == row.parameter else p for p in params
            ]
            row.applied_version = self._new_version(s, formula, updated, cr_id, now)
            row.status = "approved_active"
            row.approver_id = str(verified.subject_id)
            row.approval_message = b64e(verified.message)
            row.approval_signature = b64e(verified.signature)
            row.approval_serial = verified.certificate_serial
            row.approval_assertion = self._assertion(
                verified.subject_id,
                role,
                "N4",
                approval_request_hash(cr_id, request_hash),
                b64e(verified.signature),
                cr_id,
                outcome.result.decision_id,
            )
            s.flush()
            out = self._out(row)
            applied = row.applied_version
        self._log("change_approved", verified.subject_id, cr_id, formula_id, "N4", applied)
        return out

    # ---- alternative method: certificate + PIN + countersignature --------------------------------

    def _check_pin(self, subject_id: UUID, pin: str) -> None:
        if not self.identity.verify_pin(subject_id, pin):
            self.audit.append(
                AuditEventType.AUTH_ATTEMPT,
                str(subject_id),
                "refused",
                details={"cause": "bad_pin"},
            )
            self.degraded.pin_failure(subject_id)
            raise AuthRefused("bad_pin")
        self.degraded.pin_success(subject_id)

    # ---- improvements 4.2: the locked approver asks, the sec_admin decides ---------------------

    def request_fallback(
        self, principal: Principal, change_request_id: UUID, body
    ) -> FallbackRequestOut:
        cr_id = str(change_request_id)
        with self.db.session() as s:
            row = s.get(ChangeRequestRow, cr_id)
            if row is None:
                raise NotFoundError(cr_id)
            if row.status != "pending_approval":
                raise Conflict
            request = FallbackRequestRow(
                id=str(uuid4()),
                change_request_id=cr_id,
                subject_id=str(principal.subject_id),
                reason=body.reason,
                requested_at=self.clock.now(),
            )
            s.add(request)
        self.audit.append(
            AuditEventType.ADMIN_ACTION,
            str(principal.subject_id),
            "fallback_requested",
            reason=body.reason,
            details={"change_request": cr_id, "request": request.id},
        )
        return FallbackRequestOut(
            request_id=UUID(request.id), change_request_id=change_request_id, status="pending"
        )

    def list_fallback_requests(self) -> FallbackRequestPage:
        """Unanswered requests on changes that are still pending, oldest first."""
        with self.db.session() as s:
            rows = s.execute(
                select(FallbackRequestRow, ChangeRequestRow)
                .join(ChangeRequestRow, ChangeRequestRow.id == FallbackRequestRow.change_request_id)
                .where(
                    FallbackRequestRow.authorisation_id.is_(None),
                    ChangeRequestRow.status == "pending_approval",
                )
                .order_by(FallbackRequestRow.requested_at)
            ).all()
        return FallbackRequestPage(
            items=[
                FallbackRequestItem(
                    request_id=UUID(req.id),
                    change_request_id=UUID(cr.id),
                    formula_id=cr.formula_id,
                    parameter=cr.parameter,
                    new_value=cr.new_value,
                    unit=cr.unit,
                    subject_id=UUID(req.subject_id),
                    requester_locked=self.degraded.is_locked(UUID(req.subject_id)),
                    reason=req.reason,
                    requested_at=self._aware(req.requested_at),
                )
                for req, cr in rows
            ]
        )

    def authorise_fallback(
        self, principal: Principal, change_request_id: UUID, body
    ) -> FallbackAuthorisationOut:
        """sec_admin: let ONE locked approver use the alternative method for ONE request,
        within fallback_authorisation_seconds, once. The admin is neither the author of the
        change nor the approver concerned."""
        cr_id = str(change_request_id)
        with self.db.session() as s:
            row = s.get(ChangeRequestRow, cr_id)
            if row is None:
                raise NotFoundError(cr_id)
            if row.status != "pending_approval":
                raise Conflict
            author_id = row.author_id
        if str(principal.subject_id) in (author_id, str(body.subject_id)):
            self.audit.append(
                AuditEventType.ACCESS_DECISION,
                str(principal.subject_id),
                "fallback_authorisation_refused",
                details={"change_request": cr_id, "cause": "not_independent"},
            )
            raise PolicyViolation("the authorising admin must be independent")
        now = self.clock.now()
        authorisation = FallbackAuthorisationRow(
            id=str(uuid4()),
            subject_id=str(body.subject_id),
            change_request_id=cr_id,
            granted_by=str(principal.subject_id),
            reason=body.reason,
            granted_at=now,
            expires_at=now + self.fallback_authorisation_ttl,
        )
        with self.db.session() as s:
            s.add(authorisation)
            s.execute(  # answers this approver's pending request(s) on this change
                update(FallbackRequestRow)
                .where(
                    FallbackRequestRow.change_request_id == cr_id,
                    FallbackRequestRow.subject_id == str(body.subject_id),
                    FallbackRequestRow.authorisation_id.is_(None),
                )
                .values(authorisation_id=authorisation.id)
            )
        self.audit.append(
            AuditEventType.ADMIN_ACTION,
            str(principal.subject_id),
            "fallback_authorised",
            subject=str(body.subject_id),
            reason=body.reason,
            details={"change_request": cr_id, "authorisation": authorisation.id},
        )
        return FallbackAuthorisationOut(
            authorisation_id=UUID(authorisation.id),
            subject_id=body.subject_id,
            change_request_id=change_request_id,
            expires_at=authorisation.expires_at,
        )

    @staticmethod
    def _aware(value: datetime) -> datetime:
        return value if value.tzinfo else value.replace(tzinfo=UTC)  # SQLite drops the zone

    def _fallback_authorisation(self, signer_id, cosigner_id, cr_id: str) -> str | None:
        now = self.clock.now()
        with self.db.session() as s:
            rows = s.scalars(
                select(FallbackAuthorisationRow).where(
                    FallbackAuthorisationRow.subject_id == str(signer_id),
                    FallbackAuthorisationRow.change_request_id == cr_id,
                    FallbackAuthorisationRow.used_at.is_(None),
                )
            ).all()
            for row in rows:
                independent = row.granted_by not in (str(signer_id), str(cosigner_id))
                if independent and self._aware(row.expires_at) > now:
                    return row.id
        return None

    def fallback_cosign(
        self, principal: Principal, change_request_id: UUID, body: FallbackCosign
    ) -> ChangeRequestOut:
        """Approve without biometrics. Allowed only when biometrics cannot be used (locked out
        or service down), by two different authorised people, neither being the author.
        Logged as an exception and flagged for quality assurance review."""
        cr_id = str(change_request_id)
        with self.db.session() as s:
            row = s.get(ChangeRequestRow, cr_id)
            if row is None:
                raise NotFoundError(cr_id)
            if row.status != "pending_approval":
                self._not_pending(principal, cr_id)
            author_id, formula_id = UUID(row.author_id), row.formula_id
            request_hash = row.request_hash
        if not self.verify_change_request(cr_id):
            self.audit.append(
                AuditEventType.ATTACK_ALERT,
                str(principal.subject_id),
                "tampered_change_request",
                details={"change_request": cr_id},
            )
            raise Conflict
        approval_hash = approval_request_hash(cr_id, request_hash)
        signer = self.auth.verify_proof(
            body.signer_proof, purpose="N4", expected_request_hash=approval_hash
        )
        self._same_person(principal, signer)
        service_down = not self.decision.biometric.available()
        if not (self.degraded.is_locked(signer.subject_id) or service_down):
            self.audit.append(
                AuditEventType.ACCESS_DECISION,
                str(signer.subject_id),
                "fallback_not_allowed",
                details={"change_request": cr_id, "cause": "biometrics_available"},
            )
            raise PolicyViolation(
                "the alternative method is only for when biometrics cannot be used"
            )
        cosigner = self.auth.verify_proof(
            body.cosigner_proof, purpose="N4", expected_request_hash=approval_hash
        )
        approvers = {Role.QA_APPROVER, Role.QP_APPROVER}
        if cosigner.subject_id == signer.subject_id or not (set(cosigner.roles) & approvers):
            raise PolicyViolation("the countersigner must be a different authorised approver")
        for person in (signer, cosigner):
            check_approver_not_author(author_id, person.subject_id)
        authorisation = None
        if not service_down:  # locked: a lock can be self-inflicted, an independent admin decides
            authorisation = self._fallback_authorisation(
                signer.subject_id, cosigner.subject_id, cr_id
            )
            if authorisation is None:
                self.audit.append(
                    AuditEventType.ACCESS_DECISION,
                    str(signer.subject_id),
                    "fallback_not_allowed",
                    details={"change_request": cr_id, "cause": "not_authorised"},
                )
                raise PolicyViolation("a sec_admin must authorise the alternative method")
        self._check_pin(signer.subject_id, body.signer_pin.get_secret_value())
        self._check_pin(cosigner.subject_id, body.cosigner_pin.get_secret_value())
        role = Role.QA_APPROVER if Role.QA_APPROVER in principal.roles else Role.QP_APPROVER
        now = self.clock.now()
        with self.db.session() as s:
            row = s.get(ChangeRequestRow, cr_id)
            formula, params = self._formula(s, formula_id)
            if row.status != "pending_approval" or row.base_version != formula.active_version:
                raise Conflict
            updated = [
                dict(p, value=row.new_value) if p["name"] == row.parameter else p for p in params
            ]
            if authorisation is not None:  # single use, consumed with the approval
                used = s.execute(
                    update(FallbackAuthorisationRow)
                    .where(
                        FallbackAuthorisationRow.id == authorisation,
                        FallbackAuthorisationRow.used_at.is_(None),
                    )
                    .values(used_at=now)
                )
                if used.rowcount != 1:
                    raise Conflict
            row.applied_version = self._new_version(s, formula, updated, cr_id, now)
            row.status, row.exception = "approved_active", True
            row.approver_id = str(signer.subject_id)
            row.approval_message, row.approval_signature = (
                b64e(signer.message),
                b64e(signer.signature),
            )
            row.approval_serial = signer.certificate_serial
            row.cosigner_id = str(cosigner.subject_id)
            row.cosign_message, row.cosign_signature = (
                b64e(cosigner.message),
                b64e(cosigner.signature),
            )
            row.cosign_serial = cosigner.certificate_serial
            row.approval_assertion = self._assertion(
                signer.subject_id,
                role,
                "N4",
                approval_hash,
                b64e(signer.signature),
                cr_id,
                f"fallback-{uuid4()}",
                method="fallback",
                cosigner=str(cosigner.subject_id),
            )
            s.flush()
            out = self._out(row)
            applied = row.applied_version
        self.audit.append(
            AuditEventType.FALLBACK_EXCEPTION,
            str(signer.subject_id),
            "fallback_cosign",
            subject=str(cosigner.subject_id),
            reason=body.reason,
            details={
                "change_request": cr_id,
                "formula": formula_id,
                "qa_review": "required",
                "version": applied,
            },
        )
        self._activated(formula_id, applied)
        return out

    # ---- verification by the MES -----------------------------------------------------------------

    def _signature_ok(self, assertion, message_b64, signature_b64, serial, expected_hash) -> bool:
        if not (assertion and message_b64 and signature_b64 and serial):
            return False
        claims = verify_jws(self.signer.public_key, assertion)
        if claims is None:
            return False
        try:
            parsed = AssertionClaims.model_validate(claims)
            cert = x509.load_pem_x509_certificate(self.pki.get(serial).pem.encode())
            message, signature = b64d(message_b64), b64d(signature_b64)
        except Exception:  # noqa: BLE001 - anything unreadable means the record is not trusted
            return False
        return (
            parsed.request_hash == expected_hash
            and parsed.user_signature == signature_b64
            and message.decode().endswith("|" + expected_hash)
            and verify_raw(cert.public_key(), message, signature)
        )

    def _raw_ok(self, message_b64, signature_b64, serial, expected_hash) -> bool:
        try:
            cert = x509.load_pem_x509_certificate(self.pki.get(serial).pem.encode())
            message, signature = b64d(message_b64), b64d(signature_b64)
        except Exception:  # noqa: BLE001 - unreadable means untrusted
            return False
        return message.decode().endswith("|" + expected_hash) and verify_raw(
            cert.public_key(), message, signature
        )

    def verify_change_request(self, change_request_id: UUID | str) -> bool:
        """Recompute the request hash from the stored fields and check every signature."""
        with self.db.session() as s:
            row = s.get(ChangeRequestRow, str(change_request_id))
            if row is None or row.level != "N3":
                return False
            expected = proposal_request_hash(
                row.formula_id,
                {
                    "base_version": row.base_version,
                    "parameter": row.parameter,
                    "new_value": row.new_value,
                    "unit": row.unit,
                    "reason": row.reason,
                    "change_reference": row.change_reference,
                },
            )
            if row.request_hash != expected:
                return False
            ok = self._signature_ok(
                row.proposal_assertion,
                row.proposal_message,
                row.proposal_signature,
                row.proposal_serial,
                expected,
            )
            if ok and row.approval_assertion:
                ok = self._signature_ok(
                    row.approval_assertion,
                    row.approval_message,
                    row.approval_signature,
                    row.approval_serial,
                    approval_request_hash(row.id, expected),
                )
            if ok and row.exception:
                ok = self._raw_ok(
                    row.cosign_message,
                    row.cosign_signature,
                    row.cosign_serial,
                    approval_request_hash(row.id, expected),
                )
            return ok
