"""Simulated MES: formulas, versions, change requests, approvals (N1 to N4).

SIMULATED: this stands in for a real manufacturing execution system; formulas are fictional.
Sensitivity levels: N1 read (session), N2 non-critical change (certificate + PIN),
N3 propose a dose change (certificate + face + fingerprint), N4 approve it (same, by a
different person). Each N3/N4 step issues a server-signed JWS assertion that carries the user's
own signature over the request hash: change the request and the signatures no longer match.
"""

import json
from datetime import datetime
from uuid import UUID, uuid4

from cryptography import x509
from sqlalchemy import func, select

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
    ChangeRequestOut,
    FallbackCosign,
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
from app.formula.models import Base, ChangeRequestRow, FormulaRow, VersionRow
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
    ):
        self.db, self.identity, self.auth, self.decision = db, identity, auth, decision
        self.pki, self.signer, self.audit = pki, signer, audit
        self.clock, self.challenges, self.degraded = clock, challenges, degraded
        Base.metadata.create_all(db.engine)

    # ---- data -------------------------------------------------------------------------------

    def seed_demo(self) -> None:
        with self.db.session() as s:
            for formula_id, (name, params) in DEMO_FORMULAS.items():
                if s.get(FormulaRow, formula_id):
                    continue
                s.add(FormulaRow(formula_id=formula_id, name=name, active_version=1))
                s.add(
                    VersionRow(
                        formula_id=formula_id,
                        version=1,
                        parameters=json.dumps(
                            [dict(name=n, value=v, unit=u, critical=c) for n, v, u, c in params]
                        ),
                        created_at=self.clock.now(),
                    )
                )

    def _formula(self, s, formula_id: str) -> tuple[FormulaRow, list[dict]]:
        row = s.get(FormulaRow, formula_id)
        if row is None:
            raise NotFoundError(formula_id)
        version = s.get(VersionRow, (formula_id, row.active_version))
        return row, json.loads(version.parameters)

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

    def _log(self, outcome: str, actor: UUID, cr_id: str, formula_id: str, level: str) -> None:
        self.audit.append(
            AuditEventType.ADMIN_ACTION,
            str(actor),
            outcome,
            details={"change_request": cr_id, "formula": formula_id, "level": level},
        )

    @staticmethod
    def _new_version(s, formula: FormulaRow, params: list[dict], cr_id: str, now: datetime) -> int:
        formula.active_version += 1
        s.add(
            VersionRow(
                formula_id=formula.formula_id,
                version=formula.active_version,
                parameters=json.dumps(params),
                created_at=now,
                change_request_id=cr_id,
            )
        )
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
        self._log(
            "change_proposed" if level == "N3" else "change_applied",
            verified.subject_id,
            cr_id,
            formula_id,
            level,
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
        self._log("change_approved", verified.subject_id, cr_id, formula_id, "N4")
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
        if not (
            self.degraded.is_locked(signer.subject_id) or not self.decision.biometric.available()
        ):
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
        self.audit.append(
            AuditEventType.FALLBACK_EXCEPTION,
            str(signer.subject_id),
            "fallback_cosign",
            subject=str(cosigner.subject_id),
            reason=body.reason,
            details={"change_request": cr_id, "formula": formula_id, "qa_review": "required"},
        )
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
