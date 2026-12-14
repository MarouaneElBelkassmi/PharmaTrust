"""Verification of signed proofs: challenge, certificate, request hash, signature, subject.

The user signs `nonce|timestamp_ms|request_hash` with their ECDSA P-256 key. Every refusal
raises the same AuthRefused; the precise cause goes to the audit log only.
"""

import hmac
from dataclasses import dataclass
from uuid import UUID

from app.audit.log import AuditLog
from app.auth.challenges import ChallengeStore
from app.contracts.audit import AuditEventType
from app.contracts.auth import SignedProof
from app.contracts.common import LifecycleState, Role
from app.crypto.clock import Clock
from app.crypto.ecdsa import b64d, verify_raw
from app.identity.service import IdentityService, SubjectNotFound
from app.pki.ca import CertificateAuthority, CertificateRefused


class AuthRefused(Exception):
    """Authentication refused. The cause is internal and logged, never sent to the client."""

    def __init__(self, cause: str):
        super().__init__(cause)
        self.cause = cause


@dataclass(frozen=True)
class VerifiedProof:
    subject_id: UUID
    roles: tuple[Role, ...]
    certificate_serial: str
    message: bytes
    signature: bytes


def proof_message(nonce_b64: str, timestamp_ms: int, request_hash: str) -> bytes:
    return f"{nonce_b64}|{timestamp_ms}|{request_hash}".encode()


class AuthService:
    def __init__(
        self,
        challenges: ChallengeStore,
        pki: CertificateAuthority,
        identity: IdentityService,
        audit: AuditLog,
        clock: Clock,
        ttl_seconds: int,
    ):
        self.challenges, self.pki, self.identity = challenges, pki, identity
        self.audit, self.clock, self.ttl = audit, clock, ttl_seconds

    def _refuse(self, cause: str, actor: str = "anonymous", *, replay: bool = False):
        kind = AuditEventType.REPLAY_REJECTED if replay else AuditEventType.AUTH_ATTEMPT
        self.audit.append(kind, actor, "refused", details={"cause": cause})
        raise AuthRefused(cause)

    def verify_proof(
        self, proof: SignedProof, *, purpose: str, expected_request_hash: str
    ) -> VerifiedProof:
        challenge, status = self.challenges.consume(proof.challenge_id)
        if status == "unknown":
            self._refuse("unknown_challenge")
        if status == "reused":
            self._refuse("challenge_reused", replay=True)
        if status == "expired":
            self._refuse("expired_challenge", replay=True)
        if challenge.purpose != purpose:
            self._refuse("wrong_purpose")
        try:
            certificate = self.pki.verify(proof.certificate_serial)
        except CertificateRefused as exc:
            self._refuse(exc.cause)
        actor = str(certificate.subject_id)
        if not hmac.compare_digest(proof.request_hash, expected_request_hash):
            self._refuse("request_hash_mismatch", actor)
        timestamp_ms = round(proof.timestamp.timestamp() * 1000)
        if abs(self.clock.now().timestamp() * 1000 - timestamp_ms) > self.ttl * 1000:
            self._refuse("stale_timestamp", actor)
        message = proof_message(challenge.nonce_b64, timestamp_ms, proof.request_hash)
        try:
            signature = b64d(proof.signature_b64)
        except ValueError:
            self._refuse("bad_signature", actor)
        if not verify_raw(certificate.public_key, message, signature):
            self._refuse("bad_signature", actor)
        try:
            record = self.identity.get(certificate.subject_id)
        except SubjectNotFound:
            self._refuse("subject_not_active", actor)
        if record.state != LifecycleState.ACTIVE:
            self._refuse("subject_not_active", actor)
        self.audit.append(
            AuditEventType.AUTH_ATTEMPT, actor, "accepted", details={"purpose": purpose}
        )
        return VerifiedProof(
            record.subject_id, record.roles, certificate.serial, message, signature
        )
