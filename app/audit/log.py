"""Append-only, hash-chained audit log with signed checkpoints.

- Each event stores the hash of the previous one: editing or deleting a line breaks the chain.
- A checkpoint event signs the head hash with the audit key. An attacker who rewrites the whole
  chain still cannot re-sign, so verification fails on the checkpoint.
- Events hold decisions and pseudonymous IDs only (hard rule 4).

- Tail truncation (A7): the chain alone cannot see events deleted from the tail. With an
  anchor (PHARMATRUST_AUDIT_ANCHOR_PATH, app/audit/anchor.py) every committed head is also
  recorded outside the database, and verify() reports anchored events missing from the DB.
  Without an anchor this remains a known limit.
"""

import json
import threading
from collections.abc import Mapping
from datetime import datetime
from typing import Any, Protocol
from uuid import UUID, uuid4

from sqlalchemy import select

from app.audit.alerts import deliver
from app.audit.anchor import AuditAnchor
from app.audit.guard import install_append_only_guard
from app.audit.models import AuditRow, Base
from app.contracts.audit import AuditEvent, AuditEventType, ChainVerification
from app.crypto.clock import Clock
from app.crypto.ecdsa import b64d, b64e, canonical_json, sha256_hex
from app.db import Database, serialise

GENESIS_HASH = "0" * 64
CHAINED_FIELDS = (
    "seq",
    "event_id",
    "ts",
    "type",
    "actor",
    "subject",
    "outcome",
    "reason",
    "details",
    "prev_hash",
)


class Signer(Protocol):
    def sign(self, data: bytes) -> bytes: ...
    def verify(self, data: bytes, signature: bytes) -> bool: ...


def compute_hash(fields: Mapping[str, Any]) -> str:
    payload = {name: fields[name] for name in CHAINED_FIELDS}
    if isinstance(payload["details"], str):
        payload["details"] = json.loads(payload["details"])
    return sha256_hex(canonical_json(payload))


def _event(row: AuditRow) -> AuditEvent:
    return AuditEvent(
        seq=row.seq,
        event_id=UUID(row.event_id),
        ts=datetime.fromisoformat(row.ts),
        type=AuditEventType(row.type),
        actor=row.actor,
        subject=row.subject,
        outcome=row.outcome,
        reason=row.reason,
        details=json.loads(row.details),
        prev_hash=row.prev_hash,
        hash=row.hash,
    )


class AuditLog:
    def __init__(
        self,
        db: Database,
        clock: Clock,
        signer: Signer,
        checkpoint_every: int = 50,
        *,
        anchor_path=None,
    ):
        self.db = db
        self.anchor = AuditAnchor(anchor_path) if anchor_path else None
        self.clock = clock
        self.signer = signer
        self.checkpoint_every = checkpoint_every
        self._lock = threading.RLock()
        self._since_checkpoint = 0
        # Called with an AlertMessage after every ATTACK_ALERT (app log, webhook, e-mail).
        self.alert_hooks: list = []
        Base.metadata.create_all(db.engine)
        install_append_only_guard(db.engine)  # improvements 3.3
        if self.anchor is not None:
            self._start_anchor()

    def _start_anchor(self) -> None:
        """An empty anchor is normal only before anchoring ever started. `audit_anchor_started`
        marks that start in the chain itself, so an anchor deleted later is never mistaken for
        a first start: it raises an ATTACK_ALERT (and anchoring resumes from there)."""
        if self.anchor.head() is not None:
            return
        with self.db.session() as s:
            started = s.scalars(
                select(AuditRow.seq).where(AuditRow.outcome == "audit_anchor_started").limit(1)
            ).first()
        if started is not None:
            self.append(
                AuditEventType.ATTACK_ALERT,
                "system",
                "audit_anchor_missing",
                details={"anchor_started_at_seq": started},
            )
        else:
            self.append(AuditEventType.ADMIN_ACTION, "system", "audit_anchor_started")

    def append(
        self,
        type: AuditEventType,  # noqa: A002 - field name of the event contract
        actor: str,
        outcome: str,
        *,
        subject: str | None = None,
        reason: str | None = None,
        details: dict[str, str | int | bool] | None = None,
    ) -> AuditEvent:
        event = self._append(type, actor, outcome, subject, reason, details or {})
        if type == AuditEventType.ATTACK_ALERT:
            deliver(self.alert_hooks, event)
        with self._lock:
            self._since_checkpoint += 1
            if self._since_checkpoint >= self.checkpoint_every:
                self.checkpoint()
        return event

    def _append(self, type, actor, outcome, subject, reason, details) -> AuditEvent:  # noqa: A002
        with self._lock:
            # Validates the event (no score, no raw data) before anything is written.
            AuditEvent(
                seq=1,
                event_id=uuid4(),
                ts=self.clock.now(),
                type=type,
                actor=actor,
                subject=subject,
                outcome=outcome,
                reason=reason,
                details=details,
                prev_hash=GENESIS_HASH,
                hash=GENESIS_HASH,
            )
            event = self._insert(type, actor, outcome, subject, reason, details)
            if self.anchor is not None:  # after the commit: a crash can only make it lag
                extra = {}
                if type == AuditEventType.CHECKPOINT:
                    extra = {
                        "checkpoint": True,
                        "upto_seq": details["upto_seq"],
                        "signature": details["signature"],
                    }
                self.anchor.record(event.seq, event.hash, **extra)
            return event

    def _insert(self, type, actor, outcome, subject, reason, details) -> AuditEvent:  # noqa: A002
        with self._lock:
            with self.db.session() as s:
                serialise(s, "audit-chain")  # one writer at a time, across instances (3.1)
                last = s.scalars(select(AuditRow).order_by(AuditRow.seq.desc()).limit(1)).first()
                seq = (last.seq if last else 0) + 1
                fields = {
                    "seq": seq,
                    "event_id": str(uuid4()),
                    "ts": self.clock.now().isoformat(),
                    "type": type.value,
                    "actor": actor,
                    "subject": subject,
                    "outcome": outcome,
                    "reason": reason,
                    "details": details,
                    "prev_hash": last.hash if last else GENESIS_HASH,
                }
                fields["hash"] = compute_hash(fields)
                row = AuditRow(**{**fields, "details": json.dumps(details, sort_keys=True)})
                s.add(row)
                s.flush()
                return _event(row)

    def checkpoint(self) -> AuditEvent:
        """Sign the current head hash and record it as an event."""
        with self._lock:
            with self.db.session() as s:
                head = s.scalars(select(AuditRow).order_by(AuditRow.seq.desc()).limit(1)).first()
                upto, head_hash = (head.seq, head.hash) if head else (0, GENESIS_HASH)
            signature = b64e(self.signer.sign(head_hash.encode()))
            self._since_checkpoint = 0
            return self._append(
                AuditEventType.CHECKPOINT,
                "audit-service",
                "signed",
                None,
                None,
                {"upto_seq": upto, "head_hash": head_hash, "signature": signature},
            )

    def events(
        self,
        *,
        since_seq: int = 0,
        limit: int = 100,
        type: AuditEventType | None = None,  # noqa: A002
        involving: str | None = None,
    ) -> list[AuditEvent]:
        with self.db.session() as s:
            query = select(AuditRow).where(AuditRow.seq > since_seq)
            if type is not None:
                query = query.where(AuditRow.type == type.value)
            if involving is not None:
                query = query.where((AuditRow.actor == involving) | (AuditRow.subject == involving))
            rows = s.scalars(query.order_by(AuditRow.seq).limit(limit)).all()
            return [_event(r) for r in rows]

    def details_of(self, outcomes: set[str]) -> list[dict]:
        """The details of every event with one of these outcomes, oldest first."""
        with self.db.session() as s:
            rows = s.scalars(
                select(AuditRow.details)
                .where(AuditRow.outcome.in_(sorted(outcomes)))
                .order_by(AuditRow.seq)
            ).all()
        return [json.loads(d) for d in rows]

    def stats(self) -> dict:
        """Counts for the auditor: alerts by cause, biometric lockouts, suspensions."""
        with self.db.session() as s:
            rows = s.execute(
                select(AuditRow.type, AuditRow.outcome, AuditRow.details).where(
                    AuditRow.type.in_(
                        [
                            AuditEventType.ATTACK_ALERT.value,
                            AuditEventType.AUTH_ATTEMPT.value,
                            AuditEventType.LIFECYCLE_TRANSITION.value,
                        ]
                    )
                )
            ).all()
        by_cause: dict[str, int] = {}
        lockouts = suspensions = 0
        for kind, outcome, _details in rows:
            if kind == AuditEventType.ATTACK_ALERT.value:
                by_cause[outcome] = by_cause.get(outcome, 0) + 1
            elif kind == AuditEventType.AUTH_ATTEMPT.value and outcome == "biometric_locked":
                lockouts += 1
            elif kind == AuditEventType.LIFECYCLE_TRANSITION.value and outcome == "suspended":
                suspensions += 1
        return {
            "attack_alerts": sum(by_cause.values()),
            "alerts_by_cause": by_cause,
            "biometric_lockouts": lockouts,
            "suspensions": suspensions,
        }

    def verify(self) -> ChainVerification:
        prev, expected_seq, checked, last_checkpoint = GENESIS_HASH, 1, 0, None
        hashes = {0: GENESIS_HASH}
        with self.db.session() as s:
            rows = s.scalars(select(AuditRow).order_by(AuditRow.seq)).all()
        for row in rows:
            checked += 1
            broken = ChainVerification(
                valid=False,
                checked_events=checked,
                first_broken_seq=None,
                last_checkpoint_seq=last_checkpoint,
            )
            if row.seq != expected_seq:
                return broken.model_copy(update={"first_broken_seq": expected_seq})
            fields = {name: getattr(row, name) for name in (*CHAINED_FIELDS, "hash")}
            if row.prev_hash != prev or compute_hash(fields) != row.hash:
                return broken.model_copy(update={"first_broken_seq": row.seq})
            hashes[row.seq] = row.hash
            if row.type == AuditEventType.CHECKPOINT.value:
                if not self._checkpoint_is_valid(row, hashes):
                    return broken.model_copy(update={"first_broken_seq": row.seq})
                last_checkpoint = row.seq
            prev, expected_seq = row.hash, row.seq + 1
        result = ChainVerification(
            valid=True,
            checked_events=checked,
            first_broken_seq=None,
            last_checkpoint_seq=last_checkpoint,
        )
        return self._compare_with_anchor(result, hashes)

    def _compare_with_anchor(self, result: ChainVerification, hashes: dict) -> ChainVerification:
        """Events recorded in the anchor must still be in the DB, with the same hash."""
        if self.anchor is None:
            return result
        head = self.anchor.head()
        if head is None:  # anchoring started at init: an empty anchor means it was deleted
            if not hashes:
                return result
            return result.model_copy(update={"valid": False, "anchor_missing": True})
        anchor_seq, anchor_hash = head
        result = result.model_copy(update={"anchor_seq": anchor_seq})
        db_head = max(hashes)
        if anchor_seq > db_head:
            return result.model_copy(
                update={"valid": False, "truncated": True, "first_broken_seq": db_head + 1}
            )
        if hashes.get(anchor_seq) != anchor_hash:
            return result.model_copy(update={"valid": False, "first_broken_seq": anchor_seq})
        return result

    def _checkpoint_is_valid(self, row: AuditRow, hashes: dict[int, str]) -> bool:
        try:
            details = json.loads(row.details)
            signed_ok = self.signer.verify(
                details["head_hash"].encode(), b64d(details["signature"])
            )
        except (KeyError, ValueError, TypeError):
            return False
        return signed_ok and hashes.get(details["upto_seq"]) == details["head_hash"]
