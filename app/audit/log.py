"""Append-only, hash-chained audit log with signed checkpoints.

- Each event stores the hash of the previous one: editing or deleting a line breaks the chain.
- A checkpoint event signs the head hash with the audit key. An attacker who rewrites the whole
  chain still cannot re-sign, so verification fails on the checkpoint.
- Events hold decisions and pseudonymous IDs only (hard rule 4).

Known limit: events deleted from the tail, after the last checkpoint, cannot be detected by
the log alone. A real deployment anchors checkpoints on another host or write-once storage.
"""

import json
import threading
from collections.abc import Mapping
from datetime import datetime
from typing import Any, Protocol
from uuid import UUID, uuid4

from sqlalchemy import select

from app.audit.models import AuditRow, Base
from app.contracts.audit import AuditEvent, AuditEventType, ChainVerification
from app.crypto.clock import Clock
from app.crypto.ecdsa import b64d, b64e, canonical_json, sha256_hex
from app.db import Database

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
    def __init__(self, db: Database, clock: Clock, signer: Signer, checkpoint_every: int = 50):
        self.db = db
        self.clock = clock
        self.signer = signer
        self.checkpoint_every = checkpoint_every
        self._lock = threading.RLock()
        self._since_checkpoint = 0
        Base.metadata.create_all(db.engine)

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
            with self.db.session() as s:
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
        return ChainVerification(
            valid=True,
            checked_events=checked,
            first_broken_seq=None,
            last_checkpoint_seq=last_checkpoint,
        )

    def _checkpoint_is_valid(self, row: AuditRow, hashes: dict[int, str]) -> bool:
        try:
            details = json.loads(row.details)
            signed_ok = self.signer.verify(
                details["head_hash"].encode(), b64d(details["signature"])
            )
        except (KeyError, ValueError, TypeError):
            return False
        return signed_ok and hashes.get(details["upto_seq"]) == details["head_hash"]
