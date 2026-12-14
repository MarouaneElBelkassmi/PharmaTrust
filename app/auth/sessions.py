"""Server-side sessions. A session is valid only while its subject is ACTIVE."""

import hashlib
import secrets
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID

from app.contracts.common import LifecycleState, Role
from app.crypto.clock import Clock
from app.identity.service import IdentityService, SubjectNotFound


@dataclass(frozen=True)
class Principal:
    subject_id: UUID
    roles: frozenset[Role]
    certificate_serial: str | None = None


class SessionStore:
    def __init__(self, identity: IdentityService, clock: Clock, ttl_seconds: int):
        self._identity = identity
        self._clock = clock
        self._ttl = timedelta(seconds=ttl_seconds)
        self._sessions: dict[str, tuple[UUID, datetime, str | None]] = {}
        self._lock = threading.Lock()

    def issue(self, subject_id: UUID, *, certificate_serial: str | None = None):
        record = self._identity.get(subject_id)
        if record.state != LifecycleState.ACTIVE:
            raise ValueError("only an ACTIVE subject can open a session")
        token = secrets.token_urlsafe(32)
        expires_at = self._clock.now() + self._ttl
        with self._lock:
            # Only the hash of the token is kept in memory.
            self._sessions[hashlib.sha256(token.encode()).hexdigest()] = (
                subject_id,
                expires_at,
                certificate_serial,
            )
        return token, expires_at

    def resolve(self, token: str) -> Principal | None:
        key = hashlib.sha256(token.encode()).hexdigest()
        with self._lock:
            entry = self._sessions.get(key)
        if entry is None:
            return None
        subject_id, expires_at, serial = entry
        if self._clock.now() >= expires_at:
            with self._lock:
                self._sessions.pop(key, None)
            return None
        try:
            record = self._identity.get(subject_id)
        except SubjectNotFound:
            return None
        if record.state != LifecycleState.ACTIVE:
            return None
        return Principal(subject_id, frozenset(record.roles), serial)
