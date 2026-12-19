"""Server-side sessions. A session is valid only while its subject is ACTIVE.

Only the SHA-256 of the token is stored, in memory or in the shared state database (A3).
"""

import hashlib
import secrets
from dataclasses import dataclass
from uuid import UUID

from app.contracts.common import LifecycleState, Role
from app.crypto.clock import Clock
from app.identity.service import IdentityService, SubjectNotFound
from app.state import SessionBackend
from app.state.memory import MemorySessionBackend


@dataclass(frozen=True)
class Principal:
    subject_id: UUID
    roles: frozenset[Role]
    certificate_serial: str | None = None


def _key(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class SessionStore:
    def __init__(
        self,
        identity: IdentityService,
        clock: Clock,
        ttl_seconds: int,
        backend: SessionBackend | None = None,
    ):
        from datetime import timedelta

        self._identity = identity
        self._clock = clock
        self._ttl = timedelta(seconds=ttl_seconds)
        self._backend = backend or MemorySessionBackend()

    def issue(self, subject_id: UUID, *, certificate_serial: str | None = None):
        record = self._identity.get(subject_id)
        if record.state != LifecycleState.ACTIVE:
            raise ValueError("only an ACTIVE subject can open a session")
        token = secrets.token_urlsafe(32)
        expires_at = self._clock.now() + self._ttl
        self._backend.put(_key(token), subject_id, expires_at, certificate_serial)
        return token, expires_at

    def resolve(self, token: str) -> Principal | None:
        key = _key(token)
        entry = self._backend.get(key)
        if entry is None:
            return None
        subject_id, expires_at, serial = entry
        if self._clock.now() >= expires_at:
            self._backend.delete(key)
            return None
        try:
            record = self._identity.get(subject_id)
        except SubjectNotFound:
            return None
        if record.state != LifecycleState.ACTIVE:
            return None
        return Principal(subject_id, frozenset(record.roles), serial)
