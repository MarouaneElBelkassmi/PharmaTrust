"""Short-lived security state: one-time challenges, sessions, attempt counters and lockouts,
rate-limit windows (A3).

Each kind of state has one interface and two implementations:
- in memory (default: tests, demo, a single process);
- SQL (`PHARMATRUST_STATE_DB_URL`): survives a restart and is shared by every instance. No extra
  service is needed (SQLite file for one host, PostgreSQL for several).
Challenge consumption is atomic in the database (conditional UPDATE), so two instances can never
both accept the same single-use challenge. Sessions store only the SHA-256 of the token.
"""

from datetime import datetime
from typing import Protocol
from uuid import UUID


class SessionBackend(Protocol):
    def put(self, key: str, subject_id: UUID, expires_at: datetime, serial: str | None) -> None: ...
    def get(self, key: str) -> tuple[UUID, datetime, str | None] | None: ...
    def delete(self, key: str) -> None: ...


class AttemptTracker(Protocol):
    """Per-person counters (biometric refusals, wrong PINs...) and biometric lockouts."""

    def increment(self, kind: str, subject: str) -> int: ...
    def reset(self, kind: str, subject: str) -> None: ...
    def lock(self, subject: str, until: datetime) -> None: ...
    def locked_until(self, subject: str) -> datetime | None: ...
    def unlock(self, subject: str) -> None: ...
    def mark(self, kind: str, subject: str, at: datetime) -> datetime | None:
        """Record that `kind` happened now; return the previous time it happened (or None)."""
        ...


class RateLimitBackend(Protocol):
    """Implementations forget clients idle for a whole window (tracked_clients())."""

    def hit(self, client: str, group: str, now: float, limit: int) -> int | None:
        """Record a request; None if allowed, else the Retry-After in seconds (not recorded)."""
        ...

    def tracked_clients(self) -> int:
        """Distinct clients still remembered (idle ones are swept once per window)."""
        ...
