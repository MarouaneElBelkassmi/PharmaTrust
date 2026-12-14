"""Degraded-scenario policy.

- 3 consecutive biometric refusals: biometrics are LOCKED for a while (default 15 min). The
  person keeps their certificate, so the non-biometric alternative stays available.
- A presentation attack (failed PAD): the account is SUSPENDED at once and sec_admin is alerted
  through an ATTACK_ALERT audit event. Reactivation is a sec_admin decision.
- 3 consecutive wrong PINs: treated as PIN guessing, the account is SUSPENDED.
- Bad captures (acquisition errors) never count: they are not a decision on the person.

In memory, one process (limit): a multi-instance deployment needs shared state.
"""

import threading
from datetime import datetime, timedelta
from uuid import UUID

from app.audit.log import AuditLog
from app.contracts.audit import AuditEventType
from app.contracts.common import LifecycleState
from app.crypto.clock import Clock
from app.identity.service import IdentityService, IllegalTransition


class DegradedPolicy:
    def __init__(
        self,
        identity: IdentityService,
        audit: AuditLog,
        clock: Clock,
        max_attempts: int,
        lockout_seconds: int,
    ):
        self.identity, self.audit, self.clock = identity, audit, clock
        self.max_attempts, self.lockout = max_attempts, timedelta(seconds=lockout_seconds)
        self._failures: dict[UUID, int] = {}
        self._pin_failures: dict[UUID, int] = {}
        self._locked_until: dict[UUID, datetime] = {}
        self._mutex = threading.Lock()

    def is_locked(self, subject_id: UUID) -> bool:
        with self._mutex:
            until = self._locked_until.get(subject_id)
            if until is None:
                return False
            if self.clock.now() < until:
                return True
            del self._locked_until[subject_id]
            return False

    def record(self, subject_id: UUID, outcome) -> None:
        """Called with every biometric decision (outcome.cause is internal)."""
        cause = outcome.cause
        if cause == "accepted":
            with self._mutex:
                self._failures.pop(subject_id, None)
        elif cause == "pad_failed":
            self.suspend_for_attack(subject_id, "presentation_attack_suspected")
        elif cause == "below_threshold":
            with self._mutex:
                count = self._failures.get(subject_id, 0) + 1
                locked = count >= self.max_attempts
                self._failures[subject_id] = 0 if locked else count
                if locked:
                    self._locked_until[subject_id] = self.clock.now() + self.lockout
            if locked:
                self.audit.append(
                    AuditEventType.AUTH_ATTEMPT,
                    str(subject_id),
                    "biometric_locked",
                    subject=str(subject_id),
                    details={"minutes": int(self.lockout.total_seconds() // 60)},
                )

    def pin_failure(self, subject_id: UUID) -> None:
        with self._mutex:
            count = self._pin_failures.get(subject_id, 0) + 1
            reached = count >= self.max_attempts
            self._pin_failures[subject_id] = 0 if reached else count
        if reached:
            self.suspend_for_attack(subject_id, "pin_guessing_suspected")

    def pin_success(self, subject_id: UUID) -> None:
        with self._mutex:
            self._pin_failures.pop(subject_id, None)

    def suspend_for_attack(self, subject_id: UUID, cause: str) -> None:
        self.audit.append(
            AuditEventType.ATTACK_ALERT,
            "system",
            cause,
            subject=str(subject_id),
            details={"action": "account_suspended"},
        )
        try:
            self.identity.transition(
                subject_id, LifecycleState.SUSPENDED, actor="system", reason=cause
            )
        except IllegalTransition:
            pass  # already suspended or revoked
