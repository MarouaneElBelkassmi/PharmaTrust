"""Degraded-scenario policy.

- 3 consecutive biometric refusals: biometrics are LOCKED for a while (default 15 min). The
  person keeps their certificate, so the non-biometric alternative stays available.
- A presentation attack (failed PAD, A4): the PAD is an unvalidated heuristic, so one failure may
  be an honest user (reflections, lighting, blur). It LOCKS biometrics like 3 refusals do (the
  certificate + PIN alternative stays available) and raises an ATTACK_ALERT. A SECOND failure
  within PAD_REPEAT_WINDOW_SECONDS (24 h) SUSPENDS the account (ATTACK_ALERT again);
  reactivation is a sec_admin decision and clears the lock.
- 3 consecutive wrong PINs: treated as PIN guessing, the account is SUSPENDED.
- Bad captures (acquisition errors) never count: they are not a decision on the person.

Counters and lockouts live in an AttemptTracker: in memory by default, or in the shared state
database (PHARMATRUST_STATE_DB_URL), where they survive a restart and are shared by instances.
"""

from datetime import timedelta
from uuid import UUID

from app.audit.log import AuditLog
from app.contracts.audit import AuditEventType
from app.contracts.common import LifecycleState
from app.crypto.clock import Clock
from app.identity.service import IdentityService, IllegalTransition
from app.state import AttemptTracker
from app.state.memory import MemoryAttemptTracker

BIOMETRIC, PIN, PAD = "biometric_refusal", "wrong_pin", "pad_failure"


class DegradedPolicy:
    def __init__(
        self,
        identity: IdentityService,
        audit: AuditLog,
        clock: Clock,
        max_attempts: int,
        lockout_seconds: int,
        tracker: AttemptTracker | None = None,
        pad_repeat_window_seconds: int = 86_400,
    ):
        self.identity, self.audit, self.clock = identity, audit, clock
        self.max_attempts, self.lockout = max_attempts, timedelta(seconds=lockout_seconds)
        self.tracker = tracker or MemoryAttemptTracker()
        self.pad_window = timedelta(seconds=pad_repeat_window_seconds)

    def is_locked(self, subject_id: UUID) -> bool:
        until = self.tracker.locked_until(str(subject_id))
        if until is None:
            return False
        if self.clock.now() < until:
            return True
        self.tracker.unlock(str(subject_id))
        return False

    def record(self, subject_id: UUID, outcome) -> None:
        """Called with every biometric decision (outcome.cause is internal)."""
        cause = outcome.cause
        if cause == "accepted":
            self.tracker.reset(BIOMETRIC, str(subject_id))
        elif cause == "pad_failed":
            self.presentation_attack(subject_id)
        elif cause == "below_threshold":
            locked = self.tracker.increment(BIOMETRIC, str(subject_id)) >= self.max_attempts
            if locked:
                self.tracker.reset(BIOMETRIC, str(subject_id))
                self.tracker.lock(str(subject_id), self.clock.now() + self.lockout)
                self.audit.append(
                    AuditEventType.AUTH_ATTEMPT,
                    str(subject_id),
                    "biometric_locked",
                    subject=str(subject_id),
                    details={"minutes": int(self.lockout.total_seconds() // 60)},
                )

    def pin_failure(self, subject_id: UUID) -> None:
        if self.tracker.increment(PIN, str(subject_id)) >= self.max_attempts:
            self.tracker.reset(PIN, str(subject_id))
            self.suspend_for_attack(subject_id, "pin_guessing_suspected")

    def pin_success(self, subject_id: UUID) -> None:
        self.tracker.reset(PIN, str(subject_id))

    def presentation_attack(self, subject_id: UUID) -> None:
        """First failure: lock + alert. Repeat within the window: suspend + alert."""
        now = self.clock.now()
        previous = self.tracker.mark(PAD, str(subject_id), now)
        self.tracker.reset(BIOMETRIC, str(subject_id))
        self.tracker.lock(str(subject_id), now + self.lockout)
        if previous is not None and now - previous <= self.pad_window:
            self.suspend_for_attack(subject_id, "presentation_attack_suspected")
            return
        self.audit.append(
            AuditEventType.ATTACK_ALERT,
            "system",
            "presentation_attack_suspected",
            subject=str(subject_id),
            details={"action": "biometric_locked"},
        )

    def clear_lock(self, subject_id: UUID) -> None:
        """A sec_admin reactivation (identity checked on site) lifts the biometric lock."""
        self.tracker.unlock(str(subject_id))
        self.tracker.reset(BIOMETRIC, str(subject_id))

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
