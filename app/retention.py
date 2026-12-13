"""Retention: references expire at the end of a person's authorisation (Privacy by Default)."""

from uuid import UUID

from app.contracts.common import LifecycleState


def run_expiry(services) -> list[UUID]:
    """Revoke every person whose authorisation ended: certificate revoked, template keys destroyed.

    Meant to run daily (cron or scheduler). Returns the revoked subject IDs.
    """
    today = services.clock.now().date()
    revoked = []
    for subject_id in services.identity.expired(today):
        services.identity.transition(
            subject_id, LifecycleState.REVOKED, actor="system", reason="authorisation ended"
        )
        revoked.append(subject_id)
    return revoked
