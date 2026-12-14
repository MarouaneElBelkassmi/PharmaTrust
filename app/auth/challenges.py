"""One-time challenges: random nonce, 60 s validity, single use.

In memory, so one process only: a multi-instance deployment needs a shared store (limit).
"""

import secrets
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta

from app.crypto.clock import Clock
from app.crypto.ecdsa import b64e

LIVENESS_INSTRUCTIONS = ("turn_left", "turn_right")
BIOMETRIC_PURPOSES = {"N3", "N4"}


@dataclass
class Challenge:
    challenge_id: str
    nonce_b64: str
    purpose: str
    expires_at: datetime
    liveness_instruction: str | None
    used: bool = False


class ChallengeStore:
    def __init__(self, clock: Clock, ttl_seconds: int):
        self._clock = clock
        self._ttl = timedelta(seconds=ttl_seconds)
        self._items: dict[str, Challenge] = {}
        self._lock = threading.Lock()

    def issue(self, purpose: str) -> Challenge:
        now = self._clock.now()
        challenge = Challenge(
            challenge_id=secrets.token_urlsafe(16),
            nonce_b64=b64e(secrets.token_bytes(32)),
            purpose=purpose,
            expires_at=now + self._ttl,
            liveness_instruction=(
                secrets.choice(LIVENESS_INSTRUCTIONS) if purpose in BIOMETRIC_PURPOSES else None
            ),
        )
        with self._lock:
            for key in [k for k, c in self._items.items() if now > c.expires_at + 10 * self._ttl]:
                del self._items[key]  # forget old challenges
            self._items[challenge.challenge_id] = challenge
        return challenge

    def peek(self, challenge_id: str) -> Challenge | None:
        with self._lock:
            return self._items.get(challenge_id)

    def consume(self, challenge_id: str) -> tuple[Challenge | None, str]:
        """Burn the challenge on first use: (challenge, 'ok'|'unknown'|'reused'|'expired')."""
        with self._lock:
            challenge = self._items.get(challenge_id)
            if challenge is None:
                return None, "unknown"
            if challenge.used:
                return challenge, "reused"
            challenge.used = True  # burned even if the attempt later fails
        if self._clock.now() >= challenge.expires_at:
            return challenge, "expired"
        return challenge, "ok"
