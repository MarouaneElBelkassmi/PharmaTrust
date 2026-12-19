"""One-time challenges: random nonce, 60 s validity, single use.

Issuing is unauthenticated, so the store is BOUNDED (A11): each client may hold a limited number
of active challenges, and the total number kept is capped. Every issue sweeps finished
challenges; expired or used ones are kept for a short grace period (so a late replay is still
logged as such) but are evicted first when the store is full. Over the cap: ChallengeLimitReached
(HTTP 429, same body as the rate limiter).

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
MAX_LIVENESS_PROMPTS = 3  # stored comma-joined in a 32-character column


def check_liveness_prompts(prompts: int) -> int:
    if not 1 <= prompts <= MAX_LIVENESS_PROMPTS:
        raise ValueError(f"liveness prompts must be between 1 and {MAX_LIVENESS_PROMPTS}")
    return prompts


def draw_liveness(prompts: int) -> list[str]:
    """A19: each head turn is drawn independently, so n prompts give 2^n sequences (alternating
    turns would give only 2, whatever n)."""
    return [secrets.choice(LIVENESS_INSTRUCTIONS) for _ in range(check_liveness_prompts(prompts))]


def liveness_for(purpose: str, prompts: int) -> str | None:
    """Stored form: the sequence joined by commas (None outside N3/N4)."""
    return ",".join(draw_liveness(prompts)) if purpose in BIOMETRIC_PURPOSES else None


def liveness_sequence(stored: str | None) -> list[str]:
    return stored.split(",") if stored else []


GRACE_TTLS = 10  # finished challenges are remembered this many lifetimes (replay diagnosis)


class ChallengeLimitReached(Exception):
    """Too many active challenges for this client, or in total."""


@dataclass
class Challenge:
    challenge_id: str
    nonce_b64: str
    purpose: str
    expires_at: datetime
    liveness_instruction: str | None
    used: bool = False
    client: str = "unknown"


class ChallengeStore:
    def __init__(
        self,
        clock: Clock,
        ttl_seconds: int,
        *,
        max_active: int = 10_000,
        max_per_client: int = 30,
        liveness_prompts: int = 1,
    ):
        self.liveness_prompts = check_liveness_prompts(liveness_prompts)
        self._clock = clock
        self._ttl = timedelta(seconds=ttl_seconds)
        self.max_active, self.max_per_client = max_active, max_per_client
        self._items: dict[str, Challenge] = {}
        self._lock = threading.Lock()

    def _finished(self, challenge: Challenge, now: datetime) -> bool:
        return challenge.used or now >= challenge.expires_at

    def _sweep(self, now: datetime, *, evict_finished: bool) -> None:
        """Forget old challenges; under pressure, every finished one (caller holds the lock)."""
        for key, c in list(self._items.items()):
            too_old = now > c.expires_at + GRACE_TTLS * self._ttl
            if too_old or (evict_finished and self._finished(c, now)):
                del self._items[key]

    def issue(self, purpose: str, client: str = "unknown") -> Challenge:
        now = self._clock.now()
        with self._lock:
            self._sweep(now, evict_finished=False)
            active = sum(
                1 for c in self._items.values() if c.client == client and not self._finished(c, now)
            )
            if active >= self.max_per_client:
                raise ChallengeLimitReached("per_client")
            if len(self._items) >= self.max_active:
                self._sweep(now, evict_finished=True)
                if len(self._items) >= self.max_active:
                    raise ChallengeLimitReached("global")
            challenge = Challenge(
                challenge_id=secrets.token_urlsafe(16),
                nonce_b64=b64e(secrets.token_bytes(32)),
                purpose=purpose,
                expires_at=now + self._ttl,
                liveness_instruction=liveness_for(purpose, self.liveness_prompts),
                client=client,
            )
            self._items[challenge.challenge_id] = challenge
        return challenge

    def size(self) -> int:
        with self._lock:
            return len(self._items)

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
