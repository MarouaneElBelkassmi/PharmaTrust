"""In-memory state (one process; lost at restart). The default for tests and the demo."""

import threading
from collections import defaultdict, deque
from datetime import datetime
from uuid import UUID

WINDOW_SECONDS = 60


class MemorySessionBackend:
    def __init__(self):
        self._items: dict[str, tuple[UUID, datetime, str | None]] = {}
        self._lock = threading.Lock()

    def put(self, key, subject_id, expires_at, serial) -> None:
        with self._lock:
            self._items[key] = (subject_id, expires_at, serial)

    def get(self, key):
        with self._lock:
            return self._items.get(key)

    def delete(self, key) -> None:
        with self._lock:
            self._items.pop(key, None)


class MemoryAttemptTracker:
    def __init__(self):
        self._counts: dict[tuple[str, str], int] = {}
        self._locks: dict[str, datetime] = {}
        self._marks: dict[tuple[str, str], datetime] = {}
        self._mutex = threading.Lock()

    def mark(self, kind, subject, at):
        with self._mutex:
            previous = self._marks.get((kind, subject))
            self._marks[(kind, subject)] = at
            return previous

    def increment(self, kind, subject) -> int:
        with self._mutex:
            count = self._counts.get((kind, subject), 0) + 1
            self._counts[(kind, subject)] = count
            return count

    def reset(self, kind, subject) -> None:
        with self._mutex:
            self._counts.pop((kind, subject), None)

    def lock(self, subject, until) -> None:
        with self._mutex:
            self._locks[subject] = until

    def locked_until(self, subject):
        with self._mutex:
            return self._locks.get(subject)

    def unlock(self, subject) -> None:
        with self._mutex:
            self._locks.pop(subject, None)


class MemoryRateLimitBackend:
    """Sliding one-minute window per (client, group). Clients idle for a whole window are
    forgotten (swept at most once per window), so many one-off addresses cannot grow memory
    without bound."""

    def __init__(self):
        self._hits: dict[tuple[str, str], deque] = defaultdict(deque)
        self._mutex = threading.Lock()
        self._last_sweep = float("-inf")

    def _sweep(self, now: float) -> None:
        if now - self._last_sweep < WINDOW_SECONDS:
            return
        self._last_sweep = now
        for key in [
            k for k, hits in self._hits.items() if not hits or now - hits[-1] >= WINDOW_SECONDS
        ]:
            del self._hits[key]

    def tracked_clients(self) -> int:
        with self._mutex:
            return len({client for client, _ in self._hits})

    def hit(self, client, group, now, limit):
        with self._mutex:
            self._sweep(now)
            hits = self._hits[(client, group)]
            while hits and now - hits[0] >= WINDOW_SECONDS:
                hits.popleft()
            if len(hits) >= limit:
                return max(1, int(WINDOW_SECONDS - (now - hits[0])))
            hits.append(now)
            return None
