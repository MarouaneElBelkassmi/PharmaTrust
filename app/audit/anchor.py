"""Audit anchor: an append-only record of the log head, kept OUTSIDE the audit database (A7).

After each event is committed, one JSON line {seq, hash} is appended (checkpoints add their
signature). `AuditLog.verify()` then knows how far the log went: events deleted from the tail,
which the hash chain alone cannot see, show up as anchored sequence numbers missing from the DB.

Hashes only: no actor, subject, outcome or detail. Put the file on another disk, a write-once
volume or, better, another host (out of scope here): an attacker who can edit both the database
and the anchor can still truncate the log.
"""

import json
import os
import threading
from pathlib import Path


class AuditAnchor:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def record(self, seq: int, head_hash: str, **checkpoint) -> None:
        line = {"seq": seq, "hash": head_hash, **checkpoint}
        with self._lock, open(self.path, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(line, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def head(self) -> tuple[int, str] | None:
        """Highest anchored (seq, hash). Lines may interleave when several instances write."""
        if not self.path.exists():
            return None
        best = None
        with open(self.path, encoding="utf-8") as handle:
            for raw in handle:
                try:
                    line = json.loads(raw)
                    seq, head_hash = int(line["seq"]), str(line["hash"])
                except (ValueError, KeyError, TypeError):
                    continue  # a torn last line after a crash: ignore it
                if best is None or seq > best[0]:
                    best = (seq, head_hash)
        return best
