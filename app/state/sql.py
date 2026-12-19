"""SQL implementations of the state interfaces (see app/state/__init__.py)."""

import secrets
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import delete, func, or_, select, update

from app.auth.challenges import (
    GRACE_TTLS,
    Challenge,
    ChallengeLimitReached,
    check_liveness_prompts,
    liveness_for,
)
from app.crypto.clock import Clock
from app.crypto.ecdsa import b64e
from app.db import Database, serialise, upsert_insert
from app.state.memory import WINDOW_SECONDS
from app.state.models import (
    AttemptRow,
    Base,
    ChallengeRow,
    LockRow,
    MarkRow,
    RateHitRow,
    SessionRow,
)


def _ts(moment: datetime) -> float:
    return moment.timestamp()


def _dt(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, UTC)


class SqlChallengeStore:
    """Same contract as app.auth.challenges.ChallengeStore, shared by every instance."""

    def __init__(
        self,
        db: Database,
        clock: Clock,
        ttl_seconds: int,
        *,
        max_active: int = 10_000,
        max_per_client: int = 30,
        liveness_prompts: int = 1,
    ):
        self.liveness_prompts = check_liveness_prompts(liveness_prompts)
        self.db, self._clock = db, clock
        self._ttl = timedelta(seconds=ttl_seconds)
        self.max_active, self.max_per_client = max_active, max_per_client
        Base.metadata.create_all(db.engine)

    @staticmethod
    def _challenge(row: ChallengeRow) -> Challenge:
        return Challenge(
            challenge_id=row.challenge_id,
            nonce_b64=row.nonce_b64,
            purpose=row.purpose,
            expires_at=_dt(row.expires_at),
            liveness_instruction=row.liveness_instruction,
            used=bool(row.used),
            client=row.client,
        )

    def issue(self, purpose: str, client: str = "unknown") -> Challenge:
        now = _ts(self._clock.now())
        grace = GRACE_TTLS * self._ttl.total_seconds()
        finished = or_(ChallengeRow.used.is_(True), ChallengeRow.expires_at <= now)
        with self.db.session() as s:
            serialise(s, f"challenge|{client}")  # the per-client cap is exact across instances
            s.execute(delete(ChallengeRow).where(ChallengeRow.expires_at + grace < now))
            active = s.scalar(
                select(func.count()).where(
                    ChallengeRow.client == client,
                    ChallengeRow.used.is_(False),
                    ChallengeRow.expires_at > now,
                )
            )
            if active >= self.max_per_client:
                raise ChallengeLimitReached("per_client")
            if s.scalar(select(func.count()).select_from(ChallengeRow)) >= self.max_active:
                s.execute(delete(ChallengeRow).where(finished))
                if s.scalar(select(func.count()).select_from(ChallengeRow)) >= self.max_active:
                    raise ChallengeLimitReached("global")
            row = ChallengeRow(
                challenge_id=secrets.token_urlsafe(16),
                nonce_b64=b64e(secrets.token_bytes(32)),
                purpose=purpose,
                expires_at=now + self._ttl.total_seconds(),
                liveness_instruction=liveness_for(purpose, self.liveness_prompts),
                used=False,
                client=client,
            )
            s.add(row)
            s.flush()
            return self._challenge(row)

    def size(self) -> int:
        with self.db.session() as s:
            return s.scalar(select(func.count()).select_from(ChallengeRow))

    def peek(self, challenge_id: str) -> Challenge | None:
        with self.db.session() as s:
            row = s.get(ChallengeRow, challenge_id)
            return self._challenge(row) if row else None

    def consume(self, challenge_id: str) -> tuple[Challenge | None, str]:
        """ATOMIC: one conditional UPDATE; the database lets exactly one caller flip `used`."""
        with self.db.session() as s:
            won = s.execute(
                update(ChallengeRow)
                .where(ChallengeRow.challenge_id == challenge_id, ChallengeRow.used.is_(False))
                .values(used=True)
            ).rowcount
            row = s.get(ChallengeRow, challenge_id)
            if row is None:
                return None, "unknown"
            challenge = self._challenge(row)
        if won != 1:
            return challenge, "reused"
        if self._clock.now() >= challenge.expires_at:
            return challenge, "expired"
        return challenge, "ok"


class SqlSessionBackend:
    def __init__(self, db: Database):
        self.db = db
        Base.metadata.create_all(db.engine)

    def put(self, key, subject_id, expires_at, serial) -> None:
        with self.db.session() as s:
            s.merge(
                SessionRow(
                    token_hash=key,
                    subject_id=str(subject_id),
                    expires_at=_ts(expires_at),
                    certificate_serial=serial,
                )
            )

    def get(self, key):
        with self.db.session() as s:
            row = s.get(SessionRow, key)
            if row is None:
                return None
            return UUID(row.subject_id), _dt(row.expires_at), row.certificate_serial

    def delete(self, key) -> None:
        with self.db.session() as s:
            s.execute(delete(SessionRow).where(SessionRow.token_hash == key))


class SqlAttemptTracker:
    def __init__(self, db: Database):
        self.db = db
        Base.metadata.create_all(db.engine)

    def increment(self, kind, subject) -> int:
        """ATOMIC across instances: one upsert, no read-then-write (no lost failure)."""
        with self.db.session() as s:
            stmt = upsert_insert(s, AttemptRow).values(kind=kind, subject=str(subject), count=1)
            stmt = stmt.on_conflict_do_update(
                index_elements=["kind", "subject"],
                set_={"count": AttemptRow.count + 1},
            ).returning(AttemptRow.count)
            return s.execute(stmt).scalar_one()

    def reset(self, kind, subject) -> None:
        with self.db.session() as s:
            s.execute(
                delete(AttemptRow).where(
                    AttemptRow.kind == kind, AttemptRow.subject == str(subject)
                )
            )

    def lock(self, subject, until) -> None:
        with self.db.session() as s:
            s.merge(LockRow(subject=str(subject), until=_ts(until)))

    def locked_until(self, subject):
        with self.db.session() as s:
            row = s.get(LockRow, str(subject))
            return _dt(row.until) if row else None

    def unlock(self, subject) -> None:
        with self.db.session() as s:
            s.execute(delete(LockRow).where(LockRow.subject == str(subject)))

    def mark(self, kind, subject, at):
        with self.db.session() as s:
            row = s.get(MarkRow, (kind, str(subject)))
            previous = _dt(row.at) if row else None
            s.merge(MarkRow(kind=kind, subject=str(subject), at=_ts(at)))
            return previous


class SqlRateLimitBackend:
    """Same window as the memory backend. Every hit outside the window, from ANY client, is
    deleted at most once per window per instance (idle clients do not accumulate)."""

    def __init__(self, db: Database):
        self.db = db
        self._last_sweep = float("-inf")
        Base.metadata.create_all(db.engine)

    def tracked_clients(self) -> int:
        with self.db.session() as s:
            return s.scalar(select(func.count(func.distinct(RateHitRow.client)))) or 0

    def hit(self, client, group, now, limit):
        with self.db.session() as s:
            if now - self._last_sweep >= WINDOW_SECONDS:
                self._last_sweep = now
                s.execute(delete(RateHitRow).where(RateHitRow.ts <= now - WINDOW_SECONDS))
            serialise(s, f"rate|{client}|{group}")  # count then insert, one instance at a time
            mine = (RateHitRow.client == client) & (RateHitRow.group == group)
            s.execute(delete(RateHitRow).where(mine, RateHitRow.ts <= now - WINDOW_SECONDS))
            count, oldest = s.execute(
                select(func.count(), func.min(RateHitRow.ts)).where(mine)
            ).one()
            if count >= limit:
                return max(1, int(WINDOW_SECONDS - (now - oldest)))
            s.add(RateHitRow(client=client, group=group, ts=now))
            return None
