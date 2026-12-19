"""Tables of the shared state database. Times are UTC epoch seconds (portable across engines)."""

from sqlalchemy import Boolean, Float, Integer, String
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class ChallengeRow(Base):
    __tablename__ = "challenges"
    challenge_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    nonce_b64: Mapped[str] = mapped_column(String(64))
    purpose: Mapped[str] = mapped_column(String(16))
    expires_at: Mapped[float] = mapped_column(Float, index=True)
    liveness_instruction: Mapped[str | None] = mapped_column(String(32), nullable=True)
    used: Mapped[bool] = mapped_column(Boolean, default=False)
    client: Mapped[str] = mapped_column(String(64), index=True)


class SessionRow(Base):
    """Only the SHA-256 of the session token is stored, never the token."""

    __tablename__ = "sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    subject_id: Mapped[str] = mapped_column(String(36))
    expires_at: Mapped[float] = mapped_column(Float)
    certificate_serial: Mapped[str | None] = mapped_column(String(64), nullable=True)


class AttemptRow(Base):
    __tablename__ = "attempt_counters"
    kind: Mapped[str] = mapped_column(String(32), primary_key=True)
    subject: Mapped[str] = mapped_column(String(64), primary_key=True)
    count: Mapped[int] = mapped_column(Integer, default=0)


class MarkRow(Base):
    """Last time something happened to a person (e.g. a failed attack check)."""

    __tablename__ = "attempt_marks"
    kind: Mapped[str] = mapped_column(String(32), primary_key=True)
    subject: Mapped[str] = mapped_column(String(64), primary_key=True)
    at: Mapped[float] = mapped_column(Float)


class LockRow(Base):
    __tablename__ = "biometric_locks"
    subject: Mapped[str] = mapped_column(String(64), primary_key=True)
    until: Mapped[float] = mapped_column(Float)


class RateHitRow(Base):
    __tablename__ = "rate_hits"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    client: Mapped[str] = mapped_column(String(64), index=True)
    group: Mapped[str] = mapped_column(String(8))
    ts: Mapped[float] = mapped_column(Float)
