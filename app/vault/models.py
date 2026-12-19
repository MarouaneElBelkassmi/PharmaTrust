from datetime import datetime

from sqlalchemy import DateTime, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class DataKeyRow(Base):
    """A per-template data key, wrapped by the master key. Destroying it sets wrapped_key NULL."""

    __tablename__ = "data_keys"
    key_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    wrapped_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    nonce: Mapped[str | None] = mapped_column(String(32), nullable=True)
    master_key_id: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    destroyed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SigningKeyRow(Base):
    """Server signing keys (audit checkpoints, MES assertions), wrapped by the master key."""

    __tablename__ = "signing_keys"
    purpose: Mapped[str] = mapped_column(String(32), primary_key=True)
    wrapped_key: Mapped[str] = mapped_column(Text)
    nonce: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    master_key_id: Mapped[str] = mapped_column(String(32), default="mk-1", server_default="mk-1")


class RotationRow(Base):
    """One master key rotation, written in the SAME transaction as the re-wrap (improvements
    3.4). The application copies it into the anchored audit log at its next start."""

    __tablename__ = "master_key_rotations"
    rotation_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    rotated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    old_key_ids: Mapped[str] = mapped_column(String(256))  # comma-separated
    new_key_id: Mapped[str] = mapped_column(String(32))
    data_keys: Mapped[int] = mapped_column(Integer)
    signing_keys: Mapped[int] = mapped_column(Integer)
    audited_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
