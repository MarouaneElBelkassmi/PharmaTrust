"""Identity tables. The employee number lives only in its own mapping table (pseudonymisation)."""

from datetime import date, datetime

from sqlalchemy import Boolean, Date, DateTime, ForeignKey, String
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class SubjectRow(Base):
    """Pseudonymous subject: UUID, state, roles. No name, no employee number."""

    __tablename__ = "subjects"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    kind: Mapped[str] = mapped_column(String(16), default="person")
    state: Mapped[str] = mapped_column(String(24))
    roles: Mapped[str] = mapped_column(String(256))
    authorisation_end: Mapped[date] = mapped_column(Date)
    enroller_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    update_pending: Mapped[bool] = mapped_column(Boolean, default=False)
    pin_hash: Mapped[str | None] = mapped_column(String(256), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class EmployeeMappingRow(Base):
    """UUID to employee number. Separate table, same retention as the subject."""

    __tablename__ = "employee_mapping"
    subject_id: Mapped[str] = mapped_column(ForeignKey("subjects.id"), primary_key=True)
    employee_number: Mapped[str] = mapped_column(String(32), unique=True)
    display_name: Mapped[str] = mapped_column(String(128))
    function: Mapped[str] = mapped_column(String(128))
