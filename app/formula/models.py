from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class FormulaRow(Base):
    """SIMULATED MES: master formula header (fictional data)."""

    __tablename__ = "formulas"
    formula_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    active_version: Mapped[int] = mapped_column(Integer)
    # Signed (formula_id, active_version, digest of that version): a rollback of the pointer to
    # an older, validly signed version is detected (app/formula/integrity.py).
    head_signature: Mapped[str | None] = mapped_column(Text, nullable=True)


class VersionRow(Base):
    __tablename__ = "formula_versions"
    formula_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    parameters: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    change_request_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    signature: Mapped[str | None] = mapped_column(Text, nullable=True)  # over version_digest


class ChangeRequestRow(Base):
    __tablename__ = "change_requests"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    formula_id: Mapped[str] = mapped_column(String(32))
    base_version: Mapped[int] = mapped_column(Integer)
    parameter: Mapped[str] = mapped_column(String(64))
    new_value: Mapped[str] = mapped_column(String(64))
    unit: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(String(512))
    change_reference: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(24))
    level: Mapped[str] = mapped_column(String(4))
    request_hash: Mapped[str] = mapped_column(String(64))
    author_id: Mapped[str] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    proposal_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    proposal_signature: Mapped[str | None] = mapped_column(Text, nullable=True)
    proposal_serial: Mapped[str | None] = mapped_column(String(64), nullable=True)
    proposal_assertion: Mapped[str | None] = mapped_column(Text, nullable=True)
    approver_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    approval_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    approval_signature: Mapped[str | None] = mapped_column(Text, nullable=True)
    approval_serial: Mapped[str | None] = mapped_column(String(64), nullable=True)
    approval_assertion: Mapped[str | None] = mapped_column(Text, nullable=True)
    exception: Mapped[bool] = mapped_column(Boolean, default=False)
    applied_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cosigner_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    cosign_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    cosign_signature: Mapped[str | None] = mapped_column(Text, nullable=True)
    cosign_serial: Mapped[str | None] = mapped_column(String(64), nullable=True)


class FallbackAuthorisationRow(Base):
    """A sec_admin's single-use permission for a LOCKED approver to use the alternative method
    on one change request (an approver must not be able to lock themselves out to skip
    biometrics)."""

    __tablename__ = "fallback_authorisations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    subject_id: Mapped[str] = mapped_column(String(36), index=True)
    change_request_id: Mapped[str] = mapped_column(String(36), index=True)
    granted_by: Mapped[str] = mapped_column(String(36))
    reason: Mapped[str] = mapped_column(Text)
    granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class FallbackRequestRow(Base):
    """A locked approver's request for an exception; answered by a sec_admin authorisation."""

    __tablename__ = "fallback_requests"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    change_request_id: Mapped[str] = mapped_column(String(36), index=True)
    subject_id: Mapped[str] = mapped_column(String(36), index=True)
    reason: Mapped[str] = mapped_column(Text)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    authorisation_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
