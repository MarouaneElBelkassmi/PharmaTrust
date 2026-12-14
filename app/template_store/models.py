from datetime import datetime

from sqlalchemy import DateTime, Float, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class TemplateRow(Base):
    """An encrypted template. Metadata columns are clear; the template content is not."""

    __tablename__ = "templates"
    template_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    subject_id: Mapped[str] = mapped_column(String(36), index=True)
    modality: Mapped[str] = mapped_column(String(16))
    model_version: Mapped[str] = mapped_column(String(64))
    quality: Mapped[float] = mapped_column(Float)
    reference_version: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    state: Mapped[str] = mapped_column(String(16))  # active | destroyed
    key_id: Mapped[str] = mapped_column(String(64))
    master_key_id: Mapped[str] = mapped_column(String(32))
    aad: Mapped[str] = mapped_column(String(256))
    ciphertext_b64: Mapped[str] = mapped_column(Text)
    nonce_b64: Mapped[str] = mapped_column(String(32))
