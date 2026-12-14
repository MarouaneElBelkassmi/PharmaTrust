from sqlalchemy import Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class LabTemplateRow(Base):
    """A template of a PUBLIC dataset identity. Never holds employee data."""

    __tablename__ = "lab_templates"
    ref: Mapped[str] = mapped_column(String(128), primary_key=True)  # "<identity>/<index>"
    identity: Mapped[str] = mapped_column(String(112), index=True)
    modality: Mapped[str] = mapped_column(String(16))
    sample_index: Mapped[int] = mapped_column(Integer)
    payload: Mapped[str] = mapped_column(Text)
