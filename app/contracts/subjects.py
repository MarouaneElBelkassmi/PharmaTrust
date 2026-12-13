"""Subject (identity) API schemas.

The employee number and name go to the identity module only. Everywhere else, a subject is
known by its pseudonymous UUID.
"""

from datetime import date, datetime
from uuid import UUID

from pydantic import Field, SecretStr, field_validator

from app.contracts.common import LifecycleState, Modality, Role, StrictModel


class SubjectCreate(StrictModel):
    employee_number: str = Field(min_length=1, max_length=32)
    display_name: str = Field(min_length=1, max_length=128)
    function: str = Field(min_length=1, max_length=128)
    roles: list[Role] = Field(min_length=1)
    authorisation_end: date = Field(
        description="End of the person's authorisation: references expire on this date."
    )
    initial_pin: SecretStr = Field(
        min_length=6, max_length=12, description="Digits only. PIN for N2 and the fallback."
    )

    @field_validator("initial_pin")
    @classmethod
    def _digits_only(cls, pin: SecretStr) -> SecretStr:
        if not pin.get_secret_value().isdigit():
            raise ValueError("the PIN must contain digits only")
        return pin


class SubjectOut(StrictModel):
    subject_id: UUID
    state: LifecycleState
    roles: list[Role]
    certificate_serial: str | None = Field(default=None, description="Set once issued.")
    certificate_pem: str | None = Field(default=None, description="Set on activation only.")


class ValidationDecision(StrictModel):
    approve: bool
    reason: str = Field(min_length=3, max_length=256)
    csr_pem: str | None = Field(
        default=None, max_length=4096, description="Required to approve a new enrolment."
    )


class TransitionRequest(StrictModel):
    reason: str = Field(min_length=3, max_length=256)


class DeletionReceipt(StrictModel):
    subject_id: UUID
    modality: Modality | None = Field(
        default=None, description="Set when a single reference was deleted."
    )
    deleted_at: datetime
    key_destroyed: bool = Field(description="True once the template data key is destroyed.")
    audit_event_id: UUID
