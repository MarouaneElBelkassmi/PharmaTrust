"""Shared vocabulary used by every module: modalities, levels, roles, lifecycle states."""

from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, StringConstraints


class Modality(StrEnum):
    FACE = "face"
    FINGERPRINT = "fingerprint"


class Level(StrEnum):
    """Sensitivity levels. Biometrics are required only for N3 and N4."""

    N1 = "N1"  # read an active formula: account + certificate (mTLS)
    N2 = "N2"  # change a non-critical parameter: certificate + PIN
    N3 = "N3"  # propose a dose change: certificate + face + fingerprint
    N4 = "N4"  # approve and activate: as N3 + approver different from the author


class Role(StrEnum):
    AUTHOR = "author"
    QA_APPROVER = "qa_approver"
    QP_APPROVER = "qp_approver"
    READER = "reader"
    ENROLLER = "enroller"
    ENROLL_VALIDATOR = "enroll_validator"
    SEC_ADMIN = "sec_admin"
    AUDITOR = "auditor"
    SYS_ADMIN = "sys_admin"
    MES_SERVICE = "mes_service"


class LifecycleState(StrEnum):
    """Identity lifecycle. Only ACTIVE can authenticate and sign."""

    PENDING_ENROLMENT = "pending_enrolment"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    REVOKED = "revoked"
    DELETED = "deleted"


class Decision(StrEnum):
    ACCEPTED = "accepted"
    REFUSED = "refused"


Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class StrictModel(BaseModel):
    """Base for every contract: unknown fields are rejected, so nothing extra can leak out."""

    model_config = ConfigDict(extra="forbid")


class ErrorResponse(StrictModel):
    """Uniform error body. The same message is used whatever the cause of a refusal."""

    error: str


class AcquisitionErrorResponse(StrictModel):
    """A capture that cannot be used. Hints describe the capture only, never the identity."""

    error: str = "acquisition_error"
    hints: list[str]
