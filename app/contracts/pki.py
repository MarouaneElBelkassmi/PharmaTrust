"""PKI API schemas. Keys are generated on the client side: the server only signs a CSR."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import Field

from app.contracts.common import StrictModel

CertificateState = Literal["valid", "suspended", "revoked"]


class CertificateRequest(StrictModel):
    subject_id: UUID
    csr_pem: str = Field(min_length=1, description="PKCS#10 request for an ECDSA P-256 key.")


class CertificateOut(StrictModel):
    serial: str
    subject_id: UUID
    not_before: datetime
    not_after: datetime = Field(description="One year after not_before.")
    certificate_pem: str
    status: CertificateState


class RevocationRequest(StrictModel):
    reason: Literal[
        "key_compromise",
        "affiliation_changed",
        "superseded",
        "cessation_of_operation",
        "certificate_hold",
    ] = Field(description="certificate_hold suspends (lost token); the others revoke.")


class CertificateStatus(StrictModel):
    serial: str
    status: CertificateState
    changed_at: datetime
