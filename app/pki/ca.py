"""Internal certificate authority: offline root, online intermediate.

- The root key signs the intermediate once and is then kept offline: the online CA never holds it
  (`write_hierarchy` writes it to a separate directory that the app does not read).
- User certificates: ECDSA P-256, one year, CN = pseudonymous subject UUID, no name inside.
- Revocation: the registry status is authoritative; a signed CRL is published from it.

INTERNAL PKI: signatures made with these certificates are advanced, not qualified under law
43-20. A real deployment needs certificates from a provider approved by the DGSSI.
"""

import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.crypto.clock import Clock
from app.crypto.ecdsa import generate_private_key
from app.db import Database
from app.pki.models import Base, IssuedCertificateRow
from app.portable import write_private_file

log = logging.getLogger(__name__)

ORG = "Atlas Pharma (demo)"
REVOCATION_REASONS = {
    "key_compromise": x509.ReasonFlags.key_compromise,
    "affiliation_changed": x509.ReasonFlags.affiliation_changed,
    "superseded": x509.ReasonFlags.superseded,
    "cessation_of_operation": x509.ReasonFlags.cessation_of_operation,
    "certificate_hold": x509.ReasonFlags.certificate_hold,
}


class PkiError(Exception):
    """Invalid request to the CA (bad CSR, impossible status change)."""


class CertificateRefused(Exception):
    """A certificate failed verification. `cause` is for the audit log, never for the client."""

    def __init__(self, cause: str):
        super().__init__(cause)
        self.cause = cause


@dataclass(frozen=True)
class IssuedCertificate:
    serial: str
    subject_id: UUID | None
    kind: str
    not_before: datetime
    not_after: datetime
    pem: str
    status: str


@dataclass(frozen=True)
class VerifiedCertificate:
    serial: str
    subject_id: UUID | None
    public_key: ec.EllipticCurvePublicKey


@dataclass(frozen=True)
class HierarchyPaths:
    root_key: Path
    online_dir: Path


def _name(common_name: str) -> x509.Name:
    # Order chosen so the RFC 4514 string starts with the common name.
    return x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )


def _ca_certificate(subject, subject_key, issuer, issuer_key, *, days, path_length, now):
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(subject_key.public_key()), False)
    )
    return builder.sign(issuer_key, hashes.SHA256())


def generate_hierarchy(now: datetime | None = None):
    """Return (root_cert, root_key, intermediate_cert, intermediate_key)."""
    now = (now or datetime.now(UTC)).replace(microsecond=0)
    root_key, intermediate_key = generate_private_key(), generate_private_key()
    root_name = _name("PharmaTrust Root CA (demo)")
    root = _ca_certificate(
        root_name, root_key, root_name, root_key, days=3650, path_length=1, now=now
    )
    intermediate = _ca_certificate(
        _name("PharmaTrust Intermediate CA (demo)"),
        intermediate_key,
        root_name,
        root_key,
        days=1825,
        path_length=0,
        now=now,
    )
    return root, root_key, intermediate, intermediate_key


def _pem_key(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def write_hierarchy(out_dir: Path) -> HierarchyPaths:
    """Create the hierarchy on disk. The root key goes to `offline/`: move it off the server."""
    offline, online = out_dir / "offline", out_dir / "online"
    offline.mkdir(parents=True, exist_ok=True)
    online.mkdir(parents=True, exist_ok=True)
    root, root_key, intermediate, intermediate_key = generate_hierarchy()
    pem = serialization.Encoding.PEM
    write_private_file(offline / "root.key", _pem_key(root_key))
    (online / "root.crt").write_bytes(root.public_bytes(pem))
    (online / "intermediate.crt").write_bytes(intermediate.public_bytes(pem))
    write_private_file(online / "intermediate.key", _pem_key(intermediate_key))
    return HierarchyPaths(root_key=offline / "root.key", online_dir=online)


class CertificateAuthority:
    def __init__(self, root_cert, intermediate_cert, intermediate_key, db: Database, clock: Clock):
        self.root_cert = root_cert
        self.intermediate_cert = intermediate_cert
        self._intermediate_key = intermediate_key
        self.db = db
        self.clock = clock
        Base.metadata.create_all(db.engine)

    @classmethod
    def ephemeral(cls, db: Database, clock: Clock) -> "CertificateAuthority":
        """Development and tests only: a fresh hierarchy whose root key is discarded at once."""
        root, _discarded_root_key, intermediate, key = generate_hierarchy(clock.now())
        return cls(root, intermediate, key, db, clock)

    @classmethod
    def load(
        cls,
        online_dir: Path,
        db: Database,
        clock: Clock,
        intermediate_key_file: Path | None = None,
    ) -> "CertificateAuthority":
        pem = (online_dir / "root.crt").read_bytes()
        root = x509.load_pem_x509_certificate(pem)
        intermediate = x509.load_pem_x509_certificate(
            (online_dir / "intermediate.crt").read_bytes()
        )
        key_path = intermediate_key_file or online_dir / "intermediate.key"
        key = serialization.load_pem_private_key(key_path.read_bytes(), None)
        return cls(root, intermediate, key, db, clock)

    @property
    def root_pem(self) -> str:
        return self.root_cert.public_bytes(serialization.Encoding.PEM).decode()

    @property
    def intermediate_pem(self) -> str:
        return self.intermediate_cert.public_bytes(serialization.Encoding.PEM).decode()

    # ---- issuance -------------------------------------------------------------------------

    @staticmethod
    def _read_csr(csr_pem: str) -> x509.CertificateSigningRequest:
        try:
            csr = x509.load_pem_x509_csr(csr_pem.encode())
        except ValueError as exc:
            raise PkiError("unreadable certificate request") from exc
        key = csr.public_key()
        # `is_signature_valid` is a property in cryptography, not a method (tested).
        if not csr.is_signature_valid:  # nosemgrep
            raise PkiError("certificate request signature is invalid")
        if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
            raise PkiError("only ECDSA P-256 keys are accepted")
        return csr

    def _issue(self, csr_pem, common_name, kind, subject_id, usages, san=None) -> IssuedCertificate:
        csr = self._read_csr(csr_pem)
        not_before = self.clock.now().replace(microsecond=0)
        not_after = not_before + timedelta(days=365)
        builder = (
            x509.CertificateBuilder()
            .subject_name(_name(common_name))
            .issuer_name(self.intermediate_cert.subject)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage(usages), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    self.intermediate_cert.public_key()
                ),
                False,
            )
        )
        if san:
            builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
        cert = builder.sign(self._intermediate_key, hashes.SHA256())
        serial = format(cert.serial_number, "x")
        pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        with self.db.session() as s:
            s.add(
                IssuedCertificateRow(
                    serial=serial,
                    subject_id=str(subject_id) if subject_id else None,
                    kind=kind,
                    not_before=not_before,
                    not_after=not_after,
                    status="valid",
                    reason=None,
                    changed_at=self.clock.now(),
                    pem=pem,
                )
            )
        return IssuedCertificate(serial, subject_id, kind, not_before, not_after, pem, "valid")

    def issue_user_certificate(self, subject_id: UUID, csr_pem: str) -> IssuedCertificate:
        return self._issue(
            csr_pem, str(subject_id), "user", subject_id, [ExtendedKeyUsageOID.CLIENT_AUTH]
        )

    def issue_service_certificate(self, name: str, csr_pem: str) -> IssuedCertificate:
        usages = [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
        return self._issue(csr_pem, name, "service", None, usages, san=[x509.DNSName(name)])

    # ---- registry and status --------------------------------------------------------------

    @staticmethod
    def _issued(row: IssuedCertificateRow) -> IssuedCertificate:
        return IssuedCertificate(
            row.serial,
            UUID(row.subject_id) if row.subject_id else None,
            row.kind,
            row.not_before,
            row.not_after,
            row.pem,
            row.status,
        )

    def get(self, serial: str) -> IssuedCertificate:
        with self.db.session() as s:
            row = s.get(IssuedCertificateRow, serial)
            if row is None:
                raise PkiError("unknown certificate")
            return self._issued(row)

    def certificates_of(self, subject_id: UUID) -> list[IssuedCertificate]:
        from sqlalchemy import select

        with self.db.session() as s:
            rows = s.scalars(
                select(IssuedCertificateRow).where(
                    IssuedCertificateRow.subject_id == str(subject_id)
                )
            )
            return [self._issued(r) for r in rows]

    def _set_status(self, serial: str, status: str, reason: str | None, *, allowed_from: set[str]):
        with self.db.session() as s:
            row = s.get(IssuedCertificateRow, serial)
            if row is None:
                raise PkiError("unknown certificate")
            if row.status == status and status == "revoked":
                return self._issued(row)  # revoking twice is harmless
            if row.status not in allowed_from:
                raise PkiError(f"cannot go from {row.status} to {status}")
            row.status, row.reason, row.changed_at = status, reason, self.clock.now()
            return self._issued(row)

    def revoke(self, serial: str, reason: str) -> IssuedCertificate:
        if reason not in REVOCATION_REASONS or reason == "certificate_hold":
            raise PkiError("unknown revocation reason")
        return self._set_status(
            serial, "revoked", reason, allowed_from={"valid", "suspended", "revoked"}
        )

    def hold(self, serial: str) -> IssuedCertificate:
        """Suspend (lost token): reversible, unlike revocation."""
        return self._set_status(serial, "suspended", "certificate_hold", allowed_from={"valid"})

    def unhold(self, serial: str) -> IssuedCertificate:
        return self._set_status(serial, "valid", None, allowed_from={"suspended"})

    def crl_der(self) -> bytes:
        from sqlalchemy import select

        now = self.clock.now().replace(microsecond=0)
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(self.intermediate_cert.subject)
            .last_update(now)
            .next_update(now + timedelta(days=1))
        )
        with self.db.session() as s:
            rows = s.scalars(
                select(IssuedCertificateRow).where(
                    IssuedCertificateRow.status.in_(["revoked", "suspended"])
                )
            ).all()
            for row in rows:
                entry = (
                    x509.RevokedCertificateBuilder()
                    .serial_number(int(row.serial, 16))
                    .revocation_date(row.changed_at.replace(microsecond=0))
                    .add_extension(x509.CRLReason(REVOCATION_REASONS[row.reason]), critical=False)
                    .build()
                )
                builder = builder.add_revoked_certificate(entry)
        crl = builder.sign(self._intermediate_key, hashes.SHA256())
        return crl.public_bytes(serialization.Encoding.DER)

    # ---- verification ---------------------------------------------------------------------

    def verify(self, serial: str) -> VerifiedCertificate:
        try:
            issued = self.get(serial)
        except PkiError as exc:
            raise CertificateRefused("unknown_certificate") from exc
        cert = x509.load_pem_x509_certificate(issued.pem.encode())
        try:
            cert.verify_directly_issued_by(self.intermediate_cert)
            self.intermediate_cert.verify_directly_issued_by(self.root_cert)
        except Exception as exc:  # noqa: BLE001 - any failure means the chain is not trusted
            raise CertificateRefused("bad_chain") from exc
        if issued.status in ("revoked", "suspended"):
            raise CertificateRefused("revoked" if issued.status == "revoked" else "suspended")
        now = self.clock.now()
        if now < cert.not_valid_before_utc:
            raise CertificateRefused("not_yet_valid")
        if now > cert.not_valid_after_utc:
            raise CertificateRefused("expired")
        return VerifiedCertificate(issued.serial, issued.subject_id, cert.public_key())
