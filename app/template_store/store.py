"""Encrypted template store: AES-256-GCM, one data key per template, keys held by the vault.

Raw biometric data is never stored here (hard rule 2): only extracted templates, encrypted.
The data key is bound to the template (key id = template id) and the ciphertext is bound to its
metadata through the authenticated data, so moving or editing a row breaks decryption.
"""

import secrets
from uuid import UUID

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import func, select

from app.contracts.biometric import EncryptedTemplate, ReferenceMetadata, TemplateRecord
from app.contracts.common import Modality
from app.crypto.clock import Clock
from app.crypto.ecdsa import b64d, b64e
from app.db import Database
from app.template_store.models import Base, TemplateRow
from app.vault.service import KeyDestroyed, Vault


class TemplateNotFound(LookupError):
    pass


def _aad(template_id, subject_id, modality, model_version) -> bytes:
    return f"{template_id}|{subject_id}|{modality}|{model_version}".encode()


class TemplateStore:
    def __init__(self, db: Database, vault: Vault, clock: Clock):
        self.db, self.vault, self.clock = db, vault, clock
        Base.metadata.create_all(db.engine)

    def put(self, record: TemplateRecord) -> EncryptedTemplate:
        """Encrypt and store. A new reference replaces the previous one of the same modality."""
        key_id = str(record.template_id)
        data_key = self.vault.generate_data_key(key_id)
        nonce = secrets.token_bytes(12)
        aad = _aad(
            record.template_id, record.subject_id, record.modality.value, record.model_version
        )
        ciphertext = AESGCM(data_key).encrypt(nonce, record.model_dump_json().encode(), aad)
        previous_keys: list[str] = []
        with self.db.session() as s:
            current = s.scalars(
                select(TemplateRow).where(
                    TemplateRow.subject_id == str(record.subject_id),
                    TemplateRow.modality == record.modality.value,
                )
            ).all()
            version = 1 + max((r.reference_version for r in current), default=0)
            for old in current:
                if old.state == "active":
                    old.state, old.ciphertext_b64, old.nonce_b64 = "destroyed", "", ""
                    previous_keys.append(old.key_id)
            row = TemplateRow(
                template_id=key_id,
                subject_id=str(record.subject_id),
                modality=record.modality.value,
                model_version=record.model_version,
                quality=record.quality,
                reference_version=version,
                created_at=record.created_at,
                state="active",
                key_id=key_id,
                master_key_id=self.vault.master_key_id,
                aad=aad.decode(),
                ciphertext_b64=b64e(ciphertext),
                nonce_b64=b64e(nonce),
            )
            s.add(row)
        for old_key in previous_keys:
            self.vault.destroy_data_key(old_key)
        return EncryptedTemplate(
            template_id=record.template_id,
            subject_id=record.subject_id,
            modality=record.modality,
            ciphertext_b64=row.ciphertext_b64,
            nonce_b64=row.nonce_b64,
            key_id=key_id,
            master_key_id=row.master_key_id,
            aad=row.aad,
            created_at=record.created_at,
        )

    def get(self, template_id: UUID | str) -> TemplateRecord:
        """Decrypt in memory. Raises KeyDestroyed once the template was revoked or replaced."""
        with self.db.session() as s:
            row = s.get(TemplateRow, str(template_id))
            if row is None:
                raise TemplateNotFound(str(template_id))
            if row.state == "destroyed":
                raise KeyDestroyed(row.key_id)
            nonce, ciphertext = b64d(row.nonce_b64), b64d(row.ciphertext_b64)
            aad = _aad(row.template_id, row.subject_id, row.modality, row.model_version)
            key_id = row.key_id
        data_key = self.vault.get_data_key(key_id)
        return TemplateRecord.model_validate_json(AESGCM(data_key).decrypt(nonce, ciphertext, aad))

    def active_template_id(self, subject_id: UUID, modality: Modality) -> UUID | None:
        with self.db.session() as s:
            found = s.scalars(
                select(TemplateRow.template_id).where(
                    TemplateRow.subject_id == str(subject_id),
                    TemplateRow.modality == modality.value,
                    TemplateRow.state == "active",
                )
            ).first()
        return UUID(found) if found else None

    def metadata(self, subject_id: UUID) -> list[ReferenceMetadata]:
        with self.db.session() as s:
            rows = s.scalars(
                select(TemplateRow)
                .where(TemplateRow.subject_id == str(subject_id), TemplateRow.state == "active")
                .order_by(TemplateRow.modality)
            ).all()
            return [
                ReferenceMetadata(
                    modality=Modality(r.modality),
                    quality=r.quality,
                    created_at=r.created_at,
                    model_version=r.model_version,
                    reference_version=r.reference_version,
                )
                for r in rows
            ]

    def _destroy(self, rows) -> list[str]:
        keys = []
        for row in rows:
            if row.state == "active":
                row.state, row.ciphertext_b64, row.nonce_b64 = "destroyed", "", ""
            keys.append(row.key_id)
        return keys

    def delete(self, template_id: UUID | str) -> None:
        with self.db.session() as s:
            row = s.get(TemplateRow, str(template_id))
            if row is None:
                raise TemplateNotFound(str(template_id))
            keys = self._destroy([row])
        for key in keys:
            self.vault.destroy_data_key(key)

    def delete_modality(self, subject_id: UUID, modality: Modality) -> list[UUID]:
        with self.db.session() as s:
            rows = s.scalars(
                select(TemplateRow).where(
                    TemplateRow.subject_id == str(subject_id),
                    TemplateRow.modality == modality.value,
                    TemplateRow.state == "active",
                )
            ).all()
            if not rows:
                raise TemplateNotFound(f"{subject_id}/{modality.value}")
            ids = [UUID(r.template_id) for r in rows]
            keys = self._destroy(rows)
        for key in keys:
            self.vault.destroy_data_key(key)
        return ids

    def destroy_subject(self, subject_id: UUID) -> int:
        """Destroy every key of a subject (revocation, deletion, end of authorisation)."""
        with self.db.session() as s:
            rows = s.scalars(
                select(TemplateRow).where(TemplateRow.subject_id == str(subject_id))
            ).all()
            keys = self._destroy(rows)
            count = len([r for r in rows if r.key_id in keys])
        for key in keys:
            self.vault.destroy_data_key(key)
        return count

    def count(self) -> int:
        with self.db.session() as s:
            return s.scalar(select(func.count()).select_from(TemplateRow)) or 0
