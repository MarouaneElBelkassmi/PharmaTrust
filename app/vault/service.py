"""Vault: master key, per-template data keys (envelope encryption) and server signing keys.

- The master key (AES-256) wraps every data key; it is read from a private file or, in
  development only, generated in memory.
- Destroying a data key (crypto-erasure) makes the matching template unreadable for good, even
  if a backup of the ciphertext survives.
- Rotation (A6): every wrapped key row names the master key that wrapped it. A vault opened with
  the new key as current and the old one as `previous` re-wraps everything in ONE transaction
  (`rewrap_all`, scripts/rotate_master_key.py): an interruption leaves every row on the old key.
- Wrapping goes through the KeyWrapper interface; FileKeyWrapper is the software implementation.
  An HSM/KMS implementation (out of scope) would wrap and unwrap without exposing the key.

PROTOTYPE: a software vault. A real deployment keeps the master key in an HSM or KMS.
"""

import base64
import secrets
import threading
import uuid
from pathlib import Path
from typing import Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import inspect, select, text

from app.crypto.clock import Clock
from app.crypto.ecdsa import EcdsaSigner, b64d, b64e
from app.db import Database
from app.portable import private_file_problem, write_private_file
from app.vault.models import Base, DataKeyRow, RotationRow, SigningKeyRow

MASTER_KEY_ID = "mk-1"


class VaultError(Exception):
    pass


class KeyDestroyed(VaultError):
    """The data key no longer exists (destroyed on revocation or never created)."""


class KeyWrapper(Protocol):
    """Wraps and unwraps key material under one master key."""

    def wrap(self, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]: ...  # (nonce, wrapped)
    def unwrap(self, nonce: bytes, wrapped: bytes, aad: bytes) -> bytes: ...


class FileKeyWrapper:
    """Software wrapper: AES-256-GCM with a master key read from a private file."""

    def __init__(self, key: bytes):
        if len(key) != 32:
            raise VaultError("the master key must be 32 bytes")
        self._aead = AESGCM(key)

    def wrap(self, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
        nonce = secrets.token_bytes(12)
        return nonce, self._aead.encrypt(nonce, plaintext, aad)

    def unwrap(self, nonce: bytes, wrapped: bytes, aad: bytes) -> bytes:
        return self._aead.decrypt(nonce, wrapped, aad)


def generate_master_key_file(path: Path, key_id: str = MASTER_KEY_ID) -> None:
    """Create a private master key file (mode 0600 / owner-only ACL on Windows).

    Format `<key id>:<base64 key>`; a file holding only the base64 key (before A6) reads as
    mk-1. Refuses to overwrite an existing key."""
    write_private_file(path, format_master_key(key_id, secrets.token_bytes(32)))


def format_master_key(key_id: str, key: bytes) -> bytes:
    if not key_id or ":" in key_id or len(key_id) > 32:
        raise VaultError("invalid master key id")
    return f"{key_id}:".encode() + base64.b64encode(key) + b"\n"


def read_master_key_file(path: Path) -> tuple[str, bytes]:
    problem = private_file_problem(path)  # mode bits on POSIX, ACL on Windows
    if problem:
        raise VaultError(problem)
    content = path.read_text(encoding="utf-8").strip()
    key_id, _, encoded = content.rpartition(":")
    try:
        key = base64.b64decode(encoded, validate=True)
    except ValueError as exc:
        raise VaultError("unreadable master key file") from exc
    if len(key) != 32:
        raise VaultError("the master key must be 32 bytes")
    return key_id or MASTER_KEY_ID, key


class Vault:
    def __init__(
        self,
        db: Database,
        clock: Clock,
        master_key: bytes,
        master_key_id: str = MASTER_KEY_ID,
        *,
        previous: dict[str, bytes] | None = None,
    ):
        self.db, self.clock = db, clock
        self.master_key_id = master_key_id
        self._keyring: dict[str, KeyWrapper] = {
            key_id: FileKeyWrapper(key) for key_id, key in (previous or {}).items()
        }
        self._keyring[master_key_id] = FileKeyWrapper(master_key)
        self._signers: dict[str, EcdsaSigner] = {}
        self._lock = threading.RLock()
        Base.metadata.create_all(db.engine)
        self._migrate()

    def _migrate(self) -> None:
        """Databases created before A6 have no signing_keys.master_key_id: those rows are mk-1."""
        columns = {c["name"] for c in inspect(self.db.engine).get_columns("signing_keys")}
        if "master_key_id" not in columns:
            with self.db.engine.begin() as c:
                c.execute(
                    text(
                        "ALTER TABLE signing_keys ADD COLUMN master_key_id VARCHAR(32)"
                        f" NOT NULL DEFAULT '{MASTER_KEY_ID}'"
                    )
                )

    def _wrapper(self, master_key_id: str) -> KeyWrapper:
        wrapper = self._keyring.get(master_key_id)
        if wrapper is None:
            raise VaultError(f"this key is wrapped by master key {master_key_id}, not loaded")
        return wrapper

    @property
    def _current(self) -> KeyWrapper:
        return self._keyring[self.master_key_id]

    @classmethod
    def from_file(cls, path: Path, db: Database, clock: Clock) -> "Vault":
        key_id, key = read_master_key_file(Path(path))
        return cls(db, clock, key, key_id)

    @classmethod
    def ephemeral(cls, db: Database, clock: Clock) -> "Vault":
        """Development and tests only: the key lives in memory and vanishes at exit."""
        return cls(db, clock, secrets.token_bytes(32))

    # ---- data keys ------------------------------------------------------------------------

    @staticmethod
    def _wrap_aad(key_id: str, master_key_id: str) -> bytes:
        return f"{key_id}|{master_key_id}".encode()

    def generate_data_key(self, key_id: str) -> bytes:
        data_key = secrets.token_bytes(32)
        nonce, wrapped = self._current.wrap(data_key, self._wrap_aad(key_id, self.master_key_id))
        with self._lock, self.db.session() as s:
            if s.get(DataKeyRow, key_id) is not None:
                raise VaultError("key id already used")
            s.add(
                DataKeyRow(
                    key_id=key_id,
                    wrapped_key=b64e(wrapped),
                    nonce=b64e(nonce),
                    master_key_id=self.master_key_id,
                    created_at=self.clock.now(),
                )
            )
        return data_key

    def get_data_key(self, key_id: str) -> bytes:
        with self.db.session() as s:
            row = s.get(DataKeyRow, key_id)
            if row is None or row.wrapped_key is None:
                raise KeyDestroyed(key_id)
            wrapped, nonce, master_key_id = (
                b64d(row.wrapped_key),
                b64d(row.nonce),
                row.master_key_id,
            )
        wrapper = self._wrapper(master_key_id)
        try:
            return wrapper.unwrap(nonce, wrapped, self._wrap_aad(key_id, master_key_id))
        except InvalidTag as exc:
            raise VaultError("the data key cannot be unwrapped with this master key") from exc

    def destroy_data_key(self, key_id: str) -> None:
        """Crypto-erasure: the wrapped key is removed, nothing can decrypt the template again."""
        with self._lock, self.db.session() as s:
            row = s.get(DataKeyRow, key_id)
            if row is None or row.wrapped_key is None:
                return
            row.wrapped_key, row.nonce, row.destroyed_at = None, None, self.clock.now()

    # ---- signing keys ---------------------------------------------------------------------

    def signer(self, purpose: str) -> EcdsaSigner:
        with self._lock:
            if purpose in self._signers:
                return self._signers[purpose]
            aad = f"signing|{purpose}".encode()
            with self.db.session() as s:
                row = s.get(SigningKeyRow, purpose)
                if row is not None:
                    try:
                        der = self._wrapper(row.master_key_id).unwrap(
                            b64d(row.nonce), b64d(row.wrapped_key), aad
                        )
                    except InvalidTag as exc:
                        raise VaultError("the signing key cannot be unwrapped") from exc
                    signer = EcdsaSigner(serialization.load_der_private_key(der, None))
                else:
                    signer = EcdsaSigner.generate()
                    der = signer._private_key.private_bytes(
                        serialization.Encoding.DER,
                        serialization.PrivateFormat.PKCS8,
                        serialization.NoEncryption(),
                    )
                    nonce, wrapped = self._current.wrap(der, aad)
                    s.add(
                        SigningKeyRow(
                            purpose=purpose,
                            wrapped_key=b64e(wrapped),
                            nonce=b64e(nonce),
                            created_at=self.clock.now(),
                            master_key_id=self.master_key_id,
                        )
                    )
            self._signers[purpose] = signer
            return signer

    # ---- rotation (A6) --------------------------------------------------------------------

    def rewrap_all(self) -> dict[str, int]:
        """Re-wrap every live key under the current master key, in one transaction.

        Any failure rolls the whole transaction back: every row stays on its old master key and
        the rotation can be run again. Destroyed data keys stay destroyed."""
        counts = {"data_keys": 0, "signing_keys": 0}
        current = self.master_key_id
        old_ids: set[str] = set()
        with self._lock, self.db.session() as s:
            for row in s.scalars(select(DataKeyRow).where(DataKeyRow.master_key_id != current)):
                old_ids.add(row.master_key_id)
                if row.wrapped_key is None:
                    row.master_key_id = current
                    continue
                try:
                    plain = self._wrapper(row.master_key_id).unwrap(
                        b64d(row.nonce),
                        b64d(row.wrapped_key),
                        self._wrap_aad(row.key_id, row.master_key_id),
                    )
                except InvalidTag as exc:
                    raise VaultError(f"data key {row.key_id} does not unwrap") from exc
                nonce, wrapped = self._current.wrap(plain, self._wrap_aad(row.key_id, current))
                row.wrapped_key, row.nonce, row.master_key_id = b64e(wrapped), b64e(nonce), current
                counts["data_keys"] += 1
            for row in s.scalars(
                select(SigningKeyRow).where(SigningKeyRow.master_key_id != current)
            ):
                old_ids.add(row.master_key_id)
                aad = f"signing|{row.purpose}".encode()
                try:
                    plain = self._wrapper(row.master_key_id).unwrap(
                        b64d(row.nonce), b64d(row.wrapped_key), aad
                    )
                except InvalidTag as exc:
                    raise VaultError(f"signing key {row.purpose} does not unwrap") from exc
                nonce, wrapped = self._current.wrap(plain, aad)
                row.wrapped_key, row.nonce, row.master_key_id = b64e(wrapped), b64e(nonce), current
                counts["signing_keys"] += 1
            if old_ids:  # same transaction: a rotation is recorded if and only if it happened
                s.add(
                    RotationRow(
                        rotation_id=str(uuid.uuid4()),
                        rotated_at=self.clock.now(),
                        old_key_ids=",".join(sorted(old_ids)),
                        new_key_id=current,
                        data_keys=counts["data_keys"],
                        signing_keys=counts["signing_keys"],
                    )
                )
        return counts

    def unaudited_rotations(self) -> list[dict]:
        with self.db.session() as s:
            rows = s.scalars(
                select(RotationRow)
                .where(RotationRow.audited_at.is_(None))
                .order_by(RotationRow.rotated_at)
            ).all()
            return [
                {
                    "rotation_id": r.rotation_id,
                    "rotated_at": r.rotated_at.isoformat(),
                    "old_key_ids": r.old_key_ids.split(","),
                    "new_key_id": r.new_key_id,
                    "data_keys": r.data_keys,
                    "signing_keys": r.signing_keys,
                }
                for r in rows
            ]

    def mark_rotation_audited(self, rotation_id: str) -> None:
        with self.db.session() as s:
            s.get(RotationRow, rotation_id).audited_at = self.clock.now()
