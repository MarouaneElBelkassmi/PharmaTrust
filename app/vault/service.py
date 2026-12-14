"""Vault: master key, per-template data keys (envelope encryption) and server signing keys.

- The master key (AES-256) wraps every data key; it is read from a private file or, in
  development only, generated in memory.
- Destroying a data key (crypto-erasure) makes the matching template unreadable for good, even
  if a backup of the ciphertext survives.

PROTOTYPE: a software vault. A real deployment keeps the master key in an HSM or KMS.
"""

import base64
import os
import secrets
import stat
import threading
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.crypto.clock import Clock
from app.crypto.ecdsa import EcdsaSigner, b64d, b64e
from app.db import Database
from app.vault.models import Base, DataKeyRow, SigningKeyRow

MASTER_KEY_ID = "mk-1"


class VaultError(Exception):
    pass


class KeyDestroyed(VaultError):
    """The data key no longer exists (destroyed on revocation or never created)."""


def generate_master_key_file(path: Path) -> None:
    """Create a private master key file (mode 0600). Refuses to overwrite an existing key."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(base64.b64encode(secrets.token_bytes(32)).decode() + "\n")


class Vault:
    def __init__(
        self, db: Database, clock: Clock, master_key: bytes, master_key_id: str = MASTER_KEY_ID
    ):
        if len(master_key) != 32:
            raise VaultError("the master key must be 32 bytes")
        self.db, self.clock = db, clock
        self._master = AESGCM(master_key)
        self.master_key_id = master_key_id
        self._signers: dict[str, EcdsaSigner] = {}
        self._lock = threading.RLock()
        Base.metadata.create_all(db.engine)

    @classmethod
    def from_file(cls, path: Path, db: Database, clock: Clock) -> "Vault":
        if stat.S_IMODE(path.stat().st_mode) & 0o077:
            raise VaultError(f"{path} is accessible by other users: chmod 600")
        try:
            key = base64.b64decode(path.read_text().strip(), validate=True)
        except ValueError as exc:
            raise VaultError("unreadable master key file") from exc
        return cls(db, clock, key)

    @classmethod
    def ephemeral(cls, db: Database, clock: Clock) -> "Vault":
        """Development and tests only: the key lives in memory and vanishes at exit."""
        return cls(db, clock, secrets.token_bytes(32))

    # ---- data keys ------------------------------------------------------------------------

    def _wrap_aad(self, key_id: str) -> bytes:
        return f"{key_id}|{self.master_key_id}".encode()

    def generate_data_key(self, key_id: str) -> bytes:
        data_key = secrets.token_bytes(32)
        nonce = secrets.token_bytes(12)
        wrapped = self._master.encrypt(nonce, data_key, self._wrap_aad(key_id))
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
            wrapped, nonce = b64d(row.wrapped_key), b64d(row.nonce)
        try:
            return self._master.decrypt(nonce, wrapped, self._wrap_aad(key_id))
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
                    der = self._master.decrypt(b64d(row.nonce), b64d(row.wrapped_key), aad)
                    signer = EcdsaSigner(serialization.load_der_private_key(der, None))
                else:
                    signer = EcdsaSigner.generate()
                    der = signer._private_key.private_bytes(
                        serialization.Encoding.DER,
                        serialization.PrivateFormat.PKCS8,
                        serialization.NoEncryption(),
                    )
                    nonce = secrets.token_bytes(12)
                    s.add(
                        SigningKeyRow(
                            purpose=purpose,
                            wrapped_key=b64e(self._master.encrypt(nonce, der, aad)),
                            nonce=b64e(nonce),
                            created_at=self.clock.now(),
                        )
                    )
            self._signers[purpose] = signer
            return signer
