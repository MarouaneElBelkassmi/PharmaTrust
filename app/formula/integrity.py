"""Signed formula versions (limit S3 P1: the active dose was editable in the database without
detection).

Each version row is signed with the vault's `formula` key over a digest of its formula id,
version number, parameters and change request; the formula header is signed over its active
version number and that version's digest. Every read and every change built on a version
verifies both, so editing a dose, removing a signature, or pointing the formula back to an
older (validly signed) version fails closed with an ATTACK_ALERT.

Restoring BOTH an old header row and its old signature from a backup passes this check; it is
caught by the formula service instead, against the highest version recorded as activated in the
anchored audit log (improvements 4.4, `formula_rolled_back`).
"""

import json

from sqlalchemy import inspect, select, text

from app.crypto.ecdsa import b64d, b64e, canonical_json, sha256_hex


class FormulaIntegrityError(Exception):
    """A stored formula version or header does not match its signature."""


def version_digest(formula_id: str, version: int, parameters: str, change_request_id) -> str:
    return sha256_hex(
        canonical_json(
            {
                "formula_id": formula_id,
                "version": version,
                "parameters": json.loads(parameters),
                "change_request_id": change_request_id,
            }
        )
    )


def _version_message(row) -> bytes:
    digest = version_digest(row.formula_id, row.version, row.parameters, row.change_request_id)
    return f"formula-version|{digest}".encode()


def _head_message(formula_id: str, active_version: int, digest: str) -> bytes:
    return f"formula-head|{formula_id}|{active_version}|{digest}".encode()


class FormulaSigner:
    def __init__(self, signer):
        self.signer = signer

    def sign_version(self, row) -> None:
        row.signature = b64e(self.signer.sign(_version_message(row)))

    def sign_head(self, formula, version_row) -> None:
        digest = version_digest(
            version_row.formula_id,
            version_row.version,
            version_row.parameters,
            version_row.change_request_id,
        )
        formula.head_signature = b64e(
            self.signer.sign(_head_message(formula.formula_id, formula.active_version, digest))
        )

    def _valid(self, message: bytes, signature: str | None) -> bool:
        if not signature:
            return False
        try:
            return self.signer.verify(message, b64d(signature))
        except ValueError:
            return False

    def check_version(self, version_row) -> None:
        """A version on its own (e.g. the base of a pending request)."""
        if version_row is None or not self._valid(
            _version_message(version_row), version_row.signature
        ):
            raise FormulaIntegrityError(getattr(version_row, "formula_id", "?"))

    def check(self, formula, version_row) -> None:
        if version_row is None or version_row.version != formula.active_version:
            raise FormulaIntegrityError(formula.formula_id)
        digest = version_digest(
            version_row.formula_id,
            version_row.version,
            version_row.parameters,
            version_row.change_request_id,
        )
        if not self._valid(_version_message(version_row), version_row.signature):
            raise FormulaIntegrityError(formula.formula_id)
        head = _head_message(formula.formula_id, formula.active_version, digest)
        if not self._valid(head, formula.head_signature):
            raise FormulaIntegrityError(formula.formula_id)


def migrate(db, signer: FormulaSigner, formula_model, version_model) -> int:
    """Databases from before signing: add the columns and sign the EXISTING rows once (trust on
    first use). Rows with a NULL signature are never signed later: that would let an attacker
    erase a signature and have a tampered row re-signed at the next start."""
    columns = {c["name"] for c in inspect(db.engine).get_columns("formula_versions")}
    if "signature" in columns:
        return 0
    with db.engine.begin() as c:
        c.execute(text("ALTER TABLE formula_versions ADD COLUMN signature TEXT"))
        c.execute(text("ALTER TABLE formulas ADD COLUMN head_signature TEXT"))
    signed = 0
    with db.session() as s:
        for version in s.scalars(select(version_model)).all():
            signer.sign_version(version)
            signed += 1
        for formula in s.scalars(select(formula_model)).all():
            active = s.get(version_model, (formula.formula_id, formula.active_version))
            if active is not None:
                signer.sign_head(formula, active)
    return signed
