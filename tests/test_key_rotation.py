"""A6: the master key can be rotated: every data key and signing key is re-wrapped under a new
master key in one transaction, and the old key is then useless."""

import base64
import os
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import text

from app.crypto.clock import Clock
from app.db import Database
from app.portable import private_file_problem
from app.vault.service import (
    FileKeyWrapper,
    Vault,
    VaultError,
    generate_master_key_file,
    read_master_key_file,
)

ROOT = Path(__file__).resolve().parent.parent
OLD, NEW = os.urandom(32), os.urandom(32)


@pytest.fixture
def db(tmp_path):
    return Database(f"sqlite:///{(tmp_path / 'vault.db').as_posix()}")


def _filled(db):
    vault = Vault(db, Clock(), OLD)
    keys = {f"k-{i}": vault.generate_data_key(f"k-{i}") for i in range(5)}
    vault.destroy_data_key("k-4")
    vault.signer("audit")
    return keys


def _public(signer):
    from cryptography.hazmat.primitives import serialization

    return signer._private_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def test_rotation_rewraps_every_key_and_the_old_key_no_longer_opens_them(db):
    keys = _filled(db)
    audit_public = _public(Vault(db, Clock(), OLD).signer("audit"))
    rotating = Vault(db, Clock(), NEW, "mk-2", previous={"mk-1": OLD})
    counts = rotating.rewrap_all()
    assert counts == {"data_keys": 4, "signing_keys": 1}
    after = Vault(db, Clock(), NEW, "mk-2")  # the new key alone is enough
    for key_id in ("k-0", "k-1", "k-2", "k-3"):
        assert after.get_data_key(key_id) == keys[key_id]
    assert _public(after.signer("audit")) == audit_public  # same signing key, re-wrapped
    with db.engine.connect() as c:
        ids = {row[0] for row in c.execute(text("SELECT master_key_id FROM data_keys"))}
        ids |= {row[0] for row in c.execute(text("SELECT master_key_id FROM signing_keys"))}
    assert ids == {"mk-2"}
    with pytest.raises(VaultError):
        Vault(db, Clock(), OLD).get_data_key("k-0")
    with pytest.raises(VaultError):
        Vault(db, Clock(), OLD).signer("audit")


def test_an_interrupted_rotation_leaves_everything_on_the_old_key(db, monkeypatch):
    keys = _filled(db)
    rotating = Vault(db, Clock(), NEW, "mk-2", previous={"mk-1": OLD})
    calls = {"n": 0}
    real = FileKeyWrapper.wrap

    def crash_on_third(self, plaintext, aad):
        calls["n"] += 1
        if calls["n"] == 3:
            raise RuntimeError("power cut")
        return real(self, plaintext, aad)

    monkeypatch.setattr(FileKeyWrapper, "wrap", crash_on_third)
    with pytest.raises(RuntimeError):
        rotating.rewrap_all()
    monkeypatch.undo()
    old_only = Vault(db, Clock(), OLD)
    assert all(old_only.get_data_key(k) == keys[k] for k in ("k-0", "k-1", "k-2", "k-3"))
    old_only.signer("audit")
    # and the rotation can simply be run again
    assert rotating.rewrap_all() == {"data_keys": 4, "signing_keys": 1}
    assert Vault(db, Clock(), NEW, "mk-2").get_data_key("k-2") == keys["k-2"]


def test_new_keys_are_wrapped_with_the_current_master_key(db):
    vault = Vault(db, Clock(), NEW, "mk-2", previous={"mk-1": OLD})
    vault.generate_data_key("fresh")
    assert Vault(db, Clock(), NEW, "mk-2").get_data_key("fresh")


def test_a_row_wrapped_by_an_unknown_master_key_is_refused_clearly(db):
    Vault(db, Clock(), OLD).generate_data_key("k")
    with pytest.raises(VaultError, match="mk-1"):
        Vault(db, Clock(), NEW, "mk-2").get_data_key("k")


def test_an_existing_signing_key_table_without_the_column_is_migrated(tmp_path):
    db = Database(f"sqlite:///{(tmp_path / 'old.db').as_posix()}")
    with db.engine.begin() as c:  # the schema before A6
        c.execute(
            text(
                "CREATE TABLE signing_keys (purpose VARCHAR(32) PRIMARY KEY, wrapped_key TEXT,"
                " nonce VARCHAR(32), created_at DATETIME)"
            )
        )
    # write a row the pre-A6 way: AAD signing|purpose, no master_key_id column
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from app.crypto.ecdsa import EcdsaSigner, b64e

    signer = EcdsaSigner.generate()
    der = signer._private_key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    nonce = os.urandom(12)
    with db.engine.begin() as c:
        c.execute(
            text("INSERT INTO signing_keys VALUES ('audit', :w, :n, '2026-01-01 00:00:00')"),
            {"w": b64e(AESGCM(OLD).encrypt(nonce, der, b"signing|audit")), "n": b64e(nonce)},
        )
    vault = Vault(db, Clock(), OLD)
    assert _public(vault.signer("audit")) == _public(signer)


def test_key_files_carry_their_id_and_legacy_files_read_as_mk_1(tmp_path):
    legacy = tmp_path / "legacy.key"
    generate_master_key_file(legacy)
    assert read_master_key_file(legacy)[0] == "mk-1"
    named = tmp_path / "named.key"
    generate_master_key_file(named, key_id="mk-7")
    key_id, key = read_master_key_file(named)
    assert key_id == "mk-7" and len(key) == 32
    assert named.read_text(encoding="utf-8").startswith("mk-7:")
    assert base64.b64decode(named.read_text(encoding="utf-8").split(":")[1]) == key


def _run(*args, cwd):
    return subprocess.run(  # noqa: S603 - fixed command
        [sys.executable, str(ROOT / "scripts" / "rotate_master_key.py"), *map(str, args)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=cwd,
        timeout=120,
    )


def test_the_rotation_script_creates_the_new_key_and_rewraps(tmp_path):
    db_path = tmp_path / "vault.db"
    db = Database(f"sqlite:///{db_path.as_posix()}")
    old = tmp_path / "secrets" / "master.key"
    generate_master_key_file(old)
    vault = Vault.from_file(old, db, Clock())
    secret = vault.generate_data_key("k")
    vault.signer("assertion")
    db.engine.dispose()
    new = tmp_path / "secrets" / "master-2.key"
    run = _run("--db", f"sqlite:///{db_path.as_posix()}", "--old", old, "--new", new, cwd=tmp_path)
    assert run.returncode == 0, run.stderr
    assert "1 data keys, 1 signing keys" in run.stdout
    assert private_file_problem(new) is None and read_master_key_file(new)[0] == "mk-2"
    assert (
        Vault.from_file(new, Database(f"sqlite:///{db_path.as_posix()}"), Clock()).get_data_key("k")
        == secret
    )
    again = _run(
        "--db", f"sqlite:///{db_path.as_posix()}", "--old", old, "--new", new, cwd=tmp_path
    )
    assert again.returncode != 0  # never overwrites an existing new key


# ---- improvements 3.4: rotation log, failed rotation, backup and restore ----------------------


def test_each_rotation_is_recorded_with_the_rewrap(db):
    _filled(db)
    counts = Vault(db, Clock(), NEW, "mk-2", previous={"mk-1": OLD}).rewrap_all()
    (rotation,) = Vault(db, Clock(), NEW, "mk-2").unaudited_rotations()
    assert rotation["old_key_ids"] == ["mk-1"] and rotation["new_key_id"] == "mk-2"
    assert rotation["data_keys"] == counts["data_keys"] and rotation["signing_keys"] == 1


def test_an_interrupted_rotation_records_nothing(db, monkeypatch):
    _filled(db)
    rotating = Vault(db, Clock(), NEW, "mk-2", previous={"mk-1": OLD})
    monkeypatch.setattr(
        FileKeyWrapper, "wrap", lambda *a: (_ for _ in ()).throw(RuntimeError("power cut"))
    )
    with pytest.raises(RuntimeError):
        rotating.rewrap_all()
    monkeypatch.undo()
    assert rotating.unaudited_rotations() == []


def test_the_next_start_puts_the_rotation_in_the_audit_log(tmp_path):
    from tests.helpers import make_settings

    key = tmp_path / "master.key"
    generate_master_key_file(key)
    url = f"sqlite:///{(tmp_path / 'vault.db').as_posix()}"
    Vault.from_file(key, Database(url), Clock()).signer("audit")
    new = tmp_path / "master-2.key"
    run = _run("--db", url, "--old", key, "--new", new, cwd=tmp_path)
    assert run.returncode == 0, run.stderr
    from app.main import create_app

    app = create_app(make_settings(vault_master_key_file=str(new), vault_db_url=url))
    rotated = [
        e for e in app.state.services.audit.events(limit=100) if e.outcome == "master_key_rotated"
    ]
    assert len(rotated) == 1 and rotated[0].details["new_key_id"] == "mk-2"
    assert app.state.services.vault.unaudited_rotations() == []


def test_a_rotation_with_the_wrong_old_key_changes_nothing_and_leaves_no_new_key(tmp_path):
    url = f"sqlite:///{(tmp_path / 'vault.db').as_posix()}"
    real = tmp_path / "master.key"
    generate_master_key_file(real)
    vault = Vault.from_file(real, Database(url), Clock())
    secret = vault.generate_data_key("k")
    vault.db.engine.dispose()
    wrong = tmp_path / "other.key"
    generate_master_key_file(wrong)
    new = tmp_path / "master-2.key"
    run = _run("--db", url, "--old", wrong, "--new", new, cwd=tmp_path)
    assert run.returncode != 0 and "does not unwrap" in run.stdout + run.stderr
    assert not new.exists()
    assert Vault.from_file(real, Database(url), Clock()).get_data_key("k") == secret


def test_a_backup_taken_before_a_rotation_needs_the_old_key(tmp_path):
    import shutil

    path = tmp_path / "vault.db"
    url = f"sqlite:///{path.as_posix()}"
    db = Database(url)
    secret = Vault(db, Clock(), OLD).generate_data_key("k")
    db.engine.dispose()
    shutil.copy(path, tmp_path / "backup.db")
    rotated = Database(url)
    Vault(rotated, Clock(), NEW, "mk-2", previous={"mk-1": OLD}).rewrap_all()
    rotated.engine.dispose()
    shutil.copy(tmp_path / "backup.db", path)  # restore the old backup
    restored = Database(url)
    with pytest.raises(VaultError, match="mk-1"):
        Vault(restored, Clock(), NEW, "mk-2").get_data_key("k")  # names the key it needs
    assert Vault(restored, Clock(), NEW, "mk-2", previous={"mk-1": OLD}).get_data_key("k") == secret
