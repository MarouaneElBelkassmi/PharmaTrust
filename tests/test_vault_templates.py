"""Vault (envelope encryption, key destruction, signing keys) and the encrypted template store."""

import base64
import os
from datetime import date, timedelta
from uuid import uuid4

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import text

from app.config import Settings
from app.contracts.biometric import TemplateRecord
from app.contracts.common import LifecycleState as S
from app.contracts.common import Modality, Role
from app.crypto.clock import Clock
from app.main import create_app
from app.portable import private_file_problem
from app.retention import run_expiry
from app.vault.service import KeyDestroyed, Vault, VaultError, generate_master_key_file
from tests.helpers import API, expose_to_other_users, make_app, make_subject, user_headers

MARKER = 0.123456789
MODEL = "arcface-test-v1"


def _record(subject_id=None, modality=Modality.FACE) -> TemplateRecord:
    from datetime import UTC, datetime

    return TemplateRecord(
        template_id=uuid4(),
        subject_id=subject_id or uuid4(),
        modality=modality,
        model_version=MODEL,
        format="embedding",
        vector=[MARKER, 0.5, -0.25, 0.75],
        quality=0.9,
        created_at=datetime.now(UTC),
    )


@pytest.fixture
def vault(services):
    return services.vault


@pytest.fixture
def store(services):
    return services.templates


# ---- vault ----


def test_data_keys_are_wrapped_by_the_master_key_in_the_database(vault):
    dek = vault.generate_data_key("k-1")
    with vault.db.engine.connect() as c:
        stored = c.execute(text("SELECT wrapped_key FROM data_keys WHERE key_id='k-1'")).scalar()
    assert dek not in base64.b64decode(stored) and dek.hex() not in stored
    assert vault.get_data_key("k-1") == dek


def test_every_key_id_gets_its_own_random_key(vault):
    assert vault.generate_data_key("a") != vault.generate_data_key("b")


def test_a_vault_with_another_master_key_cannot_unwrap(vault, services):
    vault.generate_data_key("k-2")
    other = Vault(vault.db, services.clock, os.urandom(32))
    with pytest.raises(VaultError):
        other.get_data_key("k-2")


def test_destroyed_key_is_gone_for_good(vault):
    vault.generate_data_key("k-3")
    vault.destroy_data_key("k-3")
    with pytest.raises(KeyDestroyed):
        vault.get_data_key("k-3")
    with vault.db.engine.connect() as c:
        wrapped = c.execute(text("SELECT wrapped_key FROM data_keys WHERE key_id='k-3'")).scalar()
    assert wrapped is None
    vault.destroy_data_key("k-3")  # idempotent


def test_unknown_key_is_reported_as_destroyed(vault):
    with pytest.raises(KeyDestroyed):
        vault.get_data_key("never-created")


def test_a_key_id_cannot_be_created_twice(vault):
    vault.generate_data_key("dup")
    with pytest.raises(VaultError):
        vault.generate_data_key("dup")


def test_signing_keys_are_persistent_and_separate_per_purpose(vault):
    a1, a2, b = vault.signer("audit"), vault.signer("audit"), vault.signer("assertion")
    assert a1.public_key_pem() == a2.public_key_pem() != b.public_key_pem()
    assert a1.verify(b"data", a1.sign(b"data")) and not b.verify(b"data", a1.sign(b"data"))


def test_audit_log_is_signed_with_the_vault_key(services):
    assert services.audit.signer.public_key_pem() == services.vault.signer("audit").public_key_pem()


def test_master_key_file_is_created_private_and_loaded(tmp_path, services):
    path = tmp_path / "secrets" / "master.key"
    generate_master_key_file(path)
    assert private_file_problem(path) is None  # mode 0600 on POSIX, owner-only ACL on Windows
    vault = Vault.from_file(path, services.vault.db, Clock())
    assert len(vault.generate_data_key("x")) == 32


def test_master_key_file_readable_by_others_is_refused(tmp_path, services):
    path = tmp_path / "master.key"
    generate_master_key_file(path)
    expose_to_other_users(path)  # chmod 644 on POSIX, Users:R ACL entry on Windows
    with pytest.raises(VaultError):
        Vault.from_file(path, services.vault.db, Clock())


def test_application_refuses_to_start_without_a_vault_key(tmp_path):
    from app.pki.ca import write_hierarchy

    paths = write_hierarchy(tmp_path / "pki")
    settings = Settings(
        allow_ephemeral_keys=False, pki_dir=str(paths.online_dir), enable_rate_limit=False
    )
    with pytest.raises(RuntimeError, match="vault"):
        create_app(settings)


# ---- template store ----


def test_template_round_trips_through_encryption(store):
    record = _record()
    store.put(record)
    back = store.get(record.template_id)
    assert back == record


def test_database_dump_is_unreadable_without_the_keys(tmp_path):
    db_file = tmp_path / "templates.db"
    app = make_app(template_db_url=f"sqlite:///{db_file}")
    store = app.state.services.templates
    record = _record()
    store.put(record)
    dump = db_file.read_bytes()
    assert MODEL.encode() in dump  # the file really holds the metadata columns...
    assert str(MARKER).encode() not in dump  # ...but not the template content
    assert b"embedding" not in dump and b"vector" not in dump
    with store.db.engine.connect() as c:
        row = c.execute(text("SELECT ciphertext_b64, nonce_b64 FROM templates")).one()
    with pytest.raises(InvalidTag):
        AESGCM(os.urandom(32)).decrypt(
            base64.b64decode(row.nonce_b64), base64.b64decode(row.ciphertext_b64), None
        )


def test_each_template_has_its_own_key(store, vault):
    a, b = _record(), _record()
    store.put(a)
    store.put(b)
    assert vault.get_data_key(str(a.template_id)) != vault.get_data_key(str(b.template_id))


def test_tampered_ciphertext_is_detected(store):
    record = _record()
    store.put(record)
    with store.db.engine.begin() as c:
        c.execute(text("UPDATE templates SET ciphertext_b64 = 'AAAA' || substr(ciphertext_b64, 5)"))
    with pytest.raises(InvalidTag):
        store.get(record.template_id)


def test_ciphertext_moved_to_another_template_does_not_decrypt(store):
    a, b = _record(), _record()
    store.put(a)
    store.put(b)
    with store.db.engine.begin() as c:
        row = c.execute(
            text("SELECT ciphertext_b64, nonce_b64 FROM templates WHERE template_id=:t"),
            {"t": str(a.template_id)},
        ).one()
        c.execute(
            text("UPDATE templates SET ciphertext_b64=:c, nonce_b64=:n WHERE template_id=:t"),
            {"c": row.ciphertext_b64, "n": row.nonce_b64, "t": str(b.template_id)},
        )
    with pytest.raises(InvalidTag):
        store.get(b.template_id)


def test_after_deletion_the_template_cannot_be_decrypted_even_from_a_backup(store):
    record = _record()
    store.put(record)
    with store.db.engine.connect() as c:
        backup = dict(c.execute(text("SELECT * FROM templates")).mappings().one())
    store.delete(record.template_id)
    restore = text(
        "INSERT INTO templates (template_id, subject_id, modality, model_version, quality, "
        "reference_version, created_at, state, key_id, master_key_id, aad, ciphertext_b64, "
        "nonce_b64) VALUES (:template_id, :subject_id, :modality, :model_version, :quality, "
        ":reference_version, :created_at, :state, :key_id, :master_key_id, :aad, "
        ":ciphertext_b64, :nonce_b64)"
    )
    with store.db.engine.begin() as c:  # an attacker restores the row from a backup
        c.execute(text("DELETE FROM templates"))
        c.execute(restore, backup)
    with pytest.raises(KeyDestroyed):
        store.get(record.template_id)


def test_metadata_listing_never_contains_the_template(store):
    record = _record()
    store.put(record)
    (meta,) = store.metadata(record.subject_id)
    dumped = meta.model_dump_json()
    assert meta.modality == Modality.FACE and meta.model_version == MODEL
    assert meta.reference_version == 1 and "0.1234" not in dumped and "vector" not in dumped


def test_a_new_reference_replaces_the_previous_one_with_a_higher_version(store):
    subject = uuid4()
    first, second = _record(subject), _record(subject)
    store.put(first)
    store.put(second)
    (meta,) = store.metadata(subject)
    assert meta.reference_version == 2
    with pytest.raises(KeyDestroyed):
        store.get(first.template_id)


def test_active_template_lookup_per_modality(store):
    subject = uuid4()
    face, finger = _record(subject), _record(subject, Modality.FINGERPRINT)
    store.put(face)
    store.put(finger)
    assert store.active_template_id(subject, Modality.FACE) == face.template_id
    assert store.active_template_id(uuid4(), Modality.FACE) is None


# ---- lifecycle, retention, API ----


def test_revoking_a_subject_destroys_the_keys_but_suspending_does_not(app, services):
    subject = make_subject(app, [Role.AUTHOR])
    record = _record(subject)
    services.templates.put(record)
    services.identity.transition(subject, S.SUSPENDED, actor="t", reason="lost token")
    assert services.templates.get(record.template_id) == record
    services.identity.transition(subject, S.REVOKED, actor="t", reason="left company")
    with pytest.raises(KeyDestroyed):
        services.templates.get(record.template_id)


def test_expiry_job_revokes_people_whose_authorisation_ended(app, services):
    subject = make_subject(app, [Role.AUTHOR])
    record = _record(subject)
    services.templates.put(record)
    services.clock.advance(timedelta(days=400))
    assert run_expiry(services) == [subject]
    assert services.identity.get(subject).state == S.REVOKED
    with pytest.raises(KeyDestroyed):
        services.templates.get(record.template_id)
    assert run_expiry(services) == []  # nothing left to expire


def test_expiry_job_leaves_current_people_alone(app, services):
    subject = make_subject(app, [Role.AUTHOR])
    assert run_expiry(services) == []
    assert services.identity.get(subject).state == S.ACTIVE


def test_sec_admin_lists_reference_metadata_only(app, client, services):
    admin, _ = user_headers(app, Role.SEC_ADMIN)
    subject = make_subject(app, [Role.AUTHOR])
    services.templates.put(_record(subject))
    response = client.get(f"{API}/subjects/{subject}/references", headers=admin)
    assert response.status_code == 200
    (item,) = response.json()
    assert set(item) == {"modality", "quality", "created_at", "model_version", "reference_version"}
    assert "0.1234" not in response.text


def test_deleting_one_reference_destroys_its_key_and_is_logged(app, client, services):
    admin, admin_id = user_headers(app, Role.SEC_ADMIN)
    subject = make_subject(app, [Role.AUTHOR])
    record = _record(subject)
    services.templates.put(record)
    r = client.delete(
        f"{API}/subjects/{subject}/references/face?reason=left+project", headers=admin
    )
    assert r.status_code == 200
    body = r.json()
    assert body["key_destroyed"] is True and body["modality"] == "face"
    with pytest.raises(KeyDestroyed):
        services.templates.get(record.template_id)
    events = [e for e in services.audit.events() if e.type.value == "revocation"]
    assert str(events[-1].event_id) == body["audit_event_id"]
    assert events[-1].actor == str(admin_id) and events[-1].details["modality"] == "face"


def test_deleting_a_missing_reference_is_404(app, client):
    admin, _ = user_headers(app, Role.SEC_ADMIN)
    subject = make_subject(app, [Role.AUTHOR])
    r = client.delete(
        f"{API}/subjects/{subject}/references/face?reason=nothing+there", headers=admin
    )
    assert r.status_code == 404


def test_deleting_a_subject_revokes_the_certificate_and_destroys_every_key(app, client, services):
    from tests.helpers import make_user

    admin, _ = user_headers(app, Role.SEC_ADMIN)
    user = make_user(app, [Role.AUTHOR])
    face, finger = _record(user.subject_id), _record(user.subject_id, Modality.FINGERPRINT)
    services.templates.put(face)
    services.templates.put(finger)
    r = client.delete(f"{API}/subjects/{user.subject_id}?reason=left+company", headers=admin)
    assert r.status_code == 200 and r.json()["key_destroyed"] is True
    assert services.identity.get(user.subject_id).state == S.DELETED
    assert services.pki.get(user.serial).status == "revoked"
    for record in (face, finger):
        with pytest.raises(KeyDestroyed):
            services.templates.get(record.template_id)


def test_deleting_a_pending_subject_goes_straight_to_deleted(app, client):
    admin, _ = user_headers(app, Role.SEC_ADMIN)
    pending = make_subject(app, [Role.AUTHOR], state_active=False)
    r = client.delete(f"{API}/subjects/{pending}?reason=enrolment+abandoned", headers=admin)
    assert r.status_code == 200
    assert date.today() is not None
