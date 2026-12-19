"""Internal PKI: offline root, online intermediate, user and service certificates, CRL."""

import shutil
from datetime import timedelta
from uuid import uuid4

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

from app.config import Settings
from app.contracts.common import LifecycleState as S
from app.contracts.common import Role
from app.crypto.ecdsa import generate_private_key
from app.main import create_app
from app.pki.ca import CertificateAuthority, CertificateRefused, PkiError, write_hierarchy
from app.services import _build_pki
from tests.helpers import API, make_csr_pem, make_user, user_headers


@pytest.fixture
def ca(services):
    return services.pki


def _issue(ca, key=None):
    key = key or generate_private_key()
    return ca.issue_user_certificate(uuid4(), make_csr_pem(key)), key


def test_user_certificate_chains_to_intermediate_and_root(ca):
    issued, _ = _issue(ca)
    cert = x509.load_pem_x509_certificate(issued.pem.encode())
    cert.verify_directly_issued_by(ca.intermediate_cert)
    ca.intermediate_cert.verify_directly_issued_by(ca.root_cert)
    ca.root_cert.verify_directly_issued_by(ca.root_cert)


def test_root_key_is_not_held_by_the_online_ca(ca):
    assert not any("root" in name and "key" in name for name in vars(ca))


def test_pki_can_load_its_intermediate_key_from_a_private_staging_file(tmp_path, services):
    paths = write_hierarchy(tmp_path / "pki")
    staged_key = tmp_path / "intermediate.key"
    shutil.copyfile(paths.online_dir / "intermediate.key", staged_key)
    (paths.online_dir / "intermediate.key").unlink()
    settings = Settings(
        pki_dir=str(paths.online_dir),
        pki_intermediate_key_file=str(staged_key),
    )

    loaded = _build_pki(settings, services.clock)
    issued, _ = _issue(loaded)
    certificate = x509.load_pem_x509_certificate(issued.pem.encode())
    certificate.verify_directly_issued_by(loaded.intermediate_cert)


def test_user_certificate_is_ecdsa_p256_valid_one_year_and_not_a_ca(ca):
    issued, key = _issue(ca)
    cert = x509.load_pem_x509_certificate(issued.pem.encode())
    assert isinstance(cert.public_key(), ec.EllipticCurvePublicKey)
    assert cert.public_key().curve.name == "secp256r1"
    assert (cert.not_valid_after_utc - cert.not_valid_before_utc).days == 365
    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    assert cert.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature


def test_user_certificate_carries_the_pseudonymous_subject_id_only(ca):
    subject_id = uuid4()
    issued = ca.issue_user_certificate(subject_id, make_csr_pem(generate_private_key(), "Amina"))
    cert = x509.load_pem_x509_certificate(issued.pem.encode())
    assert cert.subject.rfc4514_string().startswith(f"CN={subject_id}")
    assert "Amina" not in cert.subject.rfc4514_string()


def test_service_certificate_allows_server_and_client_auth(ca):
    issued = ca.issue_service_certificate("mes-service", make_csr_pem(generate_private_key()))
    cert = x509.load_pem_x509_certificate(issued.pem.encode())
    usages = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.SERVER_AUTH in usages and ExtendedKeyUsageOID.CLIENT_AUTH in usages


def test_csr_with_an_rsa_key_is_refused(ca):
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(PkiError):
        ca.issue_user_certificate(uuid4(), make_csr_pem(rsa_key))


def test_garbage_csr_is_refused(ca):
    with pytest.raises(PkiError):
        ca.issue_user_certificate(uuid4(), "not a csr")


def test_revoked_certificate_is_listed_in_a_signed_crl(ca):
    issued, _ = _issue(ca)
    ca.revoke(issued.serial, "key_compromise")
    crl = x509.load_der_x509_crl(ca.crl_der())
    assert crl.is_signature_valid(ca.intermediate_cert.public_key())
    assert int(issued.serial, 16) in {r.serial_number for r in crl}


def test_valid_certificate_passes_chain_verification(ca):
    issued, key = _issue(ca)
    verified = ca.verify(issued.serial)
    assert verified.subject_id == issued.subject_id
    assert verified.public_key.public_numbers() == key.public_key().public_numbers()


@pytest.mark.parametrize(
    ("action", "cause"),
    [("revoke", "revoked"), ("hold", "suspended")],
)
def test_revoked_or_suspended_certificate_is_refused(ca, action, cause):
    issued, _ = _issue(ca)
    getattr(ca, action)(issued.serial, *(["key_compromise"] if action == "revoke" else []))
    with pytest.raises(CertificateRefused) as error:
        ca.verify(issued.serial)
    assert error.value.cause == cause


def test_expired_certificate_is_refused(ca, services):
    issued, _ = _issue(ca)
    services.clock.advance(timedelta(days=366))
    with pytest.raises(CertificateRefused) as error:
        ca.verify(issued.serial)
    assert error.value.cause == "expired"


def test_unknown_serial_is_refused(ca):
    with pytest.raises(CertificateRefused) as error:
        ca.verify("deadbeef")
    assert error.value.cause == "unknown_certificate"


def test_certificate_from_a_foreign_ca_is_refused(ca, services):
    foreign = CertificateAuthority.ephemeral(services.pki.db, services.clock)  # same registry
    issued = foreign.issue_user_certificate(uuid4(), make_csr_pem(generate_private_key()))
    with pytest.raises(CertificateRefused) as error:
        ca.verify(issued.serial)
    assert error.value.cause == "bad_chain"


def test_a_held_certificate_can_be_released_but_a_revoked_one_cannot(ca):
    issued, _ = _issue(ca)
    ca.hold(issued.serial)
    ca.unhold(issued.serial)
    assert ca.verify(issued.serial)
    ca.revoke(issued.serial, "key_compromise")
    with pytest.raises(PkiError):
        ca.unhold(issued.serial)


def test_certificate_state_follows_the_lifecycle_state(app, services):
    user = make_user(app, [Role.AUTHOR])
    verify = lambda: services.pki.verify(user.serial)  # noqa: E731
    assert verify()
    services.identity.transition(user.subject_id, S.SUSPENDED, actor="t", reason="lost token")
    with pytest.raises(CertificateRefused):
        verify()
    services.identity.transition(user.subject_id, S.ACTIVE, actor="t", reason="found")
    assert verify()
    services.identity.transition(user.subject_id, S.REVOKED, actor="t", reason="left company")
    with pytest.raises(CertificateRefused):
        verify()


def test_hierarchy_can_be_written_and_loaded_with_the_root_key_kept_offline(tmp_path, services):
    from app.pki.ca import write_hierarchy

    paths = write_hierarchy(tmp_path / "out")
    assert paths.root_key.parent != paths.online_dir
    assert not list(paths.online_dir.glob("root*.key"))
    loaded = CertificateAuthority.load(paths.online_dir, services.pki.db, services.clock)
    issued = loaded.issue_user_certificate(uuid4(), make_csr_pem(generate_private_key()))
    assert loaded.verify(issued.serial)


def test_application_refuses_to_start_without_key_material():
    settings = Settings(allow_ephemeral_keys=False, enable_rate_limit=False)
    with pytest.raises(RuntimeError, match="PKI"):
        create_app(settings)


def test_sec_admin_issues_a_certificate_through_the_api(app, client):
    admin, _ = user_headers(app, Role.SEC_ADMIN)
    from tests.helpers import make_subject

    target = make_subject(app, [Role.AUTHOR])
    body = {"subject_id": str(target), "csr_pem": make_csr_pem(generate_private_key())}
    response = client.post(f"{API}/pki/certificates", json=body, headers=admin)
    assert response.status_code == 201, response.text
    assert response.json()["status"] == "valid" and response.json()["subject_id"] == str(target)


def test_certificate_hold_through_the_api_then_crl_is_public(app, client):
    admin, _ = user_headers(app, Role.SEC_ADMIN)
    user = make_user(app, [Role.AUTHOR])
    r = client.post(
        f"{API}/pki/certificates/{user.serial}/revoke",
        json={"reason": "certificate_hold"},
        headers=admin,
    )
    assert r.status_code == 200 and r.json()["status"] == "suspended"
    r = client.post(
        f"{API}/pki/certificates/{user.serial}/revoke",
        json={"reason": "key_compromise"},
        headers=admin,
    )
    assert r.json()["status"] == "revoked"
    crl = client.get(f"{API}/pki/crl")  # no token: a CRL is public
    assert crl.status_code == 200
    assert int(user.serial, 16) in {x.serial_number for x in x509.load_der_x509_crl(crl.content)}


def test_csr_with_a_corrupted_signature_is_refused(ca):
    """The CA must not certify a key whose owner did not sign the request (proof of possession)."""
    from cryptography.hazmat.primitives import serialization

    good = x509.load_pem_x509_csr(make_csr_pem(generate_private_key()).encode())
    der = good.public_bytes(serialization.Encoding.DER)
    tampered = x509.load_der_x509_csr(der[:-1] + bytes([der[-1] ^ 0x01]))
    assert tampered.is_signature_valid is False  # a property, not a method
    with pytest.raises(PkiError, match="signature"):
        ca.issue_user_certificate(
            uuid4(), tampered.public_bytes(serialization.Encoding.PEM).decode()
        )
