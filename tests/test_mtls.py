"""mTLS with the internal PKI: the same service certificates secure module-to-module links.

The monolith calls its modules in-process; this test proves the PKI issues certificates that
work for real mutual TLS 1.3 (client certificate required, revocation checked).
"""

import socket
import ssl
import threading

import pytest
from cryptography.hazmat.primitives import serialization

from app.crypto.ecdsa import generate_private_key
from app.pki.ca import CertificateAuthority
from tests.helpers import make_csr_pem


def _pem_key(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _write_identity(directory, name, ca, ssl_role):
    key = generate_private_key()
    issued = ca.issue_service_certificate(name, make_csr_pem(key, name))
    cert_file, key_file = directory / f"{name}.crt", directory / f"{name}.key"
    cert_file.write_text(issued.pem + ca.intermediate_pem)
    key_file.write_bytes(_pem_key(key))
    return issued, str(cert_file), str(key_file)


def _handshake(server_ctx, client_ctx):
    """Run one connection; return (server_ok, client_ok, negotiated_version)."""
    outcome = {"server": False}
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(5)

    def serve():
        try:
            conn, _ = listener.accept()
            with server_ctx.wrap_socket(conn, server_side=True) as tls:
                tls.recv(4)
                tls.sendall(b"pong")
                outcome["server"] = True
        except (OSError, ssl.SSLError):
            pass

    thread = threading.Thread(target=serve)
    thread.start()
    version, client_ok = None, False
    try:
        with socket.create_connection(listener.getsockname(), timeout=5) as raw:
            with client_ctx.wrap_socket(raw, server_hostname="mes-service") as tls:
                tls.sendall(b"ping")
                client_ok = tls.recv(4) == b"pong"
                version = tls.version()
    except (OSError, ssl.SSLError):
        pass
    thread.join()
    listener.close()
    return outcome["server"], client_ok, version


@pytest.fixture
def parties(tmp_path, services):
    ca = services.pki
    (tmp_path / "ca.pem").write_text(ca.root_pem + ca.intermediate_pem)
    server = _write_identity(tmp_path, "mes-service", ca, "server")
    client = _write_identity(tmp_path, "auth-service", ca, "client")
    return ca, tmp_path, server, client


def _server_ctx(tmp_path, server, crl_pem=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(server[1], server[2])
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(tmp_path / "ca.pem"))
    if crl_pem:
        (tmp_path / "crl.pem").write_text(crl_pem)
        ctx.load_verify_locations(cafile=str(tmp_path / "crl.pem"))
        ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    return ctx


def _client_ctx(tmp_path, client=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = False
    ctx.load_verify_locations(cafile=str(tmp_path / "ca.pem"))
    if client:
        ctx.load_cert_chain(client[1], client[2])
    return ctx


def test_mutual_tls_1_3_works_with_certificates_from_the_internal_ca(parties):
    _, tmp_path, server, client = parties
    server_ok, client_ok, version = _handshake(
        _server_ctx(tmp_path, server), _client_ctx(tmp_path, client)
    )
    assert server_ok and client_ok and version == "TLSv1.3"


def test_a_client_without_a_certificate_is_refused(parties):
    _, tmp_path, server, _ = parties
    server_ok, client_ok, _ = _handshake(_server_ctx(tmp_path, server), _client_ctx(tmp_path))
    assert not server_ok and not client_ok


def test_a_client_certificate_from_another_ca_is_refused(parties, tmp_path_factory, services):
    _, tmp_path, server, _ = parties
    rogue_ca = CertificateAuthority.ephemeral(services.pki.db, services.clock)
    rogue_dir = tmp_path_factory.mktemp("rogue")
    rogue = _write_identity(rogue_dir, "auth-service", rogue_ca, "client")
    server_ok, client_ok, _ = _handshake(
        _server_ctx(tmp_path, server), _client_ctx(tmp_path, rogue)
    )
    assert not server_ok and not client_ok


def test_a_revoked_client_certificate_is_refused_when_the_crl_is_checked(parties):
    ca, tmp_path, server, client = parties
    ca.revoke(client[0].serial, "key_compromise")
    from cryptography import x509

    crl_pem = x509.load_der_x509_crl(ca.crl_der()).public_bytes(serialization.Encoding.PEM).decode()
    server_ok, client_ok, _ = _handshake(
        _server_ctx(tmp_path, server, crl_pem), _client_ctx(tmp_path, client)
    )
    assert not server_ok and not client_ok
