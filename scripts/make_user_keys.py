"""Generate a user key pair and a certificate request (CSR) for the demo.

    python scripts/make_user_keys.py [--out DIR]

Writes user.key.pem (PKCS#8, UNENCRYPTED, mode 0600) and user.csr.pem. The validator pastes the
CSR at enrolment; the user picks user.key.pem in the login screen. PROTOTYPE: a real deployment
generates the key on a hardware token and never exports it.
"""

import argparse
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

from app.crypto.ecdsa import generate_private_key


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=".", type=Path)
    parser.add_argument("--name", default="PharmaTrust user")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    key = generate_private_key()
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    fd = os.open(args.out / "user.key.pem", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(key_pem)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, args.name)]))
        .sign(key, hashes.SHA256())
    )
    (args.out / "user.csr.pem").write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    print(f"Wrote {args.out}/user.key.pem (keep private) and {args.out}/user.csr.pem")


if __name__ == "__main__":
    main()
