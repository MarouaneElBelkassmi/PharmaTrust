"""Generate a user key pair and a certificate request (CSR) for the demo.

    python scripts/make_user_keys.py [--out DIR] [--passphrase-file FILE]

Writes user.key.json, the private key ENCRYPTED with a passphrase (PBKDF2-SHA256 600 000
iterations + AES-256-GCM, app/crypto/keyfile.py; owner-only file), and user.csr.pem. The
passphrase is asked twice (at least 12 characters) unless --passphrase-file is given. The
validator pastes the CSR at enrolment; the user picks user.key.json and types the passphrase in
the login screen. PROTOTYPE: a real deployment generates the key on a hardware token and never
exports it.
"""

import argparse
import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

from app.crypto.ecdsa import generate_private_key  # noqa: E402
from app.crypto.keyfile import MIN_PASSPHRASE, encrypt_private_key  # noqa: E402
from app.portable import write_private_file  # noqa: E402


def read_passphrase(path: Path | None) -> str:
    if path is not None:
        passphrase = path.read_text(encoding="utf-8").rstrip("\r\n")
    else:
        passphrase = getpass.getpass("Key passphrase: ")
        if getpass.getpass("Again: ") != passphrase:
            raise SystemExit("the two passphrases differ")
    if len(passphrase) < MIN_PASSPHRASE:
        raise SystemExit(f"the passphrase must have at least {MIN_PASSPHRASE} characters")
    return passphrase


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=".", type=Path)
    parser.add_argument("--name", default="PharmaTrust user")
    parser.add_argument("--passphrase-file", type=Path, default=None)
    args = parser.parse_args()
    passphrase = read_passphrase(args.passphrase_file)
    args.out.mkdir(parents=True, exist_ok=True)
    key = generate_private_key()
    key_file = args.out / "user.key.json"
    write_private_file(key_file, encrypt_private_key(key, passphrase).encode() + b"\n")
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, args.name)]))
        .sign(key, hashes.SHA256())
    )
    (args.out / "user.csr.pem").write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    print(f"Wrote {key_file} (encrypted, keep private) and {args.out / 'user.csr.pem'}")


if __name__ == "__main__":
    main()
