"""Passphrase-encrypted user key file (A5), shared format between Python and frontend/trust.js.

    {"format": "pharmatrust-encrypted-key-v1", "kdf": "PBKDF2-SHA256", "iterations": 600000,
     "salt": b64(16 bytes), "cipher": "AES-256-GCM", "nonce": b64(12 bytes),
     "ciphertext": b64(GCM(PKCS#8 DER) with the format string as AAD)}

600 000 PBKDF2-SHA256 iterations is the OWASP 2023 recommendation and what WebCrypto can run
in the browser. A stolen file still allows an offline guessing attack: the strength is the
passphrase's. PROTOTYPE: a hardware token that never exports the key is the real answer.
"""

import base64
import json
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

FORMAT = "pharmatrust-encrypted-key-v1"
ITERATIONS = 600_000
MIN_PASSPHRASE = 12


class KeyFileError(Exception):
    pass


def _derive(passphrase: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(passphrase.encode("utf-8"))


def encrypt_private_key(
    key: ec.EllipticCurvePrivateKey, passphrase: str, *, iterations: int = ITERATIONS
) -> str:
    der = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    ciphertext = AESGCM(_derive(passphrase, salt, iterations)).encrypt(nonce, der, FORMAT.encode())
    b64 = lambda raw: base64.b64encode(raw).decode()  # noqa: E731
    return json.dumps(
        {
            "format": FORMAT,
            "kdf": "PBKDF2-SHA256",
            "iterations": iterations,
            "salt": b64(salt),
            "cipher": "AES-256-GCM",
            "nonce": b64(nonce),
            "ciphertext": b64(ciphertext),
        },
        indent=2,
    )


def decrypt_private_key(content: str, passphrase: str) -> ec.EllipticCurvePrivateKey:
    try:
        doc = json.loads(content)
        if doc["format"] != FORMAT or doc["kdf"] != "PBKDF2-SHA256":
            raise KeyFileError("not a PharmaTrust key file")
        if int(doc["iterations"]) < ITERATIONS:
            raise KeyFileError("key file protection is too weak")
        salt, nonce, ciphertext = (
            base64.b64decode(doc[k]) for k in ("salt", "nonce", "ciphertext")
        )
        aead = AESGCM(_derive(passphrase, salt, int(doc["iterations"])))
        der = aead.decrypt(nonce, ciphertext, FORMAT.encode())
    except InvalidTag as exc:
        raise KeyFileError("wrong passphrase or damaged key file") from exc
    except (ValueError, KeyError, TypeError) as exc:
        raise KeyFileError("not a PharmaTrust key file") from exc
    return serialization.load_der_private_key(der, None)
