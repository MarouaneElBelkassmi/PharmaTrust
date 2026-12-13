"""Compact JWS with ES256 (RFC 7515), built on the shared ECDSA helpers.

Signatures are raw r||s (64 bytes), base64url, so standard libraries verify them.
"""

import base64
import json

from app.crypto.ecdsa import canonical_json, verify_raw


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign_jws(signer, claims: dict) -> str:
    header = {"alg": "ES256", "typ": "JWT"}
    signing_input = f"{b64u(canonical_json(header))}.{b64u(canonical_json(claims))}"
    return f"{signing_input}.{b64u(signer.sign(signing_input.encode()))}"


def verify_jws(public_key, token: str) -> dict | None:
    """The claims when the signature is valid, else None."""
    try:
        head, payload, signature = token.split(".")
        if json.loads(b64u_decode(head)).get("alg") != "ES256":
            return None
        if not verify_raw(public_key, f"{head}.{payload}".encode(), b64u_decode(signature)):
            return None
        return json.loads(b64u_decode(payload))
    except (ValueError, TypeError, KeyError):
        return None
