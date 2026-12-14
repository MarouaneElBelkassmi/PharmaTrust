"""Binding of a sample to the user's key and the one-time challenge.

The workstation signs `sample|challenge_id|modality|digest` with the user's private key. A
capture injected into the API without the key, or replayed on another challenge, is refused.
LIMIT: this proves which key-holder sent the sample, not that a live finger was on a sensor
(there is no sensor in this prototype).
"""

import base64
import hashlib

from cryptography.hazmat.primitives.asymmetric import ec

from app.contracts.biometric import BiometricSample
from app.crypto.ecdsa import b64d, verify_raw


class SampleBindingError(Exception):
    pass


def sample_digest(sample: BiometricSample) -> str:
    image = base64.b64decode(sample.image_b64)
    extras = b"".join(base64.b64decode(e) for e in sample.extra_images_b64)
    return hashlib.sha256(image + extras).hexdigest()


def verify_sample_binding(sample: BiometricSample, public_key: ec.EllipticCurvePublicKey) -> None:
    message = (
        f"sample|{sample.challenge_id}|{sample.modality.value}|{sample_digest(sample)}".encode()
    )
    try:
        signature = b64d(sample.workstation_signature)
    except ValueError as exc:
        raise SampleBindingError("unreadable signature") from exc
    if not verify_raw(public_key, message, signature):
        raise SampleBindingError("signature does not match the sample")
