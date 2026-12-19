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
    """SHA-256 over every frame (image, then extra frames in order), each prefixed with its
    length on 8 bytes big-endian: the same bytes split differently between frames give a
    different digest (frontend/trust.js computes the same)."""
    digest = hashlib.sha256()
    for frame in (sample.image_b64, *sample.extra_images_b64):
        raw = base64.b64decode(frame)
        digest.update(len(raw).to_bytes(8, "big"))
        digest.update(raw)
    return digest.hexdigest()


def sample_message(challenge_id: str, modality: str, sample: BiometricSample) -> bytes:
    """What the workstation signs. `sample-v2`: length-prefixed frames (v1 had no prefix)."""
    return f"sample-v2|{challenge_id}|{modality}|{sample_digest(sample)}".encode()


def verify_sample_binding(sample: BiometricSample, public_key: ec.EllipticCurvePublicKey) -> None:
    message = sample_message(sample.challenge_id, sample.modality.value, sample)
    try:
        signature = b64d(sample.workstation_signature)
    except ValueError as exc:
        raise SampleBindingError("unreadable signature") from exc
    if not verify_raw(public_key, message, signature):
        raise SampleBindingError("signature does not match the sample")
