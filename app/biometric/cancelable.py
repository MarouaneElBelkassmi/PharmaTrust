"""Cancelable face templates (A18) - PROTOTYPE, NOT USED by the decision path, NOT MEASURED.

A keyed random orthogonal transform of the 512-value embedding (BioHashing family, without
binarisation): template = Q(seed) @ embedding, Q drawn from a seed per person (HKDF-SHA256 ->
Gaussian matrix -> QR). Because Q is orthogonal, the 1:1 comparison is unchanged in the
transformed domain; a new seed re-issues the template (the stolen one is cancelled), and
templates of one person under two seeds are unlinkable.

What is NOT established: accuracy on real data (only exact-preservation is shown, on synthetic
vectors); security if the seed leaks too (Q is then invertible: the seed would live in the
vault, wrapped like data keys); fingerprint minutiae (not covered). See
docs/report/07_limits_and_perspectives.md.
"""

import hashlib
import secrets

import numpy as np
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

DIM = 512
SEED_BYTES = 32


def new_seed() -> bytes:
    return secrets.token_bytes(SEED_BYTES)


class CancelableTransform:
    def __init__(self, seed: bytes, dim: int = DIM):
        if len(seed) < SEED_BYTES:
            raise ValueError(f"the seed must have at least {SEED_BYTES} bytes")
        material = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=None, info=b"pharmatrust-cancelable-v1"
        ).derive(seed)
        rng = np.random.default_rng(np.frombuffer(hashlib.sha256(material).digest(), np.uint32))
        q, r = np.linalg.qr(rng.normal(size=(dim, dim)))
        self._q = q * np.sign(np.diag(r))  # unique, uniformly distributed orthogonal matrix

    def apply(self, embedding) -> np.ndarray:
        return self._q @ np.asarray(embedding, dtype=np.float64)
