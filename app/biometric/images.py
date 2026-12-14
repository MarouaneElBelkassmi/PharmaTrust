"""Image decoding. Raw captures live in memory only (hard rule 2) and are zeroed after use.

Limit: Python strings and bytes are immutable, so the base64 text of the request cannot be
erased by us. Arrays are zeroed and references dropped; a real deployment would use a
memory-safe enclave for the capture path.
"""

import base64
import binascii
import io

import cv2
import numpy as np
from PIL import Image, UnidentifiedImageError

from app.biometric.errors import AcquisitionError

MAX_PIXELS = 4_000_000


def decode_image(image_b64: str) -> np.ndarray:
    try:
        raw = base64.b64decode(image_b64, validate=True)
        with Image.open(io.BytesIO(raw)) as header:
            width, height = header.size
    except (binascii.Error, ValueError, UnidentifiedImageError, OSError) as exc:
        raise AcquisitionError(["undecodable_image"]) from exc
    if width * height > MAX_PIXELS:
        raise AcquisitionError(["image_too_large"])
    array = cv2.imdecode(np.frombuffer(raw, np.uint8), cv2.IMREAD_COLOR)
    if array is None:
        raise AcquisitionError(["undecodable_image"])
    return array


def purge(*arrays: np.ndarray) -> None:
    """Zero the pixel buffers. Called in a `finally`, so refusals purge too."""
    for array in arrays:
        array.fill(0)
