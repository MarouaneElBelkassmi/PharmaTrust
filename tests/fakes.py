"""Test doubles for the biometric backends.

Fake images are real PNGs whose first pixel row carries parameters (identity, yaw...). The REAL
quality, PAD and decoding code runs on their pixels; only the model (detection, embedding,
minutiae extraction) is replaced. Fake outputs are seeded by identity, so the same identity gives
close templates and different identities give unrelated ones.
"""

import base64

import cv2
import numpy as np

from app.biometric.types import FaceDetection, Minutia


def png_b64(image) -> str:
    ok, buffer = cv2.imencode(".png", image)
    assert ok
    return base64.b64encode(buffer.tobytes()).decode()


def _texture(seed: int, size: int, scale: float = 60.0):
    rng = np.random.default_rng(seed)
    return np.clip(128 + scale * rng.normal(0, 1, (size, size, 3)), 0, 255).astype(np.uint8)


def _write_codes(image, codes):
    for i, value in enumerate(codes):
        image[0, i, :] = value


def make_face_image(
    identity: int,
    *,
    yaw: float = 0.0,
    noise: int = 0,
    blur: float = 0.0,
    brightness: int = 0,
    faces: int = 1,
    face_size: int = 120,
    moire: float = 0.0,
    size: int = 200,
):
    image = _texture(1000 + identity, size)
    if moire:
        x = np.arange(size)
        grid = (moire * np.sin(2 * np.pi * x / 3.0))[None, :, None]
        image = np.clip(image.astype(np.float32) + grid, 0, 255).astype(np.uint8)
    if blur:
        image = cv2.GaussianBlur(image, (0, 0), blur)
    if brightness:
        image = np.clip(image.astype(np.int16) + brightness, 0, 255).astype(np.uint8)
    codes = [identity // 256, identity % 256, int(128 + yaw * 100), noise, faces, face_size]
    _write_codes(image, codes)
    return image


def make_finger_image(identity: int, *, noise: int = 0, blur: float = 0.0, darken: float = 1.0):
    size = 200
    y, x = np.mgrid[0:size, 0:size].astype(np.float32)
    angle = (identity * 0.37) % np.pi
    wave = np.sin(2 * np.pi * (x * np.cos(angle) + y * np.sin(angle)) / 9.0)
    image = (128 + 60 * wave).astype(np.float32)
    image = np.stack([image] * 3, axis=-1)
    if blur:
        image = cv2.GaussianBlur(image, (0, 0), blur)
    image = np.clip(128 + (image - 128) * darken, 0, 255).astype(np.uint8)
    _write_codes(image, [identity // 256, identity % 256, noise])
    return image


def identity_of(image) -> int:
    return int(image[0, 0, 0]) * 256 + int(image[0, 1, 0])


class FakeFaceBackend:
    model_version = "fake-face-v1"

    def detect(self, image):
        identity = identity_of(image)
        if identity == 0:
            return []
        yaw = (int(image[0, 2, 0]) - 128) / 100
        count, side = int(image[0, 4, 0]), int(image[0, 5, 0])
        detections = []
        for i in range(count):
            x0 = 10 + 30 * i
            detections.append(
                FaceDetection(
                    box=(x0, 20, x0 + side, 20 + side),
                    score=0.99,
                    kps=np.array(
                        [[60, 60], [100, 60], [80 + yaw * 40, 85], [65, 105], [95, 105]],
                        dtype=np.float32,
                    ),
                )
            )
        return detections

    def embed(self, image, detection):
        identity, noise = identity_of(image), int(image[0, 3, 0])
        base = np.random.default_rng(identity).normal(0, 1, 512)
        jitter = np.random.default_rng(10_000 + noise + identity).normal(0, 1, 512)
        vector = base + 0.15 * jitter if noise else base
        return (vector / np.linalg.norm(vector)).astype(np.float32)


class FakeFingerprintExtractor:
    model_version = "fake-minutiae-v1"

    def extract(self, image):
        identity, noise = identity_of(image), int(image[0, 2, 0])
        rng = np.random.default_rng(identity)
        points = np.column_stack([rng.uniform(30, 170, 40), rng.uniform(30, 170, 40)])
        angles = rng.uniform(0, np.pi, 40)
        kinds = rng.choice(["e", "b"], 40)
        if noise:  # another impression: small jitter, a few missing and a few spurious points
            jitter = np.random.default_rng(777 + noise)
            points = points + jitter.normal(0, 1.5, points.shape)
            angles = np.mod(angles + jitter.normal(0, 0.05, 40), np.pi)
        return [
            Minutia(float(p[0]), float(p[1]), float(a), str(k))
            for p, a, k in zip(points, angles, kinds, strict=True)
        ]
