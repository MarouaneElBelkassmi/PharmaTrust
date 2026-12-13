"""Synthetic ridge patterns for TESTING the fingerprint pipeline mechanics.

These are NOT real fingerprints. They are grown with iterated oriented Gabor filtering (the
idea behind SFinGe) so that the extractor and matcher have ridges, endings and bifurcations to
work on. Results obtained on them say nothing about biometric performance on real data.
"""

import cv2
import numpy as np


def _gabor_bank(period: float, n: int, ksize: int = 25):
    # OpenCV's theta is the normal of the stripes: ridge direction + 90 degrees.
    return [
        cv2.getGaborKernel(
            (ksize, ksize),
            period * 0.45,
            k * np.pi / n + np.pi / 2,
            period,
            0.6,
            0,
            ktype=cv2.CV_32F,
        )
        for k in range(n)
    ]


def synth_fingerprint(seed: int, size: int = 256, period: float = 9.0, iterations: int = 16):
    """A grayscale ridge pattern (uint8): same seed, same image."""
    rng = np.random.default_rng(seed)
    yy, xx = np.mgrid[0:size, 0:size].astype(np.float32)
    cx = size / 2 + rng.uniform(-25, 25)
    cy = size / 2 + rng.uniform(-25, 25)
    theta = 0.5 * np.arctan2(yy - cy, xx - cx) + rng.uniform(0, np.pi)
    smooth = cv2.GaussianBlur(rng.normal(0, 1, (size, size)).astype(np.float32), (0, 0), 30)
    theta = np.mod(theta + 0.3 * smooth / (smooth.std() + 1e-6), np.pi)
    n = 16
    bank = _gabor_bank(period, n)
    idx = np.round(theta / (np.pi / n)).astype(int) % n
    img = rng.normal(0, 1, (size, size)).astype(np.float32)
    for _ in range(iterations):
        response = np.stack([cv2.filter2D(img, -1, k) for k in bank])
        img = np.take_along_axis(response, idx[None], 0)[0]
        img = (img - img.mean()) / (img.std() + 1e-6)
    mask = ((xx - size / 2) / (size * 0.38)) ** 2 + ((yy - size / 2) / (size * 0.46)) ** 2 <= 1
    out = np.full((size, size), 200.0, np.float32)
    out[mask] = 128 + 55 * np.tanh(img[mask])
    return np.clip(out, 0, 255).astype(np.uint8)


def impression(image, *, rotation_deg=0.0, shift=(0, 0), noise_std=0.0, seed=0):
    """Another capture of the same finger: rotated, shifted and noisy."""
    h, w = image.shape
    matrix = cv2.getRotationMatrix2D((w / 2, h / 2), rotation_deg, 1.0)
    matrix[:, 2] += shift
    out = cv2.warpAffine(image, matrix, (w, h), borderValue=200).astype(np.float32)
    if noise_std:
        out += np.random.default_rng(seed).normal(0, noise_std, out.shape)
    return np.clip(out, 0, 255).astype(np.uint8)
