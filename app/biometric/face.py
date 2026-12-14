"""Face backend: InsightFace models run with onnxruntime.

Detection: SCRFD (det_500m). Recognition: MobileFaceNet trained with ArcFace loss (w600k_mbf),
512-value embedding. Weights are the InsightFace `buffalo_sc` pack: NON-COMMERCIAL research use
only (see scripts/download_models.py). The decoding code follows InsightFace's public reference.
"""

from pathlib import Path

import cv2
import numpy as np
from skimage.transform import SimilarityTransform

from app.biometric.errors import BiometricUnavailable
from app.biometric.types import FaceDetection

MODEL_VERSION = "insightface-buffalo_sc-w600k_mbf"
ARCFACE_DST = np.array(
    [
        [38.2946, 51.6963],
        [73.5318, 51.5014],
        [56.0252, 71.7366],
        [41.5493, 92.3655],
        [70.7299, 92.2041],
    ],
    dtype=np.float32,
)


class UnavailableFaceBackend:
    """Stands in when the model files are missing: every call reports the service as down."""

    model_version = "unavailable"
    unavailable = True

    def __init__(self, reason: str):
        self.reason = reason

    def detect(self, image):
        raise BiometricUnavailable(self.reason)

    def embed(self, image, detection):
        raise BiometricUnavailable(self.reason)


def _nms(boxes: np.ndarray, scores: np.ndarray, threshold: float) -> list[int]:
    x0, y0, x1, y1 = boxes.T
    areas = (x1 - x0 + 1) * (y1 - y0 + 1)
    order, keep = scores.argsort()[::-1], []
    while order.size:
        i = order[0]
        keep.append(int(i))
        xx0, yy0 = np.maximum(x0[i], x0[order[1:]]), np.maximum(y0[i], y0[order[1:]])
        xx1, yy1 = np.minimum(x1[i], x1[order[1:]]), np.minimum(y1[i], y1[order[1:]])
        inter = np.maximum(0, xx1 - xx0 + 1) * np.maximum(0, yy1 - yy0 + 1)
        overlap = inter / (areas[i] + areas[order[1:]] - inter)
        order = order[1:][overlap <= threshold]
    return keep


class InsightFaceBackend:
    model_version = MODEL_VERSION
    STRIDES = (8, 16, 32)

    def __init__(self, model_dir: Path, det_size=(640, 640), det_threshold: float = 0.5):
        import onnxruntime as ort

        options = ort.SessionOptions()
        options.log_severity_level = 3
        providers = ["CPUExecutionProvider"]
        self._det = ort.InferenceSession(
            str(model_dir / "det_500m.onnx"), options, providers=providers
        )
        self._rec = ort.InferenceSession(
            str(model_dir / "w600k_mbf.onnx"), options, providers=providers
        )
        self._det_size, self._threshold = det_size, det_threshold
        self._centres: dict = {}
        if len(self._det.get_outputs()) != 9:
            raise BiometricUnavailable("unexpected detector outputs: expected the 9-output SCRFD")

    def _anchor_centres(self, height: int, width: int, stride: int) -> np.ndarray:
        key = (height, width, stride)
        if key not in self._centres:
            grid = np.stack(np.mgrid[:height, :width][::-1], axis=-1).astype(np.float32)
            centres = (grid * stride).reshape(-1, 2)
            self._centres[key] = np.stack([centres] * 2, axis=1).reshape(-1, 2)  # 2 anchors
        return self._centres[key]

    def detect(self, image: np.ndarray) -> list[FaceDetection]:
        size_w, size_h = self._det_size
        ratio = image.shape[0] / image.shape[1]
        if ratio > size_h / size_w:
            new_h, new_w = size_h, int(size_h / ratio)
        else:
            new_w, new_h = size_w, int(size_w * ratio)
        scale = new_h / image.shape[0]
        canvas = np.zeros((size_h, size_w, 3), np.uint8)
        canvas[:new_h, :new_w] = cv2.resize(image, (new_w, new_h))
        blob = cv2.dnn.blobFromImage(
            canvas, 1.0 / 128.0, (size_w, size_h), (127.5,) * 3, swapRB=True
        )
        outputs = self._det.run(None, {self._det.get_inputs()[0].name: blob})
        scores_all, boxes_all, kps_all = [], [], []
        for i, stride in enumerate(self.STRIDES):
            scores = outputs[i].reshape(-1)
            boxes = outputs[i + 3].reshape(-1, 4) * stride
            kps = outputs[i + 6].reshape(-1, 10) * stride
            centres = self._anchor_centres(size_h // stride, size_w // stride, stride)
            keep = np.where(scores >= self._threshold)[0]
            if not keep.size:
                continue
            c = centres[keep]
            boxes_all.append(
                np.column_stack(
                    [
                        c[:, 0] - boxes[keep, 0],
                        c[:, 1] - boxes[keep, 1],
                        c[:, 0] + boxes[keep, 2],
                        c[:, 1] + boxes[keep, 3],
                    ]
                )
            )
            kps_all.append(
                np.stack([c + kps[keep][:, 2 * p : 2 * p + 2] for p in range(5)], axis=1)
            )
            scores_all.append(scores[keep])
        if not scores_all:
            return []
        scores, boxes, kps = (
            np.concatenate(scores_all),
            np.vstack(boxes_all) / scale,
            np.vstack(kps_all) / scale,
        )
        return [
            FaceDetection(tuple(map(float, boxes[i])), float(scores[i]), kps[i].astype(np.float32))
            for i in _nms(boxes, scores, 0.4)
        ]

    def embed(self, image: np.ndarray, detection: FaceDetection) -> np.ndarray:
        transform = SimilarityTransform()
        transform.estimate(detection.kps, ARCFACE_DST)
        aligned = cv2.warpAffine(image, transform.params[0:2, :], (112, 112), borderValue=0.0)
        blob = cv2.dnn.blobFromImage(aligned, 1.0 / 127.5, (112, 112), (127.5,) * 3, swapRB=True)
        vector = self._rec.run(None, {self._rec.get_inputs()[0].name: blob})[0].reshape(-1)
        return (vector / np.linalg.norm(vector)).astype(np.float32)
