# 3. Biometric pipeline

## Modalities and why
Face and fingerprint: both usable on a workstation (webcam, file), complementary failure modes. Voice and iris were dropped (iris images can reveal health information according to the CNDP; voice is hard to justify here).

## Acquisition and quality
Decode (size-capped, in memory) then quality checks that refuse a bad capture with a hint, never deciding on it. **All thresholds are heuristic and unvalidated on a dataset.**
| Modality | Checks |
|---|---|
| Face | exactly one face, detector score, face size, sharpness (Laplacian), brightness, contrast, frontal pose |
| Fingerprint | size, block contrast, ridge area, ridge clarity (spectral energy in the ridge band) |

## Presentation attack detection (baselines)
- **Face**: periodic-pattern test for screen replay (FFT peak ratio) plus a **requested head turn** (two frames, the same person in both, nose offset from the eyes). It does not stop a good deepfake or a mask.
- **Fingerprint**: a ridge-periodicity check. It rejects non-fingerprint images; a silicone fake finger would pass. There is no sensor, so sensor-level liveness is **not testable** here.
- Data point: on one public-domain photo the real model gave detection score 0.80 and screen-replay ratio 7.8 against a threshold of 30. APCER/BPCER on real attack data: **not measured**.

## Extraction
- Face: InsightFace `buffalo_sc` (SCRFD detector + MobileFaceNet trained with ArcFace loss, 512 values), run with onnxruntime. Non-commercial research licence, hash pinned in `scripts/download_models.py`.
- Fingerprint: own **baseline**: Gabor enhancement along the orientation field, thinning, minutiae by crossing number, spur and cluster pruning. Only ~15 minutiae per synthetic image.

## Comparison, fusion, decision
Face: cosine similarity. Fingerprint: Hough-voted alignment refined by Procrustes, score `matched^2 / (n_a * n_b)`.
Each score is normalised `z = (s - mean_impostor) / std_impostor` and clipped to ±6, then fused `S = w_face*z_face + w_fp*z_fp` (weights by logistic regression). **Accepted** only if `S >=` the N3 or N4 threshold **and** each modality reaches the floor `z >= 3` **and** both samples passed quality and PAD. The clipping and the floor are design choices beyond the spec: the security campaign found that without a floor a perfect face plus one chance fingerprint (z = 2.0) reached S = 8.0 = threshold (`docs/security_campaign_results.md`).
Calibration and thresholds are **placeholders** until the evaluation produces real ones (flagged in every audit event).

## What was measured here (all synthetic)
A real run of the fingerprint baseline on 24 synthetic ridge fingers (3 impressions each): EER 0.055 with 72 genuine and 276 impostor trials, 15.4 minutiae per image; FAR 1 % is flagged *unmeasurable* (276 < 300 impostor trials). This checks the mechanics only, **not** accuracy on real fingerprints.
