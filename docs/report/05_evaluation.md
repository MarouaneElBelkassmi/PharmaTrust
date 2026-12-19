# 5. Evaluation and validation

## What exists
`evaluation/` implements the full protocol: disjoint development/test identities, chimeric subjects (face of one identity with fingerprint of another, assuming independence), z-score from development impostors, logistic-regression fusion, FAR/FRR/EER/DET with Clopper-Pearson intervals and the rule of three, threshold analysis at FAR 1 %, 0.1 %, 0.01 %, APCER/BPCER functions, calibration and threshold files for the decision module (`python -m evaluation.run_evaluation real ...`).

## Metrics reported (ISO/IEC 19795-1)
| Metric | Definition | Level |
|---|---|---|
| FMR | impostor comparisons with a score >= threshold / impostor comparisons | comparison algorithm |
| FNMR | genuine comparisons with a score < threshold / genuine comparisons | comparison algorithm |
| FTA | captures refused (quality check, too few minutiae, unreadable) / capture attempts | acquisition |
| FTE | identities whose enrolment capture failed / identities | enrolment |
| FAR | FMR x (1 - FTA): an unacquired capture never lets an impostor in | system, one attempt |
| FRR | FTA + FNMR x (1 - FTA): an unacquired capture always turns a genuine user away | system, one attempt |
| EER | rate where FMR = FNMR, with its threshold | comparison algorithm |

Every `results.json` gives, per modality and for fusion, `acquisition` (FTA, FTE and their counts) and, at FMR targets of 1 %, 0.1 % and 0.01 %, the threshold, FMR and FNMR with Clopper-Pearson intervals, FAR, FRR and whether the target is measurable (rule of three). Fusion needs both captures: its FTA and FTE are `1 - (1 - face)(1 - fingerprint)`. People who fail to enrol give no genuine trial; they are counted in FTE, never hidden. Synthetic score runs have no capture step, so FTA = FTE = 0 there and FAR = FMR, FRR = FNMR.

## What was NOT measured
**No real dataset could be downloaded in the build environment**, so there are **no real FAR/FRR/EER, no real bias or robustness measurements and no real APCER/BPCER**. Datasets, access and licences: `evaluation/DATASETS.md` (note: SOCOFing has one impression per finger and cannot give FRR/EER).

## What was validated (the machinery, not the system)
- Metrics match analytic values for two Gaussians (`tests/test_evaluation.py`): EER of d'=3 is 0.0668 analytically and 0.0677 measured on 20,000 + 20,000 synthetic scores.
- Synthetic score run (labelled): face d'=3 EER 0.068, fingerprint d'=2 EER 0.157, fused EER 0.037, showing fusion helps when modalities are independent (`evaluation/results/synthetic_scores/`).
- Fingerprint baseline on synthetic ridges: EER 0.055, 72/276 trials, FTA 0/72, FTE 0/24, FMR 1 % unmeasurable (`evaluation/results/synthetic_ridges/`).
- 1:N lab (synthetic vectors, 1:1 FAR about 1 %): false identification rate 0.125 at N=16, 0.79 at N=128, 0.96 at N=256, tracking `1-(1-FAR)^N`. This is why 1:N is not admissible here (`evaluation/results/lab_synthetic/`).
Every synthetic result carries the banner **SYNTHETIC PIPELINE CHECK: NOT BIOMETRIC PERFORMANCE**.

## Bias, robustness, limits
Planned: per-group FAR/FRR (RFW, SOCOFing gender), blur and low-light robustness, FVC2004 dry/wet fingers as a proxy for hand-rub. Not run. Known limits: chimeric fusion is probably optimistic; no Moroccan population data; voice-free so no Darija issue, but face bias on local population unknown; the fingerprint baseline is weak; thresholds are placeholders.
