# Datasets: what to get, licence, how to use it

Nothing here is downloaded by the project. **No real dataset could be downloaded in the build
environment** (the hosts were unreachable), so no real FAR/FRR/EER number exists yet. Check each
dataset's *current* terms before use; request access early, it can take days.

| Key | Dataset | Modality | Use | Access | Licence / terms | Genuine pairs |
|---|---|---|---|---|---|---|
| lfw | Labeled Faces in the Wild | face | verification, chimeric fusion | free download | research; check terms | yes |
| celeba-spoof | CelebA-Spoof | face | attack detection (APCER/BPCER) | on request | research; verify agreement | yes |
| rfw | Racial Faces in the Wild | face | bias by ethnicity | request form | research only | yes |
| fvc | FVC2002 / FVC2004 | fingerprint | verification; FVC2004 has dry/wet fingers | set B free (10 fingers x 8); set A (100 fingers) sold with a book | BioLab terms | yes |
| neurotechnology | Neurotechnology samples | fingerprint | verification (small) | free (51 and 65 fingers x 8) | check page | yes |
| nist-sd302 | NIST SD 302 | fingerprint | verification at larger scale | on request | NIST terms | yes |
| socofing | SOCOFing | fingerprint | alteration robustness, gender subgroup | free (Kaggle) | non-commercial research | **no** (one impression per finger) |
| livdet | LivDet | fingerprint | fingerprint attack detection | licence agreement | as signed | yes |

**SOCOFing cannot replace FVC for verification**: one impression per finger means no genuine
pairs, so no FRR or EER. Use the Neurotechnology sets or FVC set B as the free alternative.

Expected layouts: LFW `<root>/<Person_Name>/<Person_Name_0001.jpg>`; FVC `<root>/<finger>_<impression>.tif`.

```bash
python scripts/download_models.py && export PHARMATRUST_FACE_MODEL_DIR=models/buffalo_sc
python -m evaluation.run_evaluation real --face-dir /data/lfw --finger-dir /data/fvc2004_db1 --out evaluation/results/real
```

Rule of three: a FAR of 0.01 % needs at least about 30,000 impostor comparisons. Results flag
`measurable: false` when a target FAR has too few comparisons. Chimeric fusion assumes face and
fingerprint are independent, so the fusion gain is probably optimistic.
