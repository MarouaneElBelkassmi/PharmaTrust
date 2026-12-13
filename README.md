# PharmaTrust

Biometric signature of dosage changes for a fictional drug factory ("Atlas Pharma").
ENSET Mohammedia, module *Confiance Numérique et accès biométrique*.

A change to a dose in a master formula must be proposed and approved by identified, authorised and
**different** people. Each change proves three things: a certificate (what you hold), face +
fingerprint (who you are) and a role (what you may do). Every step is in a tamper-evident audit log.

## Read this first: what is simulated or not measured
- **The MES (manufacturing system) is simulated**; formulas and people are fictional.
- **No fingerprint sensor**: images come from datasets or uploads. Sensor-level liveness cannot be tested.
- **No real dataset could be downloaded when this was built**: there are **no real FAR/FRR/EER, bias or
  attack-detection (APCER/BPCER) numbers**. Calibration and thresholds are placeholders. All results in
  `evaluation/results/` are labelled *SYNTHETIC PIPELINE CHECK, NOT BIOMETRIC PERFORMANCE*.
- **The fingerprint matcher is a weak baseline** (own implementation). The face model is the real InsightFace
  `buffalo_sc` (non-commercial research licence).
- **Internal PKI**: signatures are advanced, not qualified (law 43-20). Private key in a file, not a token.
- **Not run in the build environment**: Docker/compose, the Caddy edge config, GitHub Actions, the browser UI
  (its crypto module is tested on Node), and the `real` evaluation path.
- **No real CNDP authorisation.** Legal points are to be verified on cndp.ma and adala.justice.gov.ma.
Full list: `docs/report/07_limits_and_perspectives.md`.

## Quick start (Python 3.11+)
```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest                          # about 410 tests (5 need the face model and are skipped without it)
python scripts/demo.py          # every requirement shown for real, synthetic biometric stand-ins
```
`scripts/demo.py` needs no dataset, no model download and no network.

## Run the server
```bash
python scripts/seed_demo.py     # PKI, vault key, formulas, 5 privileged accounts, demo images (./demo)
python scripts/download_models.py && export PHARMATRUST_FACE_MODEL_DIR=models/buffalo_sc   # real face model
./scripts/run_dev.sh            # API docs: http://127.0.0.1:8000/docs   UI: http://127.0.0.1:8000/ui/
```
Make a user key and a certificate request with `python scripts/make_user_keys.py --out me/`. In the UI an
enroller creates the person and captures references, a different validator approves with the CSR, then the
person signs in with `user.key.pem` and the certificate serial. The application **refuses to start** without
key material unless `PHARMATRUST_ALLOW_EPHEMERAL_KEYS=true` (development only).

## Configuration (environment, prefix `PHARMATRUST_`, see `.env.example`)
| Variable | Meaning |
|---|---|
| `PKI_DIR`, `VAULT_MASTER_KEY_FILE` | key material (from `scripts/pki_init.py`, `scripts/vault_init.py`) |
| `*_DB_URL` | one database per module: identity, template, audit, mes, pki, vault, lab |
| `FACE_MODEL_DIR` | InsightFace model files |
| `CALIBRATION_FILE`, `THRESHOLD_POLICY_FILE` | outputs of the evaluation (otherwise placeholders, flagged in the audit log) |
| `LAB_MODE` | mounts the 1:N lab routes (never in production) |
| `MAX_BIOMETRIC_ATTEMPTS`, `BIOMETRIC_LOCKOUT_SECONDS`, `CHALLENGE_TTL_SECONDS` | degraded-scenario policy |

## Architecture (structured monolith, one database per module)
| Module | Role |
|---|---|
| `gateway` | rate limiting, uniform errors, security headers |
| `auth` | one-time challenges, signed proofs, sessions, RBAC, separation of duties |
| `pki` | internal CA (offline root, online intermediate), certificates, CRL |
| `vault` | master key, per-template data keys, signing keys |
| `biometric` | quality, attack-detection baselines, head-turn liveness, extraction (stateless, raw data zeroed) |
| `decision` | z-score, clipped fusion, per-modality floor, versioned thresholds, degraded policy |
| `identity`, `template_store`, `audit` | identities and lifecycle, encrypted templates, hash-chained log |
| `formula` | simulated MES: formulas, versions, N1 to N4, signed assertions |
| `lab` | 1:N experiment on public data (LAB_MODE only) |
Diagrams and the chain of trust: `docs/report/02_architecture_and_trust_chain.md`. The API contract is
`docs/openapi.json`; data formats are `docs/contracts.md`.

## Evidence and checks
| What | Command | Result file |
|---|---|---|
| Tests | `pytest` | |
| Security campaign (10 required + extras, bandit, pip-audit, gitleaks, semgrep) | `python scripts/run_security_campaign.py` | `docs/security_campaign_results.md` |
| Compliance matrix (every proof is a real test or file, guarded by a test) | `pytest tests/test_compliance_matrix.py` | `docs/compliance_matrix.md` |
| Evaluation on synthetic data | `python -m evaluation.run_evaluation synthetic-scores --out ...` | `evaluation/results/` |
| Evaluation on real data | see `evaluation/DATASETS.md` | **not run** |
| Release archive | `python scripts/build_release.py --group NUM` | `dist/projet_final_GroupeNUM_v1.0.0.zip` |

## Hard rules followed
Public datasets only; raw images in memory only and zeroed at once; no similarity score returned or logged
(only accepted or refused); the same message for every refusal cause; no secret in the repository;
every countermeasure has a test; simulated parts stated as such.

## Documents
`docs/report/` holds the seven report parts (use case, architecture and trust, pipeline, security and data
protection, evaluation, compliance and audit, limits), `docs/final_checklist.md` the cahier checklist,
`docs/presentation_outline.md` the slide outline, `CONTRIBUTING.md` the team rules.
