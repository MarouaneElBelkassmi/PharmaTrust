# 7. Limits and perspectives

## Limits (stated, not hidden)
- **No real biometric evaluation**: no dataset reachable; thresholds, calibration, quality and PAD heuristics are placeholders. Fusion tested on chimeric or synthetic data would be optimistic.
- **Fingerprint matcher is a weak baseline** (about 15 minutiae per synthetic image); real accuracy unknown. There is no fingerprint sensor: images come from datasets or uploads.
- **MES is simulated**; no change list endpoint (approvers receive the change ID and hash from the author); no fallback for *proposals* when biometrics are down (only approvals).
- **PAD is a baseline**; limited against recent deepfakes; liveness is a head turn on two frames.
- **Private key in a file** (unencrypted PKCS#8 in the demo UI), not a token or WebAuthn.
- **Internal PKI**: advanced signature, not qualified (law 43-20; a DGSSI-approved provider is needed).
- **Templates are centralised** and decrypted in memory for comparison; no cancelable templates (ISO/IEC 24745).
- **In-memory state** for challenges, sessions, lockout and rate limiting: one process only.
- **Not run here**: Docker/compose and the Caddy edge config, GitHub Actions (CI green unproven), the browser UI (only its crypto module is tested, on Node), the `real` evaluation path.
- **Narcotics traceability** (dahir of 1922) and the sterile-area access of the first proposal are out of scope: this version protects dosage changes only.
- No Moroccan population data: local bias not measurable. No real CNDP authorisation.

## Improvements before any real deployment
CNDP authorisation and an impact assessment signed by a DPO; real evaluation on FVC/NIST/LFW/RFW/CelebA-Spoof/LivDet and on site data with consent; a certified fingerprint sensor with hardware PAD; hardware tokens or WebAuthn and a DGSSI-approved certificate provider; HSM or KMS for the master key; shared state (database or Redis) for challenges and lockout; cancelable templates or match-on-card for the 1:1 case; GAMP 5 validation with the real MES; independent security review and penetration test; operational monitoring of the audit log with off-host anchoring of checkpoints.
