# 4. Security and data protection

## Threats and countermeasures (each has a test)
| Threat | Countermeasure | Proof |
|---|---|---|
| Replay of a request | One-time 60 s challenge burned on first use, timestamp, request hash | `tests/test_auth_proofs.py`, campaign test 01 |
| Forged signature, wrong key | ECDSA verification against the certificate | `tests/test_auth_proofs.py::test_wrong_signature_is_refused` |
| Revoked or expired certificate | Registry status, validity window, CRL | campaign test 03 |
| Another person's face or fingerprint | 1:1 against the references, fusion, per-modality floor | campaign test 04 |
| Photo or screen replay | Periodic-pattern baseline, requested head turn | `tests/test_biometric.py`, `tests/test_degraded.py` |
| Sample injected without the user key | Samples signed with the user key over the challenge | `tests/test_biometric.py`, campaign extras |
| Self-approval | Rule 1 on authenticated identities | campaign test 05 |
| Insufficient role | Guard on every route | campaign test 06 |
| Theft of the template database | AES-256-GCM, key per template, keys in the vault | campaign test 07 |
| Log tampering | Hash chain + signed checkpoints | campaign test 08 |
| Revoked person | Session dies at once, keys destroyed | campaign test 09 |
| Hill-climbing | No score returned or logged, rate limit, uniform errors | `tests/test_gateway.py`, campaign extras |
| Insider reading data | Admin has no key and no template access | `tests/test_rbac.py` |
Residual (not covered): coerced operator, two colluding real people, deepfake against the baseline, templates decrypted in memory during comparison.

## Data: categories, location, retention (proposed, to validate)
| Data | Where | Kept |
|---|---|---|
| Identity, roles, employee number mapping | identity DB (separate table) | length of the job |
| Raw images | memory only, zeroed after extraction | seconds |
| Templates (face 512 values, fingerprint minutiae) | template DB, encrypted | until end of authorisation, then key destroyed |
| Certificates | PKI DB | 1 year, archived with signatures |
| Audit events (no scores, no raw data) | audit DB | 12 months |
| Manufacturing records and assertions | MES DB | as GMP requires (to verify) |
All stored in Morocco, on site (a stated deployment requirement; a foreign cloud would be a transfer needing CNDP authorisation: to verify).

## Privacy by Design and by Default
Minimisation (two operations, ~20 people, two modalities); separation (one DB per module); pseudonymisation (UUID, employee number in a separate table); crypto-erasure; biometrics off for N1/N2; 1:N absent in production (`tests/test_lab.py`); no score shown or logged (`tests/test_data_contracts.py`); references expire with the authorisation (`tests/test_vault_templates.py`); the application refuses to start without key material.

## Simplified impact analysis (spirit of CNDP deliberation D-188-2020, to verify)
| Risk to people | Severity | Likelihood | Measures | Residual |
|---|---|---|---|---|
| Template theft, lifelong compromise | High | Low | Encryption per template, separate keys | Low (in-memory decryption remains) |
| Surveillance or reuse for another purpose | High | Low | One purpose, 1:N off, logs for the auditor only | Low |
| Repeated false rejection felt as a fault | Medium | Medium | Alternative method, no automatic sanction | Low |
| Unequal error rates by group | Medium | Medium | Single threshold, per-group measurement planned | **Medium: not measured, no local data** |
| Lack of transparency | Medium | Low | Information notice, own events (`GET /me/events`) | Low |

## Template protection (ISO/IEC 24745)
Implemented: confidentiality and revocation by key destruction. **Not implemented**: irreversibility, unlinkability, renewability (cancelable biometrics): a template is only partly non-invertible, so it must never be stored in clear.
