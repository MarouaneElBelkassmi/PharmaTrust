# 6. Compliance and audit

The full requirement-to-proof table is `docs/compliance_matrix.md`. **Every legal point below is to be verified on cndp.ma and adala.justice.gov.ma** (article numbers were not all checked against the official text).

## Legal and normative framework
| Text | What it asks | Where addressed |
|---|---|---|
| Law 09-08 | Finality, proportionality, quality, information, access/opposition, security, prior authorisation | use case, privacy section, matrix R08, R15 |
| CNDP deliberation 478-2013 and biometrics fact sheet | Authorisation before deployment; show alternatives are insufficient; no raw data; deletion when access ends; authentication preferred to identification; central base only exceptionally | 1:1 only, no raw data, crypto-erasure, alternatives table |
| CNDP D-188-2020 | Impact-analysis method | simplified analysis (report part 4) |
| Law 43-20 | Trust services, electronic signature | internal PKI (advanced, not qualified) |
| Law 05-20 and DNSSI | Cybersecurity | access control, logging, encryption |
| EU GMP Annex 11 (draft 2025), chapter 4; 21 CFR Part 11 | Attributable signatures, audit trail | matrix S01 to S04 |
| ISO/IEC 19795-1, 30107-3, 24745 | Performance, attack detection, template protection | matrix S05 to S07 |
| GDPR | Reference only (no EU link) | good practice |

## Honest points a commissioner would raise
- **Central template base** is an exception to the CNDP default (personal card, authentication). Here it is needed because templates are decrypted server-side for 1:1; mitigated by encryption, separate keys, no 1:N. A match-on-card design would be closer to the default but cannot do liveness-bound multimodal fusion in this prototype.
- **Legal basis**: not consent (not free at work) but the traceability obligation and a security interest; the alternative method keeps anyone from being forced.
- **No real CNDP authorisation exists**; a dossier would be needed before any real use.

## Audit synthesis
Audited by the team through the security campaign (`docs/security_campaign_results.md`): 10 required tests and 5 extras, all passing; static analysis, dependency audit and secret scan clean at the time of the run; mTLS 1.3 with the internal CA tested.
Findings made and fixed: (1) a replayed approval was refused but not logged; (2) a perfect face plus a chance fingerprint could reach the N3 threshold (fixed by the per-modality floor).
Not audited: no independent review, no penetration test of a deployed endpoint, CI not yet run on a hosted runner.

## Residual risks
| Risk | Level | Why it remains |
|---|---|---|
| Presentation attacks beyond the baselines | High | no real attack data, no sensor |
| Thresholds and calibration unvalidated | High | no real dataset |
| Templates decrypted in memory | Medium | needed to compare |
| Colluding author and approver | Medium | out of reach of biometrics; rotation and review |
| Single-process state (challenges, lockout, rate limit) | Low | SQL state database shared by instances (`STATE_DB_URL`); in memory only in development |
| Software key file instead of a token | Medium | prototype |
