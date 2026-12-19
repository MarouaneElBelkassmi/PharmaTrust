# Final checklist against the cahier v2

`[x]` = implemented and proven by a real test or file (see `docs/compliance_matrix.md` for the proof of each).
`[ ]` = **not done or not verified**, with the reason. Nothing is ticked on trust.

## §1 Organisation
- [x] Git repository, branches per step, CI workflow written (`.github/workflows/ci.yml`)
- [ ] CI green on a hosted runner: **never run** (needs a push to GitHub)
- [x] Security and privacy by design: threat table, tests, impact analysis (`docs/report/04_*`)
- [ ] Group number and member names: **to fill** (`CONTRIBUTING.md`, release `--group`)

## §2 Objectives
- [x] Two modalities (face, fingerprint) with relevance and limits justified
- [x] Enrolment, extraction, 1:1 verification, decision
- [x] Fusion implemented; [ ] fusion compared with single modalities on **real** data: not measured (synthetic check only)
- [x] Cryptographic authentication, access control, confidentiality, integrity, traceability
- [x] Privacy by Design and by Default, minimisation
- [x] Threats identified and countermeasures tested; [ ] robustness on real attacks: not measured
- [x] Design justified against the norms and law studied (`docs/report/06_*`); legal points **to verify on cndp.ma / adala.justice.gov.ma**

## §3 Use case
- [x] Actors, normal and degraded scenarios, risks, legal and ethical constraints
- [x] Finality, protected resource, sensitivity levels and authentication per level
- [x] Biometrics justified against alternatives; necessity and proportionality
- [x] Identity lifecycle (enrol, authenticate, authorise, suspend, revoke) with a state diagram
- [x] Data categories, location, retention (proposed values, to validate)

## §4 Backend
- [x] Enrolment, descriptors, 1:1 verification, scores and decision, via API (22 paths)
- [x] 1:N only as a controlled lab experiment with its limits (`LAB_MODE`, own database)
- [x] Two modalities with comparison and fusion; reference lifecycle (consult, update, revoke, delete)
- [x] Complementary cryptographic authentication; RBAC; replay protection; essential-event logging
- [x] Refusals, acquisition errors, degraded situations; non-biometric alternative method

## §5 Advanced digital trust
- [x] Raw data / descriptors separation; encryption at rest; deletion and revocation policy
- [x] Protection of communications: mTLS 1.3 with the internal CA **tested**; [x] TLS edge (Caddy/Docker) checked live, HTTPS forced (`docs/evidence/docker_smoke.txt`, 8/8)
- [x] Logging, roles, auditability; pseudonymisation; Law 09-08 and CNDP analysis (to verify)

## §6 Architecture
- [x] Modular backend, REST API, biometrics / security / storage / decision separated
- [x] Frontend judged on function (login, change, approve, enrol, events, audit); [x] UI exercised in Chrome 158 by Playwright (22 tests); [ ] other browsers not tested

## §7 Evaluation
- [x] Metrics code (FAR, FRR, EER, DET, intervals, rule of three), threshold analysis, validated on analytic values
- [ ] **Real FAR/FRR/EER, bias and robustness measurements: not done** (no dataset reachable; `evaluation/DATASETS.md`)
- [x] Limits and robustness discussed (`docs/report/05_*`, `07_*`)

## §8 Deliverables
- [x] Source code (backend and frontend) and README
- [x] Report material for every required part (`docs/report/`); [x] the report as a single formatted document: `docs/report/rapport_final_PharmaTrust.docx` (and `.pdf`); [ ] team names and group number **to fill in**
- [x] Presentation slides: `docs/presentation/PharmaTrust_soutenance.pptx` (13 slides) and `docs/presentation/script_demo.md`
- [x] Archive builder `projet_final_GroupeNUM_v1.0.0.zip` (no datasets, no secrets, scanned for key material)
