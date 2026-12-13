# Data contracts

Source of truth: `app/contracts/` (Pydantic models, unknown fields rejected). The HTTP side of
the contract is `docs/openapi.json`. A test fails if either drifts from this document.

Four rules shape every format below:

- **No score leaves the decision module.** The API returns `accepted` or `refused`, nothing else.
- **Raw biometric data lives in memory only.** Templates are never exposed, only their metadata.
- **Every sample is bound to a one-time challenge**, so a capture cannot be replayed.
- **Logs and events hold pseudonymous IDs only.** The employee number never leaves `identity`.

## Shared vocabulary (`app/contracts/common.py`)

| Type | Meaning |
|---|---|
| `StrictModel` | Base of every contract. Extra fields are an error, so nothing unplanned can leak. |
| `ErrorResponse` | Uniform error body `{"error": "..."}`. Same message whatever the cause of a refusal. |
| `AcquisitionErrorResponse` | `{"error": "acquisition_error", "hints": [...]}` for a capture that cannot be used (blurry, no face). Hints describe the capture only, never the identity. |

Enums: `Modality` (face, fingerprint), `Level` (N1 to N4), `Role` (ten RBAC roles),
`LifecycleState` (pending_enrolment, active, suspended, revoked, deleted), `Decision`
(accepted, refused). Only the `active` state can authenticate and sign.

## Biometric formats (`app/contracts/biometric.py`)

Public (appear in the API):

| Type | Purpose | Rule it enforces |
|---|---|---|
| `BiometricSample` | One capture: modality, image (base64), optional extra frames (face head-turn, N3/N4), `challenge_id`, capture time, signature. | Bound to a one-time challenge and signed with the user's key over `sample|challenge|modality|digest`. The image is processed in memory and destroyed after extraction. |
| `VerifyRequest` | Internal 1:1 request for N3/N4. | Exactly one face and one fingerprint, both on the request's challenge. |
| `DecisionResult` | The only biometric outcome that leaves the decision module. | No score field, extra fields rejected. |
| `ReferenceMetadata` | What an authorised consultation returns: modality, quality, date, model version, reference version. | Never the template, vector or minutiae. |

Internal (never in an API schema, a test checks this):

| Type | Purpose | Rule it enforces |
|---|---|---|
| `TemplateRecord` | A decrypted template in memory: an embedding vector (face) or minutiae (fingerprint). | The payload must match its declared format. |
| `EncryptedTemplate` | What the template store keeps: ciphertext, nonce, key ID, master key ID, authenticated data. | Envelope encryption, one data key per template. The data key lives in the vault, not in this record, so destroying it erases the template. |
| `ScoreResult` | Per-modality raw and normalised score, quality and PAD flags. | Exists only inside the decision module. |

## Audit formats (`app/contracts/audit.py`)

| Type | Purpose | Rule it enforces |
|---|---|---|
| `AuditEvent` | One log entry, chained by `prev_hash` and `hash` (SHA-256). | Detail keys containing score, image, template, vector, embedding, minutiae or raw are rejected, and long values are capped. Actor and subject are pseudonymous. |
| `AuditEventPage` | A page of events with the next sequence number. | Read by the auditor, or by a person for their own events. |
| `ChainVerification` | Result of recomputing the chain: validity, number checked, first broken sequence. | A modified line is detected. |

## Assertion to the MES (`app/contracts/assertion.py`)

| Type | Purpose | Rule it enforces |
|---|---|---|
| `AssertionClaims` | Claims of the server-signed JWS (ES256): pseudonymous signer, role, level, modalities used, method (`biometric` or `fallback`), the countersigner for a fallback, request hash, the user's own signature, change request and decision IDs. | The request hash is a SHA-256 hex string and the user signature is mandatory, so changing the request invalidates the assertion. |

## Authentication (`app/contracts/auth.py`)

| Type | Purpose |
|---|---|
| `ChallengeRequest` | Asks for a one-time challenge for a purpose (session, N2, N3, N4). |
| `ChallengeResponse` | Challenge ID, random nonce, expiry (60 s), and a face movement instruction for N3/N4. |
| `SignedProof` | Certificate serial, challenge ID, timestamp, request hash, ECDSA P-256 signature. The server checks chain, validity, revocation, signature, and that the challenge is unused and not expired. |
| `SessionRequest` | Wraps a `SignedProof` to open a session. |
| `SessionResponse` | Session token, expiry, roles. |

## Identity and lifecycle (`app/contracts/subjects.py`)

| Type | Purpose |
|---|---|
| `SubjectCreate` | Employee number, name, function, roles, end of authorisation (references expire then), initial PIN (digits, hashed with scrypt). Goes to `identity` only. |
| `SubjectOut` | Pseudonymous subject ID, lifecycle state, roles, and the certificate (serial, PEM) once issued. |
| `ValidationDecision` | Four-eyes enrolment decision with a reason, and the user's certificate request (CSR) when approving a new enrolment. |
| `TransitionRequest` | Reason for a suspend or reactivate. |
| `DeletionReceipt` | Proof of deletion: when, whether the data key was destroyed, and the audit event. |

## PKI (`app/contracts/pki.py`)

| Type | Purpose |
|---|---|
| `CertificateRequest` | Subject ID and a PKCS#10 request. Keys are generated on the client side. |
| `CertificateOut` | Serial, validity (one year), PEM, status. |
| `RevocationRequest` | Revocation reason. `certificate_hold` suspends (lost token), the others revoke. |
| `CertificateStatus` | Serial, status, time of change. |

## Formulas, simulated MES (`app/contracts/formulas.py`)

The MES is simulated and its values are fictional.

| Type | Purpose |
|---|---|
| `FormulaParameter` | Name, decimal value as a string, unit, and a critical flag. Critical parameters need N3/N4. |
| `FormulaOut` | A formula with its active version and parameters. |
| `ChangeRequestCreate` | Parameter, new value, reason, change reference, the active version it was written against, signed proof, and samples (N3) or PIN (N2). The proof signs the SHA-256 of the canonical JSON of the request (see `app/formula/hashing.py`). |
| `ApprovalRequest` | N4: signed proof and two samples. The approver must differ from the author. |
| `FallbackCosign` | Non-biometric alternative: certificate and PIN for the signer, plus a countersignature. |
| `ChangeRequestOut` | Status, level, request hash, exception flag, and the signed assertion once approved. |

## Lab mode (`app/contracts/lab.py`)

Mounted only when `LAB_MODE` is on, on public datasets only. Even here the API returns ranks and
dataset identities, never scores.

| Type | Purpose |
|---|---|
| `LabIdentifyRequest` | Modality, a public dataset probe reference, gallery size, top-k. |
| `LabCandidate` | A rank and a dataset identity. |
| `LabIdentifyResult` | The ranked candidates. |
| `LabEvaluateRequest` | Name of an evaluation config. |
| `LabEvaluationJob` | Job status and where the result files are. Scores go to files, not the API. |
