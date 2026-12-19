# 2. Architecture and chain of trust

## Structured monolith
One FastAPI application, one package per module, **one database per module** (a module cannot read another's tables). Chosen over microservices for a four-student team: the separation required by the cahier (biometrics, security, storage, decision) is kept and demonstrated, without the cost of operating many services.
```mermaid
flowchart LR
  UI[Browser UI + trust.js] --> GW[gateway: rate limit, uniform errors, headers]
  GW --> AUTH[auth: challenges, proofs, sessions, RBAC]
  GW --> ID[identity + enrolment]
  GW --> MES[formula: simulated MES]
  MES --> DEC[decision: z-score, fusion, thresholds]
  DEC --> BIO[biometric: quality, PAD, extraction]
  DEC --> TPL[template_store]
  TPL --> VAULT[vault: master key, data keys, signing keys]
  AUTH --> PKI[pki: root offline, intermediate online]
  ID --> AUD[audit: hash chain, signed checkpoints]
  MES --> AUD
  DEC --> AUD
```
Databases: identity, template, audit, mes, pki, vault (and lab, only in LAB_MODE). Domains: **security** (gateway, auth, pki, vault), **biometrics** (biometric), **decision** (decision), **storage** (identity, template_store, audit), resource (formula).

## Chain of trust for an N3 change
```mermaid
sequenceDiagram
  participant W as Workstation
  participant A as auth
  participant D as decision
  participant B as biometric
  participant M as MES
  W->>A: challenge(N3)
  A-->>W: nonce, 60 s, head-turn instruction
  W->>W: hash the request, sign nonce+time+hash with the user key
  W->>M: request + proof + signed face, extra frame, fingerprint
  M->>A: verify certificate chain, revocation, signature, unused challenge, role
  M->>D: signed samples
  D->>B: quality, PAD, liveness, extraction (raw data zeroed)
  D->>D: 1:1 against decrypted references, z-score, fusion, floor, threshold
  D-->>M: accepted or refused only
  M->>M: store pending proposal + ES256 JWS assertion (request hash + user signature)
```
Three independent proofs, checked by separate modules: the user's **key** (certificate + signed challenge), the user's **body** (face + fingerprint, bound to the challenge and the key), and the user's **role** (RBAC + separation of duties). Every step writes to the hash-chained audit log.

## Cryptography
- **PKI**: offline root (kept off the server), online intermediate, user and service certificates (ECDSA P-256, one year), signed CRL; the registry status is authoritative for revocation. Signatures are *advanced*, not *qualified* under law 43-20 (a real deployment needs a DGSSI-approved provider; to verify).
- **Challenges**: random nonce, 60 s, burned on first use, even when the attempt fails.
- **Proof**: `nonce|timestamp_ms|request_hash` signed in raw r||s form; the browser (WebCrypto) and the server agree byte for byte (`tests/test_frontend.py`).
- **Assertion**: JWS ES256 containing pseudonymous ID, role, level, modalities, request hash and the user's signature. The MES recomputes the hash from stored fields and re-verifies every signature: changing the request breaks it (`tests/test_mes_flows.py`).
- **Vault**: AES-256-GCM envelope encryption, one key per template, destroying the key erases the template even from a restored backup.
- **Transport**: TLS 1.3 + mTLS between parties was tested with the internal CA (`tests/test_mtls.py`). The Caddy edge (`deploy/Caddyfile`: TLS 1.3 only, HTTP redirected to HTTPS, HSTS) is checked live by `scripts/smoke_compose.py` (8/8 on commit `9fb5d8b`, `docs/evidence/docker_smoke.txt`). Inside the monolith modules call each other in-process.
