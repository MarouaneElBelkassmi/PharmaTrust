# Contributing

How the four of us work. Source: `PharmaTrust_repartition_equipe.md`.

## Who owns what

Each student owns a block of code and a part of the report. Fill in the names.

| Student | Name | Code | Report part |
|---|---|---|---|
| S1: Biometrics | | `app/biometric/` | Biometric pipeline |
| S2: Decision and evaluation | | `app/decision/`, `app/lab/`, `evaluation/` | Evaluation and validation |
| S3: Security and crypto | | `app/pki/`, `app/vault/`, `app/template_store/`, `app/audit/`, `pki/`, challenge and proof checks in `app/auth/proofs.py` | Security and data protection, impact analysis |
| S4: Platform and app | | `app/gateway/`, `app/identity/`, `app/formula/`, `app/main.py`, sessions, RBAC and separation of duties in `app/auth/`, `frontend/`, CI, README, `docs/openapi.json` | Use case, architecture, compliance matrix, audit synthesis |

`app/auth/` is shared: S3 owns the challenge and signature checks (`proofs.py`), S4 owns
sessions and RBAC (`sessions.py`, `rbac.py`). The interface between them is the verified
identity that `proofs.py` returns.

## Git rules

- `main` is protected: no direct push, merge only after review and green CI.
- One branch per feature: `feature/<step>-<short-name>`. Small commits, clear messages.
- Every pull request is reviewed by the other student of the cross-review pair:
  **S1 with S2, S3 with S4**.
- CI must pass: pytest, ruff, bandit, semgrep, pip-audit, gitleaks.
- No secret, key, certificate, dataset or raw biometric file in the repo (see `.gitignore`).

## Interfaces are frozen after phase 1

The OpenAPI contract (`docs/openapi.json`) and the data formats (`docs/contracts.md`) are the
agreement between blocks. Change them only with the agreement of everyone, and in the same pull
request update the code, `docs/openapi.json` (`python scripts/export_openapi.py`) and
`docs/contracts.md`. Tests fail if one of the three is missing.

## Every requirement needs a proof

A countermeasure without a test does not count. Add each new requirement to the compliance
matrix with a link to its test, demo or document.
