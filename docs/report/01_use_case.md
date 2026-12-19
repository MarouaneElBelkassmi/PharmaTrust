# 1. Use case: signing dosage changes at Atlas Pharma

*Atlas Pharma is a fictional drug factory. The manufacturing system (MES) is simulated; formulas and people are fictional.*

## Finality and protected resource
One purpose: make sure every change to a **dosage parameter** of a master formula is proposed and approved by identified, authorised and **different** people. A wrong dose is repeated in every unit of every batch.
The protected resource is the master formula: active-ingredient dose, quantities, tolerances and critical process parameters (mixing time, drying temperature). A change of composition also needs a marketing-authorisation variation (AMMPS): this system secures the internal act, it does not replace that step.

## Sensitivity levels
| Level | Operation | Authentication |
|---|---|---|
| N1 | Read an active formula | Account + certificate (no biometrics) |
| N2 | Change a non-critical parameter | Certificate + PIN |
| N3 | Propose a dose change | Certificate + face + fingerprint (1:1, fused) + reason + change reference |
| N4 | Approve and activate | As N3, by a **different** person |

### Why N2 is applied by one person with certificate + PIN
A non-critical change (in the demo: label text, packaging note) is applied at once by its author,
without a second person and without biometrics. This is a deliberate choice:
- **Scope is limited by the data, not by the person.** Only parameters flagged non-critical go
  through N2; an update changes a value, never the `critical` flag, and every version is signed,
  so a flag edited in the database is refused at read time
  (`tests/test_mes_flows.py::test_n2_cannot_change_any_criticality_and_leaves_a_signed_trace`,
  `tests/test_formula_integrity.py`). A critical change can never take this path
  (`tests/test_degraded.py::test_a13_a_critical_change_cannot_be_proposed_with_certificate_and_pin_only`).
- **Two factors.** Possession of the private key (an encrypted key file, A5) and knowledge of the
  PIN; repeated wrong PINs suspend the account (`tests/test_degraded.py`).
- **Proportionality.** Biometrics are kept for the operations that justify them (CNDP fact sheet:
  show that alternatives are insufficient); requiring them for a label text would not be.
- **Traceability.** The change carries the author's signature over the exact request, is audited
  with level N2 and the author's identity, creates a new signed version, and can be reversed by
  another N2 change.

Residual risks: a parameter wrongly classified as non-critical (classification is a QA decision
outside the application); an honest error with no second pair of eyes; a stolen key file used with
an observed PIN. If QA or an inspector requires a second check, the options are a periodic QA
review of applied N2 changes (`GET /change-requests?status=applied`, auditor role), reclassifying
the parameter as critical, or an N2 approval step (not implemented). Whether this meets GMP
(e.g. EU GMP Annex 11) is for QA to confirm: it was not verified here.

## Actors and separation of duties
Ten roles: author, qa_approver, qp_approver, reader, enroller, enroll_validator, sec_admin, auditor, sys_admin, MES service account.
1. The approver cannot be the author (compared on authenticated identities).
2. The enroller cannot validate the same enrolment.
3. Nobody holds both an admin role and an approval role.
Proofs: `tests/test_identity.py`, `tests/test_mes_flows.py::test_n4_the_author_cannot_approve_their_own_change`.

## Why biometrics, and why only here
| Means | Can be lent or shared | Proves who acted | Privacy impact | Used for |
|---|---|---|---|---|
| Password | yes | no | low | nothing |
| Badge | yes | no | low | nothing in this system |
| Certificate + PIN | yes (token and PIN together) | partly | low | N2, alternative method |
| Certificate + face + fingerprint | no, the person must be present | yes | higher, so limited | N3, N4 |

Proportionality: two operations, about 20 people, two modalities, **1:1 only in production** (1:N exists only as a lab experiment), no raw data kept, a non-biometric alternative for everyone.
The regulatory point of reference is that a signature must be attributable to one person (21 CFR 11.200: a biometric signature must be usable only by its owner). The law does **not** impose biometrics: it is a means chosen because lent or shared credentials defeat attribution. *Legal reading to verify on cndp.ma and adala.justice.gov.ma.*

## Identity lifecycle (5 states, 7 transitions)
```mermaid
stateDiagram-v2
    [*] --> PendingEnrolment: enroller creates the subject
    PendingEnrolment --> Active: validated by a different person
    PendingEnrolment --> Deleted: refused
    Active --> Suspended: lost token / lockout / attack / reference update
    Suspended --> Active: reactivated or update validated
    Active --> Revoked: end of authorisation
    Suspended --> Revoked: end of authorisation
    Revoked --> Deleted: erased
```
Only **Active** can authenticate and sign. The certificate follows the state (hold, release, revoke), and revoking or deleting destroys every template key. Proofs: `tests/test_identity.py`, `tests/test_pki.py`, `tests/test_vault_templates.py`.

## Scenarios
| Situation | Behaviour | Proof |
|---|---|---|
| Normal N3, N4 | Challenge, signed request, captures, decision, signed assertion | `tests/test_mes_flows.py` |
| 3 consecutive biometric refusals | Biometrics locked 15 min; the alternative method needs a sec_admin authorisation (a lock can be self-inflicted) | `tests/test_degraded.py` |
| Presentation attack | Refusal, alert, biometrics locked (like 3 refusals; alternative method with a sec_admin authorisation); a second attack failure within 24 h: account suspended, alert | `tests/test_degraded.py` |
| Bad capture | Clear message, not counted, no decision | `tests/test_degraded.py` |
| Replayed or expired challenge | Refused and logged | `tests/test_auth_proofs.py` |
| Approver equals author | Refused | `tests/test_security_campaign.py` |
| Lost token | Certificate held, new one after identity check | `tests/test_degraded.py` |
| Biometric service down | 503, alternative method for approvals; proposing a critical change waits (no bypass, decision A13) | `tests/test_degraded.py` |

## Legal and ethical constraints (to verify on cndp.ma and adala.justice.gov.ma)
Law 09-08 (finality, proportionality, information, access and opposition, security), CNDP deliberation 478-2013 and its biometrics fact sheet (authorisation before deployment, justify that alternatives are insufficient, no raw data, deletion when access ends, authentication preferred over identification), law 43-20 (trust services), law 05-20 (cybersecurity). Ethics: no surveillance, no productivity use, a human decides any adverse measure, no sanction from a biometric refusal.
