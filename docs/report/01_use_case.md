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
| 3 consecutive biometric refusals | Biometrics locked 15 min, alternative method stays available | `tests/test_degraded.py` |
| Presentation attack | Refusal, alert, account suspended | `tests/test_degraded.py` |
| Bad capture | Clear message, not counted, no decision | `tests/test_degraded.py` |
| Replayed or expired challenge | Refused and logged | `tests/test_auth_proofs.py` |
| Approver equals author | Refused | `tests/test_security_campaign.py` |
| Lost token | Certificate held, new one after identity check | `tests/test_degraded.py` |
| Biometric service down | 503, alternative method for approvals | `tests/test_degraded.py` |

## Legal and ethical constraints (to verify on cndp.ma and adala.justice.gov.ma)
Law 09-08 (finality, proportionality, information, access and opposition, security), CNDP deliberation 478-2013 and its biometrics fact sheet (authorisation before deployment, justify that alternatives are insufficient, no raw data, deletion when access ends, authentication preferred over identification), law 43-20 (trust services), law 05-20 (cybersecurity). Ethics: no surveillance, no productivity use, a human decides any adverse measure, no sanction from a biometric refusal.
