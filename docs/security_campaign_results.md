# Security campaign results

Generated 2026-11-30 16:07 UTC by `scripts/run_security_campaign.py`.
Every line below comes from a real run; nothing is typed by hand except the findings section.

pytest -m security: 25 passed, 391 deselected in 8.50s

## Required tests

| # | Requirement | Test(s) | Result |
|---|---|---|---|
| 01 | Replay an accepted approval request: refused, logged | test_01_replaying_an_accepted_approval_is_refused_and_logged | PASS |
| 02 | Expired challenge: refused | test_02_an_expired_challenge_is_refused | PASS |
| 03 | Sign with a revoked certificate: refused | test_03_signing_with_a_revoked_certificate_is_refused | PASS |
| 04 | Right certificate with another person's face or fingerprint: refused | test_04_right_certificate_with_another_persons_biometrics_is_refused[wrong0]<br>test_04_right_certificate_with_another_persons_biometrics_is_refused[wrong1]<br>test_04_right_certificate_with_another_persons_biometrics_is_refused[wrong2] | PASS |
| 05 | Approve own change: refused | test_05_approving_your_own_change_is_refused_and_logged | PASS |
| 06 | Call a route with insufficient role: 403 | test_06_a_route_called_with_an_insufficient_role_is_403[reader-post-/formulas/F-001/change-requests]<br>test_06_a_route_called_with_an_insufficient_role_is_403[author-post-/change-requests/00000000-0000-0000-0000-000000000000/approve]<br>test_06_a_route_called_with_an_insufficient_role_is_403[qa_approver-post-/subjects]<br>test_06_a_route_called_with_an_insufficient_role_is_403[enroller-post-/subjects/00000000-0000-0000-0000-000000000000/validate]<br>test_06_a_route_called_with_an_insufficient_role_is_403[enroll_validator-post-/subjects]<br>test_06_a_route_called_with_an_insufficient_role_is_403[auditor-get-/formulas/F-001]<br>test_06_a_route_called_with_an_insufficient_role_is_403[author-get-/audit/events]<br>test_06_a_route_called_with_an_insufficient_role_is_403[sys_admin-get-/audit/events]<br>test_06_a_route_called_with_an_insufficient_role_is_403[sec_admin-post-/biometric/verify] | PASS |
| 07 | Read the template DB without keys: unreadable | test_07_the_template_database_is_unreadable_without_the_keys | PASS |
| 08 | Modify a log line: chain break detected | test_08_modifying_a_log_line_breaks_the_chain | PASS |
| 09 | Authenticate a revoked person: refused, template undecryptable | test_09_a_revoked_person_cannot_authenticate_and_their_template_is_undecryptable | PASS |
| 10 | Static analysis (bandit) with no open issue | test_10_static_analysis_reports_no_open_issue | PASS |

## Extra tests

| Test | Result |
|---|---|
| test_extra_unsigned_sample_injection_is_refused | PASS |
| test_extra_the_refusal_looks_the_same_whatever_the_cause | PASS |
| test_extra_no_score_or_image_appears_in_any_response_or_log | PASS |
| test_extra_hostile_input_in_identifiers_never_reaches_the_database | PASS |
| test_extra_a_face_without_the_requested_head_movement_is_refused | PASS |

## Tools

```
bandit: PASS
    
pip-audit: PASS
    No known vulnerabilities found
gitleaks: PASS
    
    [90m4:07PM[0m [32mINF[0m scan completed in 465ms
    [90m4:07PM[0m [32mINF[0m no leaks found
semgrep: PASS
     • Scan was limited to files tracked by git
     • For a detailed list of skipped files and lines, run semgrep with the --verbose flag
    Ran 371 rules on 74 files: 0 findings.
```

## Findings made by the campaign (fixed, with a regression test each)

1. **A replayed approval was refused but not logged.** The second approval of an already approved change returned 409 silently. Now logged as `approval_refused` (`approve` and fallback).
2. **A strong face plus a chance fingerprint could reach the N3 threshold.** With clipped z-scores the placeholder threshold (8) only required a fingerprint z of 2, and one unrelated fingerprint scored exactly z = 2.0 (S = 8.0 >= 8). Fixed with a per-modality floor (`z_floor`, placeholder 3.0); regression: `test_the_placeholder_policy_refuses_a_chance_fingerprint_with_a_perfect_face`.

## Limits

- Test 10 here is bandit only; CI also runs semgrep, pip-audit and gitleaks.
- Presentation attacks are tested with synthetic patterns (screen replay, no head movement), not with real spoof artefacts: APCER/BPCER on real attack datasets are not measured.
- No penetration test of the deployed TLS endpoint (no Docker here); mTLS 1.3 with the internal CA is tested in `tests/test_mtls.py`.
