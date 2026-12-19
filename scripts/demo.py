"""In-process demo: every requirement shown for real, with SYNTHETIC stand-ins for the biometrics.

    python scripts/demo.py

It builds the real application (real PKI, vault, audit, decision, MES) and drives it through the
HTTP API with a test client. Only the face model and the fingerprint extractor are replaced by the
synthetic doubles of tests/fakes.py, so the run needs no dataset, no model download and no network.
Nothing here measures biometric performance. Any failed check stops the demo with an error.
"""

import sys
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import jwt  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.contracts.common import LifecycleState as S  # noqa: E402
from app.contracts.common import Modality, Role  # noqa: E402
from app.crypto.ecdsa import generate_private_key  # noqa: E402
from app.vault.service import KeyDestroyed  # noqa: E402
from tests.fakes import make_face_image, make_finger_image, png_b64  # noqa: E402
from tests.helpers import (  # noqa: E402
    API,
    PIN,
    TestUser,
    approve_change,
    authorise_fallback,
    enrol_biometrics,
    make_app,
    make_csr_pem,
    make_user,
    post_fallback,
    propose_change,
    read_formula,
    user_headers,
)

DONE = []


def check(requirement: str, condition: bool, detail: str = "") -> None:
    if not condition:
        raise SystemExit(f"DEMO CHECK FAILED: {requirement} {detail}")
    DONE.append(requirement)
    print(f"  [OK] {requirement}")


def main() -> None:
    print("PharmaTrust demo (synthetic biometric stand-ins, real security machinery)\n")
    app = make_app()
    client, services = TestClient(app), app.state.services
    services.formula.seed_demo()

    print("1. Enrolment with four eyes (R16, R28)")
    enroller = make_user(app, [Role.ENROLLER]).login(client)
    validator = make_user(app, [Role.ENROLL_VALIDATOR]).login(client)
    body = {
        "employee_number": "E-DEMO-1",
        "display_name": "Salma Demo",
        "function": "formulator",
        "roles": ["author"],
        "authorisation_end": str((services.clock.now() + timedelta(days=300)).date()),
        "initial_pin": PIN,
    }
    subject = client.post(f"{API}/subjects", json=body, headers=enroller).json()["subject_id"]
    for modality, image in (("face", make_face_image(5)), ("fingerprint", make_finger_image(5))):
        client.post(
            f"{API}/subjects/{subject}/references/{modality}",
            headers=enroller,
            json={
                "modality": modality,
                "image_b64": png_b64(image),
                "challenge_id": "enrolment",
                "captured_at": services.clock.now().isoformat(),
                "workstation_signature": "enrolment",
            },
        )
    key = generate_private_key()
    approved = client.post(
        f"{API}/subjects/{subject}/validate",
        headers=validator,
        json={"approve": True, "reason": "identity checked", "csr_pem": make_csr_pem(key)},
    ).json()
    check(
        "a different person validates and the certificate is issued", approved["state"] == "active"
    )
    author = TestUser(
        services.identity.get(subject).subject_id, key, approved["certificate_serial"], app
    )
    check("login with the certificate (signed one-time challenge)", bool(author.login(client)))
    check(
        "the audit log never holds the employee number",
        "E-DEMO-1" not in str(services.audit.events(limit=500)),
    )

    approver = make_user(app, [Role.QA_APPROVER])
    enrol_biometrics(app, approver, 8)

    print("\n2. Sensitivity levels N1 to N4 (R11, S01, S02)")
    reader = make_user(app, [Role.READER]).login(client)
    check(
        "N1: read a formula without biometrics", read_formula(client, reader)["active_version"] == 1
    )
    check(
        "N2: non-critical change with certificate + PIN",
        propose_change(client, author, "label_text", "v4", pin=PIN).status_code == 201,
    )
    cr = propose_change(client, author, "active_ingredient_dose", "505").json()
    check(
        "N3: dose proposal with certificate + face + fingerprint",
        cr["status"] == "pending_approval",
    )
    claims = jwt.decode(
        cr["proposal_assertion_jws"],
        services.vault.signer("assertion").public_key_pem(),
        algorithms=["ES256"],
        options={"verify_aud": False},
    )
    check(
        "the signed assertion carries the request hash and the user's signature",
        bool(claims["request_hash"] and claims["user_signature"]),
    )
    approval = approve_change(client, approver, cr, face_id=8, finger_id=8)
    check(
        "N4: a different person approves, the new version is active",
        approval.json()["status"] == "approved_active",
    )
    check(
        "the MES verifies every signature of the change",
        services.formula.verify_change_request(cr["change_request_id"]),
    )

    print("\n3. Attacks and degraded situations (R21, R23, R24, S01)")
    cr2 = propose_change(client, author, "active_ingredient_dose", "506").json()
    check(
        "another person's face is refused (uniform message)",
        propose_change(client, author, "tablet_weight", "651", face_id=99).json()
        == {"error": "refused"},
    )
    both = make_user(app, [Role.AUTHOR, Role.QA_APPROVER])
    enrol_biometrics(app, both, 5)
    own = propose_change(client, both, "mixing_time", "16").json()
    check(
        "approving your own change is refused", approve_change(client, both, own).status_code == 403
    )
    check(
        "a replayed approval is refused",
        approve_change(client, approver, cr, face_id=8, finger_id=8).status_code in (401, 409),
    )
    check(
        "a screen replay is refused, alerts and locks biometrics (account still active)",
        propose_change(
            client, author, "tablet_weight", "651", face_kwargs={"moire": 150}
        ).status_code
        == 401
        and services.identity.get(author.subject_id).state == S.ACTIVE
        and services.degraded.is_locked(author.subject_id),
    )
    services.clock.advance(timedelta(seconds=901))  # the lock is over, the 24 h window is not
    check(
        "a second screen replay within 24 h suspends the account",
        propose_change(
            client, author, "tablet_weight", "651", face_kwargs={"moire": 150}
        ).status_code
        == 401
        and services.identity.get(author.subject_id).state == S.SUSPENDED,
    )
    admin, _ = user_headers(app, Role.SEC_ADMIN)
    client.post(
        f"{API}/subjects/{author.subject_id}/reactivate",
        json={"reason": "checked on site"},
        headers=admin,
    )
    for _ in range(3):
        approve_change(client, approver, cr2, face_id=77, finger_id=8)
    check("3 refusals lock biometrics", services.degraded.is_locked(approver.subject_id))
    second = make_user(app, [Role.QP_APPROVER])
    check(
        "a locked approver cannot use the alternative method on their own",
        post_fallback(client, approver, second, cr2, authorise=False).status_code == 403,
    )
    granted = authorise_fallback(client, approver, cr2)
    fb = post_fallback(client, approver, second, cr2, authorise=False)
    check(
        "after a sec_admin authorisation: certificate + PIN + countersignature, an exception",
        granted.status_code == 201 and fb.status_code == 200 and fb.json()["exception"] is True,
    )

    print("\n4. Audit, revocation and unreadable data (R07, R27)")
    auditor, _ = user_headers(app, Role.AUDITOR)
    check(
        "the audit chain verifies",
        client.get(f"{API}/audit/verify", headers=auditor).json()["valid"] is True,
    )
    from sqlalchemy.exc import DBAPIError

    from app.audit.guard import drop_append_only_guard

    tamper = (
        "UPDATE audit_events SET outcome='tampered' WHERE seq=(SELECT MAX(seq)-3 FROM audit_events)"
    )
    try:
        with services.audit.db.engine.begin() as c:
            c.execute(text(tamper))
        blocked = False
    except DBAPIError:
        blocked = True
    check("the database refuses to modify an audit line (append-only)", blocked)
    drop_append_only_guard(services.audit.db.engine)  # an attacker with owner rights
    with services.audit.db.engine.begin() as c:
        c.execute(text(tamper))
    check(
        "with the guard removed, modifying one log line is still detected",
        client.get(f"{API}/audit/verify", headers=auditor).json()["valid"] is False,
    )
    face_template = services.templates.active_template_id(approver.subject_id, Modality.FACE)
    services.identity.transition(
        approver.subject_id, S.REVOKED, actor="hr", reason="left the company"
    )
    try:
        services.templates.get(face_template)
        destroyed = False
    except KeyDestroyed:
        destroyed = True
    check("a revoked person's template can no longer be decrypted", destroyed)
    check(
        "no score appears in any log",
        "score"
        not in " ".join(e.model_dump_json() for e in services.audit.events(limit=2000)).lower(),
    )

    print(f"\nALL DEMO CHECKS PASSED ({len(DONE)} checks)")


if __name__ == "__main__":
    main()
