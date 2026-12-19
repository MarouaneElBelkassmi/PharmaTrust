"""Shared test helpers (no production code): settings, app factory, privileged-user bootstrap."""

from __future__ import annotations

from datetime import date, timedelta
from uuid import UUID

from app.config import Settings
from app.contracts.common import Role
from app.crypto.clock import ManualClock
from app.main import create_app


def expose_to_other_users(path) -> None:
    """Test helper: make a file readable by other accounts (chmod 644 / Users:R on Windows)."""
    import os
    import subprocess

    from app.portable import IS_WINDOWS, _system32

    if IS_WINDOWS:
        subprocess.run(  # noqa: S603 - fixed system binary
            [_system32("icacls.exe"), str(path), "/grant", "*S-1-5-32-545:R"],
            check=True,
            capture_output=True,
        )
    else:
        os.chmod(path, 0o644)


def make_settings(**overrides) -> Settings:
    base = {"allow_ephemeral_keys": True, "enable_rate_limit": False}
    base.update(overrides)
    return Settings(**base)


def make_app(**overrides):
    from tests.fakes import FakeFaceBackend, FakeFingerprintExtractor

    return create_app(
        make_settings(**overrides),
        clock=ManualClock(),
        face_backend=FakeFaceBackend(),
        fingerprint_extractor=FakeFingerprintExtractor(),
    )


def make_subject(app, roles, *, employee_number=None, state_active=True) -> UUID:
    """Create a subject directly through the service layer (bootstrap ceremony, not the API)."""
    services = app.state.services
    number = employee_number or f"E{len(services.identity.list_ids()) + 1:04d}"
    record = services.identity.create_subject(
        employee_number=number,
        display_name=f"Test {number}",
        function="tester",
        roles=list(roles),
        authorisation_end=date.today() + timedelta(days=365),
        enroller_id=None,
    )
    if state_active:
        from app.contracts.common import LifecycleState

        services.identity.transition(
            record.subject_id, LifecycleState.ACTIVE, actor="bootstrap", reason="test bootstrap"
        )
    return record.subject_id


def bearer(app, subject_id: UUID) -> dict[str, str]:
    token, _ = app.state.services.sessions.issue(subject_id)
    return {"Authorization": f"Bearer {token}"}


def user_headers(app, *roles: Role) -> tuple[dict[str, str], UUID]:
    subject_id = make_subject(app, roles)
    return bearer(app, subject_id), subject_id


# ---- step 4: users with a key pair and a certificate -------------------------------------

import hashlib  # noqa: E402
from dataclasses import dataclass  # noqa: E402
from datetime import UTC, datetime  # noqa: E402

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from app.crypto.ecdsa import b64e, generate_private_key, sign_raw  # noqa: E402

PIN = "493027"
API = "/api/v1"


def session_request_hash(challenge_id: str) -> str:
    return hashlib.sha256(b"session:" + challenge_id.encode()).hexdigest()


def make_csr_pem(private_key, common_name: str = "client") -> str:
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .sign(private_key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode()


@dataclass
class TestUser:
    __test__ = False  # not a pytest class

    subject_id: UUID
    private_key: object
    serial: str
    app: object

    def _challenge(self, client, purpose: str) -> dict:
        response = client.post(f"{API}/auth/challenge", json={"purpose": purpose})
        assert response.status_code == 200, response.text
        return response.json()

    def proof(self, challenge: dict, request_hash: str, *, key=None, serial=None, at=None) -> dict:
        now = at or self.app.state.services.clock.now()
        ms = round(now.timestamp() * 1000)
        message = f"{challenge['nonce_b64']}|{ms}|{request_hash}".encode()
        signature = sign_raw(key or self.private_key, message)
        return {
            "certificate_serial": serial or self.serial,
            "challenge_id": challenge["challenge_id"],
            "timestamp": datetime.fromtimestamp(ms / 1000, UTC).isoformat(),
            "request_hash": request_hash,
            "signature_b64": b64e(signature),
        }

    def session_proof(self, client) -> dict:
        challenge = self._challenge(client, "session")
        return self.proof(challenge, session_request_hash(challenge["challenge_id"]))

    def login(self, client) -> dict[str, str]:
        response = client.post(f"{API}/auth/session", json={"proof": self.session_proof(client)})
        assert response.status_code == 200, response.text
        return {"Authorization": f"Bearer {response.json()['session_token']}"}


def make_user(app, roles, *, employee_number=None, active=True) -> TestUser:
    """A person with a key pair, an issued certificate and a PIN (bootstrap, not the API)."""
    services = app.state.services
    number = employee_number or f"E{len(services.identity.list_ids()) + 1:04d}"
    record = services.identity.create_subject(
        employee_number=number,
        display_name=f"Test {number}",
        function="tester",
        roles=list(roles),
        authorisation_end=date.today() + timedelta(days=365),
        enroller_id=None,
        pin=PIN,
    )
    key = generate_private_key()
    issued = services.pki.issue_user_certificate(record.subject_id, make_csr_pem(key))
    if active:
        from app.contracts.common import LifecycleState

        services.identity.transition(
            record.subject_id, LifecycleState.ACTIVE, actor="bootstrap", reason="test bootstrap"
        )
    return TestUser(record.subject_id, key, issued.serial, app)


# ---- step 7: biometric enrolment and signed samples for tests ----------------------------------

from uuid import uuid4 as _uuid4  # noqa: E402

from app.biometric.binding import sample_message  # noqa: E402
from app.contracts.biometric import BiometricSample  # noqa: E402
from app.contracts.common import Modality  # noqa: E402
from tests.fakes import make_face_image, make_finger_image, png_b64  # noqa: E402


def enrol_biometrics(app, user, identity: int):
    """Store face and fingerprint references for `identity` (what the enrolment flow does)."""
    services = app.state.services
    for modality, image in (
        (Modality.FACE, make_face_image(identity)),
        (Modality.FINGERPRINT, make_finger_image(identity)),
    ):
        sample = BiometricSample(
            modality=modality,
            image_b64=png_b64(image),
            challenge_id="enrolment",
            captured_at=services.clock.now(),
            workstation_signature="enrolment",
        )
        result = services.biometric.process(sample, subject_id=user.subject_id)
        services.templates.put(result.template)


def signed_sample(user, modality, image, challenge_id, *, extra=None, key=None) -> dict:
    sample = BiometricSample(
        modality=modality,
        image_b64=png_b64(image),
        extra_images_b64=[png_b64(e) for e in (extra or [])],
        challenge_id=challenge_id,
        captured_at="2026-11-30T12:00:00+00:00",
        workstation_signature="placeholder",
    )
    message = sample_message(challenge_id, modality.value, sample)
    signature = b64e(sign_raw(key or user.private_key, message))
    return {**sample.model_dump(mode="json"), "workstation_signature": signature}


def probe_samples(user, challenge, *, face_id, finger_id, face_kwargs=None, finger_kwargs=None):
    """Signed face + fingerprint captures for a challenge dict (with a head-turn frame)."""
    face_kwargs = face_kwargs or {}
    sequence = challenge.get("liveness_sequence") or [challenge.get("liveness_instruction")]
    others = {k: v for k, v in face_kwargs.items() if k != "yaw"}
    extra = [  # one head-turn frame per prompt, in order (A19)
        make_face_image(face_id, yaw={"turn_left": -0.3, "turn_right": 0.3}.get(d, 0.0), **others)
        for d in sequence
    ]
    return [
        signed_sample(
            user,
            Modality.FACE,
            make_face_image(face_id, **face_kwargs),
            challenge["challenge_id"],
            extra=extra,
        ),
        signed_sample(
            user,
            Modality.FINGERPRINT,
            make_finger_image(finger_id, **(finger_kwargs or {})),
            challenge["challenge_id"],
        ),
    ]


def new_id() -> str:
    return str(_uuid4())


# ---- step 9: the N1 to N4 client flows ------------------------------------------------------------  # noqa: E501

from app.formula.hashing import approval_request_hash, proposal_request_hash  # noqa: E402


def read_formula(client, headers, formula_id="F-001"):
    return client.get(f"{API}/formulas/{formula_id}", headers=headers).json()


def propose_change(
    client,
    user,
    parameter,
    new_value,
    *,
    formula_id="F-001",
    face_id=5,
    finger_id=5,
    base_version=None,
    reason="batch record review",
    change_reference="CC-2026-014",
    purpose=None,
    pin=None,
    face_kwargs=None,
    finger_kwargs=None,
    headers=None,
    with_samples=True,
    sign_samples_with=None,
):
    """What a workstation does for N2/N3: hash the request, sign the challenge, capture."""
    headers = headers or user.login(client)
    formula = read_formula(client, headers, formula_id)
    param = next(p for p in formula["parameters"] if p["name"] == parameter)
    purpose = purpose or ("N3" if param["critical"] else "N2")
    body = {
        "parameter": parameter,
        "new_value": new_value,
        "unit": param["unit"],
        "reason": reason,
        "change_reference": change_reference,
        "base_version": base_version or formula["active_version"],
    }
    request_hash = proposal_request_hash(formula_id, body)
    challenge = client.post(f"{API}/auth/challenge", json={"purpose": purpose}).json()
    body["proof"] = user.proof(challenge, request_hash)
    if purpose == "N3" and with_samples:
        samples = probe_samples(
            user,
            challenge,
            face_id=face_id,
            finger_id=finger_id,
            face_kwargs=face_kwargs,
            finger_kwargs=finger_kwargs,
        )
        if sign_samples_with is not None:
            samples = probe_samples(
                type("U", (), {"private_key": sign_samples_with})(),
                challenge,
                face_id=face_id,
                finger_id=finger_id,
            )
        body["samples"] = samples
    if pin is not None:
        body["pin"] = pin
    return client.post(f"{API}/formulas/{formula_id}/change-requests", json=body, headers=headers)


def approve_change(
    client, user, change_request, *, face_id=5, finger_id=5, headers=None, face_kwargs=None
):
    headers = headers or user.login(client)
    request_hash = approval_request_hash(
        change_request["change_request_id"], change_request["request_hash"]
    )
    challenge = client.post(f"{API}/auth/challenge", json={"purpose": "N4"}).json()
    body = {
        "proof": user.proof(challenge, request_hash),
        "samples": probe_samples(
            user, challenge, face_id=face_id, finger_id=finger_id, face_kwargs=face_kwargs
        ),
    }
    return client.post(
        f"{API}/change-requests/{change_request['change_request_id']}/approve",
        json=body,
        headers=headers,
    )


# ---- step 10: degraded scenarios and the alternative method ---------------------------------------  # noqa: E501


def fallback_body(
    client,
    signer,
    cosigner,
    change_request,
    *,
    signer_pin=PIN,
    cosigner_pin=PIN,
    reason="fingerprint reader out of order",
):  # noqa: E501
    request_hash = approval_request_hash(
        change_request["change_request_id"], change_request["request_hash"]
    )
    proofs = []
    for person in (signer, cosigner):
        challenge = client.post(f"{API}/auth/challenge", json={"purpose": "N4"}).json()
        proofs.append(person.proof(challenge, request_hash))
    return {
        "signer_proof": proofs[0],
        "signer_pin": signer_pin,
        "cosigner_proof": proofs[1],
        "cosigner_pin": cosigner_pin,
        "reason": reason,
    }


def authorise_fallback(client, subject, change_request, *, headers=None, reason="checked on site"):
    """What a sec_admin does before a LOCKED approver may use the alternative method."""
    headers = headers or user_headers(client.app, Role.SEC_ADMIN)[0]
    return client.post(
        f"{API}/change-requests/{change_request['change_request_id']}/fallback-authorisations",
        json={"subject_id": str(subject.subject_id), "reason": reason},
        headers=headers,
    )


def post_fallback(client, signer, cosigner, change_request, *, authorise=True, **kwargs):
    headers = kwargs.pop("headers", None) or signer.login(client)
    if authorise:
        authorise_fallback(client, signer, change_request)
    body = fallback_body(client, signer, cosigner, change_request, **kwargs)
    return client.post(
        f"{API}/change-requests/{change_request['change_request_id']}/fallback-cosign",
        json=body,
        headers=headers,
    )
