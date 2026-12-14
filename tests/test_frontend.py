"""Frontend: served with security headers; its crypto matches the server byte for byte.

The browser code (frontend/trust.js) is run on Node's WebCrypto, so these tests prove that
what a workstation signs is accepted by the server. The UI logic itself (app.js) is only
syntax-checked: there is no browser in the build environment.
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

from app.biometric.binding import verify_sample_binding
from app.contracts.biometric import BiometricSample
from app.contracts.common import Role
from app.crypto.ecdsa import canonical_json
from app.formula.hashing import approval_request_hash, proposal_request_hash
from tests.fakes import make_face_image, png_b64
from tests.helpers import API, PIN, TestUser, make_user

ROOT = Path(__file__).resolve().parent.parent
HARNESS = ROOT / "tests" / "js" / "harness.mjs"
NODE = shutil.which("node") or "node"
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

SCREENS = ["login", "formula", "approve", "enrol", "events", "audit"]


def _node(command: dict):
    run = subprocess.run(  # noqa: S603 - fixed command, test harness
        [NODE, str(HARNESS)],
        input=json.dumps(command),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)


def _pem(user) -> str:
    return user.private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


# ---- serving ---------------------------------------------------------------------------------------  # noqa: E501


def test_the_ui_is_served_with_all_the_screens(client):
    response = client.get("/ui/")
    assert response.status_code == 200 and "text/html" in response.headers["content-type"]
    for screen in SCREENS:
        assert f'id="screen-{screen}"' in response.text, screen


def test_static_assets_are_served(client):
    for name in ("app.js", "trust.js", "style.css"):
        assert client.get(f"/ui/{name}").status_code == 200, name


def test_security_headers_are_set_everywhere(client):
    for url in ("/ui/", f"{API}/me/events"):
        headers = client.get(url).headers
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["x-frame-options"] == "DENY"
        assert headers["referrer-policy"] == "no-referrer"
    csp = client.get("/ui/").headers["content-security-policy"]
    assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp


def test_the_page_has_no_inline_script_or_handler(client):
    html = client.get("/ui/").text
    assert "<script>" not in html and " onclick=" not in html and "javascript:" not in html
    assert 'type="module"' in html


@needs_node
def test_the_ui_code_is_syntactically_valid():
    for name in ("trust.js", "app.js"):
        run = subprocess.run(  # noqa: S603
            [NODE, "--check", str(ROOT / "frontend" / name)], capture_output=True, text=True
        )
        assert run.returncode == 0, run.stderr


# ---- the browser crypto against the server ------------------------------------------------------------  # noqa: E501


@needs_node
@pytest.mark.parametrize(
    "value",
    [
        {"b": 1, "a": [3, {"z": 1, "y": None}], "c": "plain"},
        {"text": 'é à 中文 "quote" back\\slash / slash', "n": -3, "f": True},
        {"ctrl": "tab\there\nline\u0001", "empty": {}, "list": []},
    ],
)
def test_canonical_json_is_identical_in_javascript_and_python(value):
    assert _node({"op": "canonical", "value": value}) == canonical_json(value).decode()


@needs_node
def test_sha256_matches():
    import hashlib

    assert (
        _node({"op": "sha256", "text": "session:abc é"})
        == hashlib.sha256("session:abc é".encode()).hexdigest()
    )


@needs_node
def test_the_request_hashes_match_the_server_implementation():
    body = {
        "base_version": 1,
        "parameter": "active_ingredient_dose",
        "new_value": "505",
        "unit": "mg",
        "reason": "révision du lot",
        "change_reference": "CC-2026-014",
    }
    assert _node(
        {"op": "proposal_hash", "formula_id": "F-001", "body": body}
    ) == proposal_request_hash("F-001", body)
    assert _node(
        {"op": "approval_hash", "change_request_id": "abc", "proposal_hash": "f" * 64}
    ) == approval_request_hash("abc", "f" * 64)


@needs_node
def test_a_session_proof_signed_in_javascript_opens_a_session(app, client):
    user = make_user(app, [Role.AUTHOR])
    challenge = client.post(f"{API}/auth/challenge", json={"purpose": "session"}).json()
    now_ms = round(app.state.services.clock.now().timestamp() * 1000)
    proof = _node(
        {
            "op": "session_proof",
            "key_pem": _pem(user),
            "serial": user.serial,
            "challenge": challenge,
            "now_ms": now_ms,
        }
    )
    response = client.post(f"{API}/auth/session", json={"proof": proof})
    assert response.status_code == 200, response.text
    assert response.json()["roles"] == ["author"]


@needs_node
def test_a_javascript_proof_for_an_n2_change_is_accepted_end_to_end(app, client):
    from app.formula.hashing import proposal_request_hash as server_hash
    from tests.helpers import enrol_biometrics

    app.state.services.formula.seed_demo()
    user = make_user(app, [Role.AUTHOR])
    enrol_biometrics(app, user, 5)
    headers = user.login(client)
    body = {
        "parameter": "label_text",
        "new_value": "v7",
        "unit": "text",
        "reason": "wording fix",
        "change_reference": "CC-9",
        "base_version": 1,
    }
    challenge = client.post(f"{API}/auth/challenge", json={"purpose": "N2"}).json()
    request_hash = _node({"op": "proposal_hash", "formula_id": "F-001", "body": body})
    assert request_hash == server_hash("F-001", body)
    now_ms = round(app.state.services.clock.now().timestamp() * 1000)
    body["proof"] = _node(
        {
            "op": "proof",
            "key_pem": _pem(user),
            "serial": user.serial,
            "challenge": challenge,
            "request_hash": request_hash,
            "now_ms": now_ms,
        }
    )
    body["pin"] = PIN
    response = client.post(f"{API}/formulas/F-001/change-requests", json=body, headers=headers)
    assert response.status_code == 201 and response.json()["status"] == "applied"


@needs_node
def test_a_sample_signed_in_javascript_passes_the_server_binding_check(app):
    user = make_user(app, [Role.AUTHOR])
    sample = _node(
        {
            "op": "sample",
            "key_pem": _pem(user),
            "modality": "face",
            "image_b64": png_b64(make_face_image(5)),
            "challenge_id": "c-1",
            "extra": [png_b64(make_face_image(5, yaw=-0.3))],
        }
    )
    model = BiometricSample.model_validate(sample)
    verify_sample_binding(model, user.private_key.public_key())
    assert len(model.extra_images_b64) == 1


@needs_node
def test_user_key_script_creates_a_pkcs8_key_and_a_csr(tmp_path):
    import runpy
    import sys

    sys.argv = ["make_user_keys.py", "--out", str(tmp_path)]
    runpy.run_path(str(ROOT / "scripts" / "make_user_keys.py"), run_name="__main__")
    key = serialization.load_pem_private_key((tmp_path / "user.key.pem").read_bytes(), None)
    assert key.curve.name == "secp256r1"
    assert b"BEGIN CERTIFICATE REQUEST" in (tmp_path / "user.csr.pem").read_bytes()
    assert (tmp_path / "user.key.pem").stat().st_mode & 0o077 == 0
    assert TestUser  # keep the helper import used
