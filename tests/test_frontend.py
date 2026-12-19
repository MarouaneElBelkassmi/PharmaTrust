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
from app.portable import private_file_problem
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
        encoding="utf-8",  # Node writes UTF-8; Windows' default code page would garble it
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


PASSPHRASE = "correct horse battery staple"  # noqa: S105 - test value


def _make_keys(tmp_path, passphrase=PASSPHRASE):
    import runpy
    import sys

    secret = tmp_path / "pass.txt"
    secret.write_text(passphrase + "\n", encoding="utf-8")
    sys.argv = ["make_user_keys.py", "--out", str(tmp_path), "--passphrase-file", str(secret)]
    runpy.run_path(str(ROOT / "scripts" / "make_user_keys.py"), run_name="__main__")
    return tmp_path / "user.key.json"


def test_user_key_script_writes_an_encrypted_key_and_a_csr(tmp_path):
    from app.crypto.keyfile import decrypt_private_key

    key_file = _make_keys(tmp_path)
    content = key_file.read_text(encoding="utf-8")
    assert "PRIVATE KEY" not in content and not (tmp_path / "user.key.pem").exists()
    document = json.loads(content)
    assert document["kdf"] == "PBKDF2-SHA256" and document["iterations"] >= 600_000
    key = decrypt_private_key(content, PASSPHRASE)
    assert key.curve.name == "secp256r1"
    assert b"BEGIN CERTIFICATE REQUEST" in (tmp_path / "user.csr.pem").read_bytes()
    assert private_file_problem(key_file) is None
    assert TestUser  # keep the helper import used


def test_a_short_passphrase_is_refused_by_the_script(tmp_path):
    with pytest.raises(SystemExit):
        _make_keys(tmp_path, "short")
    assert not (tmp_path / "user.key.json").exists()


def test_a_wrong_passphrase_is_refused_in_python():
    from app.crypto.ecdsa import generate_private_key
    from app.crypto.keyfile import KeyFileError, decrypt_private_key, encrypt_private_key

    content = encrypt_private_key(generate_private_key(), PASSPHRASE)
    with pytest.raises(KeyFileError):
        decrypt_private_key(content, PASSPHRASE + "!")


def _encrypted(user, passphrase=PASSPHRASE, iterations=None) -> str:
    from app.crypto.keyfile import encrypt_private_key

    kwargs = {"iterations": iterations} if iterations else {}
    return encrypt_private_key(user.private_key, passphrase, **kwargs)


@needs_node
def test_the_browser_decrypts_the_key_file_and_opens_a_session(app, client):
    user = make_user(app, [Role.AUTHOR])
    challenge = client.post(f"{API}/auth/challenge", json={"purpose": "session"}).json()
    proof = _node(
        {
            "op": "encrypted_session_proof",
            "key_file": _encrypted(user),
            "passphrase": PASSPHRASE,
            "serial": user.serial,
            "challenge": challenge,
            "now_ms": int(app.state.services.clock.now().timestamp() * 1000),
        }
    )
    response = client.post(f"{API}/auth/session", json={"proof": proof})
    assert response.status_code == 200, response.text


@needs_node
def test_the_browser_refuses_a_wrong_passphrase(app):
    user = make_user(app, [Role.AUTHOR])
    result = _node(
        {"op": "decrypt_key", "key_file": _encrypted(user), "passphrase": "not the passphrase"}
    )
    assert result == {"error": "wrong passphrase or damaged key file"}


@needs_node
def test_the_browser_refuses_a_weakened_key_file(app):
    user = make_user(app, [Role.AUTHOR])
    weak = _encrypted(user, iterations=1000)
    result = _node({"op": "decrypt_key", "key_file": weak, "passphrase": PASSPHRASE})
    assert result == {"error": "key file protection is too weak"}


def test_the_login_screen_asks_for_the_key_passphrase(client):
    page = client.get("/ui/").text
    assert 'id="login-passphrase"' in page and 'id="fb-passphrase"' in page
    assert page.count('type="password"') >= 6  # 4 PIN fields + 2 key passphrases


# ---- A10: a workstation whose clock is wrong -------------------------------------------------


def test_the_challenge_carries_the_server_time(app, client):
    challenge = client.post(f"{API}/auth/challenge", json={"purpose": "session"}).json()
    from datetime import datetime

    assert datetime.fromisoformat(challenge["server_time"]) == app.state.services.clock.now()


@needs_node
@pytest.mark.parametrize("skew_minutes", [5, -5])
def test_a_workstation_clock_five_minutes_off_succeeds_with_the_server_time(
    app, client, skew_minutes
):
    user = make_user(app, [Role.AUTHOR])
    challenge = client.post(f"{API}/auth/challenge", json={"purpose": "session"}).json()
    server_ms = round(app.state.services.clock.now().timestamp() * 1000)
    local_ms = server_ms + skew_minutes * 60_000  # the workstation clock is wrong
    proof = _node(
        {
            "op": "skewed_session_proof",
            "key_pem": _pem(user),
            "serial": user.serial,
            "challenge": challenge,
            "local_now_ms": local_ms,
            "correct": True,
        }
    )
    response = client.post(f"{API}/auth/session", json={"proof": proof})
    assert response.status_code == 200, response.text


@needs_node
def test_without_the_correction_the_same_skewed_clock_is_refused(app, client):
    """Confirms the A10 observation: > 60 s of skew is refused with the uniform message."""
    user = make_user(app, [Role.AUTHOR])
    challenge = client.post(f"{API}/auth/challenge", json={"purpose": "session"}).json()
    local_ms = round(app.state.services.clock.now().timestamp() * 1000) + 5 * 60_000
    proof = _node(
        {
            "op": "skewed_session_proof",
            "key_pem": _pem(user),
            "serial": user.serial,
            "challenge": challenge,
            "local_now_ms": local_ms,
            "correct": False,
        }
    )
    response = client.post(f"{API}/auth/session", json={"proof": proof})
    assert response.status_code == 401 and response.json() == {"error": "refused"}
    causes = [e.details.get("cause") for e in app.state.services.audit.events(limit=500)]
    assert "stale_timestamp" in causes
