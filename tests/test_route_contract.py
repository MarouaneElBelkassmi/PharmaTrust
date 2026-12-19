"""Route contract tests.

They pin the exact list of routes in the spec, check that /lab routes exist only in LAB_MODE,
and check that the committed OpenAPI file matches the code (no silent contract drift).
"""

import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import create_app
from tests.helpers import make_settings

PREFIX = "/api/v1"

PRODUCTION_ROUTES = {
    ("post", "/auth/challenge"),
    ("post", "/auth/session"),
    ("post", "/subjects"),
    ("post", "/subjects/{subject_id}/references/{modality}"),
    ("post", "/subjects/{subject_id}/validate"),
    ("get", "/subjects/{subject_id}/references"),
    ("put", "/subjects/{subject_id}/references/{modality}"),
    ("post", "/subjects/{subject_id}/suspend"),
    ("post", "/subjects/{subject_id}/reactivate"),
    ("delete", "/subjects/{subject_id}/references/{modality}"),
    ("delete", "/subjects/{subject_id}"),
    ("post", "/pki/certificates"),
    ("post", "/pki/certificates/{serial}/revoke"),
    ("get", "/pki/crl"),
    ("post", "/biometric/verify"),
    ("get", "/formulas/{formula_id}"),
    ("post", "/formulas/{formula_id}/change-requests"),
    ("get", "/change-requests"),
    ("post", "/change-requests/{change_request_id}/approve"),
    ("post", "/change-requests/{change_request_id}/fallback-cosign"),
    ("post", "/change-requests/{change_request_id}/fallback-authorisations"),
    ("post", "/change-requests/{change_request_id}/fallback-requests"),
    ("get", "/fallback-requests"),
    ("get", "/audit/events"),
    ("get", "/audit/verify"),
    ("get", "/audit/stats"),
    ("get", "/me/events"),
}

LAB_ROUTES = {
    ("post", "/lab/identify"),
    ("post", "/lab/evaluate"),
}

OPENAPI_FILE = Path(__file__).resolve().parent.parent / "docs" / "openapi.json"


def _routes(app) -> set[tuple[str, str]]:
    found = set()
    for path, operations in app.openapi()["paths"].items():
        for method in operations:
            found.add((method, path.removeprefix(PREFIX)))
    return found


def test_production_exposes_exactly_the_contract_routes():
    app = create_app(make_settings(lab_mode=False))
    assert _routes(app) == PRODUCTION_ROUTES


def test_lab_routes_do_not_exist_in_production():
    app = create_app(make_settings(lab_mode=False))
    client = TestClient(app)
    response = client.post(f"{PREFIX}/lab/identify", json={})
    assert response.status_code == 404
    assert not (_routes(app) & LAB_ROUTES)


def test_lab_mode_adds_only_the_lab_routes():
    app = create_app(make_settings(lab_mode=True))
    assert _routes(app) == PRODUCTION_ROUTES | LAB_ROUTES


def test_every_operation_documents_a_success_response_body():
    app = create_app(make_settings(lab_mode=True))
    for path, operations in app.openapi()["paths"].items():
        for method, operation in operations.items():
            success = {
                code: r for code, r in operation["responses"].items() if code.startswith("2")
            }
            assert success, f"{method.upper()} {path} documents no success response"
            assert any("content" in r for r in success.values()), (
                f"{method.upper()} {path} documents no response body"
            )


def test_committed_openapi_file_matches_the_code():
    committed = json.loads(OPENAPI_FILE.read_text(encoding="utf-8"))
    assert committed == create_app(make_settings(lab_mode=True)).openapi(), (
        "docs/openapi.json is out of date: run `python scripts/export_openapi.py`"
    )
