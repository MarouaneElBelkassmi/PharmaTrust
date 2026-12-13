"""Data format contract tests.

Each test protects a hard rule of the project:
- rule 3: no similarity score leaves the decision module;
- rule 4: no score or raw biometric data in audit events;
- rule 2: templates never appear in API schemas;
- anti-replay: every sample is bound to a one-time challenge.
"""

import base64
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.contracts.assertion import AssertionClaims
from app.contracts.audit import AuditEvent, AuditEventType
from app.contracts.biometric import (
    BiometricSample,
    DecisionResult,
    ReferenceMetadata,
    TemplateRecord,
    VerifyRequest,
)
from app.contracts.common import LifecycleState, Modality
from app.main import create_app
from tests.helpers import make_settings

SHA256_HEX = "a" * 64
IMAGE_B64 = base64.b64encode(b"not-a-real-image").decode()


def _sample(modality: Modality, challenge_id: str = "c-1") -> dict:
    return {
        "modality": modality,
        "image_b64": IMAGE_B64,
        "challenge_id": challenge_id,
        "captured_at": datetime.now(UTC).isoformat(),
        "workstation_signature": "sig",
    }


# Rule 3: no score outside the decision module


def test_decision_result_has_no_score_field():
    assert not any("score" in name for name in DecisionResult.model_fields)


def test_decision_result_rejects_an_extra_score_field():
    with pytest.raises(ValidationError):
        DecisionResult(
            decision="accepted",
            decision_id=uuid4(),
            modalities_used=["face", "fingerprint"],
            score=0.97,
        )


def test_internal_score_and_template_types_are_absent_from_the_api_schema():
    schemas = create_app(make_settings(lab_mode=True)).openapi()["components"]["schemas"]
    for internal in ("ScoreResult", "TemplateRecord", "EncryptedTemplate"):
        assert internal not in schemas


def test_no_api_schema_has_a_score_field():
    schemas = create_app(make_settings(lab_mode=True)).openapi()["components"]["schemas"]
    for name, schema in schemas.items():
        for field in schema.get("properties", {}):
            assert "score" not in field.lower(), f"{name}.{field} exposes a score"


# Rule 2: reference metadata never carries the template itself


def test_reference_metadata_has_no_vector_or_minutiae_field():
    forbidden = {"vector", "embedding", "minutiae", "minutiae_b64", "template"}
    assert not forbidden & set(ReferenceMetadata.model_fields)


def test_template_record_embedding_format_requires_a_vector():
    with pytest.raises(ValidationError):
        TemplateRecord(
            template_id=uuid4(),
            subject_id=uuid4(),
            modality="face",
            model_version="arcface-r50-v1",
            format="embedding",
            quality=0.9,
            created_at=datetime.now(UTC),
        )


def test_template_record_minutiae_format_requires_minutiae():
    with pytest.raises(ValidationError):
        TemplateRecord(
            template_id=uuid4(),
            subject_id=uuid4(),
            modality="fingerprint",
            model_version="sourceafis-3",
            format="minutiae",
            vector=[0.1, 0.2],
            quality=0.8,
            created_at=datetime.now(UTC),
        )


# Rule 4: no score or raw data in audit events


@pytest.mark.parametrize(
    "key", ["fused_score", "score", "image", "image_b64", "template", "vector", "minutiae", "raw"]
)
def test_audit_event_rejects_score_or_raw_data_in_details(key):
    with pytest.raises(ValidationError):
        AuditEvent(
            seq=1,
            event_id=uuid4(),
            ts=datetime.now(UTC),
            type=AuditEventType.AUTH_ATTEMPT,
            actor=str(uuid4()),
            outcome="refused",
            details={key: "x"},
            prev_hash=SHA256_HEX,
            hash=SHA256_HEX,
        )


def test_audit_event_accepts_pseudonymous_details():
    event = AuditEvent(
        seq=1,
        event_id=uuid4(),
        ts=datetime.now(UTC),
        type=AuditEventType.ACCESS_DECISION,
        actor=str(uuid4()),
        outcome="accepted",
        details={"level": "N3", "modalities": "face,fingerprint"},
        prev_hash=SHA256_HEX,
        hash=SHA256_HEX,
    )
    assert event.outcome == "accepted"


# Anti-replay: samples are bound to a one-time challenge


def test_biometric_sample_must_be_bound_to_a_challenge():
    data = _sample(Modality.FACE)
    del data["challenge_id"]
    with pytest.raises(ValidationError):
        BiometricSample(**data)


def test_verify_request_needs_both_face_and_fingerprint():
    with pytest.raises(ValidationError):
        VerifyRequest(
            subject_id=uuid4(),
            challenge_id="c-1",
            level="N3",
            samples=[_sample(Modality.FACE), _sample(Modality.FACE)],
        )


def test_verify_request_samples_must_use_the_request_challenge():
    with pytest.raises(ValidationError):
        VerifyRequest(
            subject_id=uuid4(),
            challenge_id="c-1",
            level="N3",
            samples=[_sample(Modality.FACE, "c-1"), _sample(Modality.FINGERPRINT, "c-2")],
        )


def test_verify_request_accepts_face_and_fingerprint_on_the_same_challenge():
    request = VerifyRequest(
        subject_id=uuid4(),
        challenge_id="c-1",
        level="N3",
        samples=[_sample(Modality.FACE), _sample(Modality.FINGERPRINT)],
    )
    assert {s.modality for s in request.samples} == {Modality.FACE, Modality.FINGERPRINT}


# Signed assertion to the MES


def test_assertion_claims_require_request_hash_and_user_signature():
    with pytest.raises(ValidationError):
        AssertionClaims(
            iss="pharmatrust",
            iat=1,
            jti=str(uuid4()),
            sub=str(uuid4()),
            role="author",
            level="N3",
            modalities=["face", "fingerprint"],
            change_request_id=str(uuid4()),
            decision_id=str(uuid4()),
        )


def test_assertion_request_hash_must_be_sha256_hex():
    with pytest.raises(ValidationError):
        AssertionClaims(
            iss="pharmatrust",
            iat=1,
            jti=str(uuid4()),
            sub=str(uuid4()),
            role="author",
            level="N3",
            modalities=["face", "fingerprint"],
            request_hash="not-a-hash",
            user_signature="sig",
            change_request_id=str(uuid4()),
            decision_id=str(uuid4()),
        )


# Identity lifecycle


def test_lifecycle_has_exactly_five_states():
    assert {s.value for s in LifecycleState} == {
        "pending_enrolment",
        "active",
        "suspended",
        "revoked",
        "deleted",
    }
