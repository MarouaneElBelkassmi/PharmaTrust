"""Authentication routes: one-time challenge, then a session opened by a signed proof."""

from fastapi import APIRouter, Request

from app.auth.challenges import liveness_sequence
from app.contracts.auth import ChallengeRequest, ChallengeResponse, SessionRequest, SessionResponse
from app.crypto.ecdsa import sha256_hex
from app.gateway.errors import ERROR_RESPONSES
from app.gateway.ratelimit import client_address

router = APIRouter(prefix="/auth", tags=["auth"], responses=ERROR_RESPONSES)


def session_request_hash(challenge_id: str) -> str:
    """Request hash a client must sign to open a session: SHA-256 of 'session:' + challenge ID."""
    return sha256_hex(b"session:" + challenge_id.encode())


@router.post("/challenge", response_model=ChallengeResponse)
def create_challenge(body: ChallengeRequest, request: Request) -> ChallengeResponse:
    """Issue a one-time challenge, valid 60 s. N3/N4 challenges add a face movement instruction."""
    services = request.app.state.services
    client = client_address(
        request.client.host if request.client else None,
        request.headers.get("x-forwarded-for"),
        request.app.state.trusted_proxies,
    )
    challenge = services.challenges.issue(body.purpose, client)
    return ChallengeResponse(
        challenge_id=challenge.challenge_id,
        nonce_b64=challenge.nonce_b64,
        expires_at=challenge.expires_at,
        server_time=services.clock.now(),
        liveness_instruction=(liveness_sequence(challenge.liveness_instruction) or [None])[0],
        liveness_sequence=liveness_sequence(challenge.liveness_instruction),
    )


@router.post("/session", response_model=SessionResponse)
def open_session(body: SessionRequest, request: Request) -> SessionResponse:
    """Open a short session after checking the certificate and the signed challenge."""
    services = request.app.state.services
    verified = services.auth.verify_proof(
        body.proof,
        purpose="session",
        expected_request_hash=session_request_hash(body.proof.challenge_id),
    )
    token, expires_at = services.sessions.issue(
        verified.subject_id, certificate_serial=verified.certificate_serial
    )
    return SessionResponse(session_token=token, expires_at=expires_at, roles=list(verified.roles))
