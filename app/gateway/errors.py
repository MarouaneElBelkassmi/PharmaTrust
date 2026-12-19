"""Uniform error handling.

Every refusal of the same kind returns the same body, whatever its internal cause, so an
attacker learns nothing from the message (hard rule 3). Causes go to the audit log only.
"""

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.auth.challenges import ChallengeLimitReached
from app.auth.proofs import AuthRefused
from app.biometric.errors import AcquisitionError, BiometricUnavailable
from app.contracts.common import AcquisitionErrorResponse, ErrorResponse
from app.domain_errors import Conflict, InvalidRequest, PolicyViolation
from app.formula.integrity import FormulaIntegrityError
from app.formula.service import NotFoundError
from app.identity.rules import SeparationOfDutiesError
from app.identity.service import IllegalTransition, SubjectNotFound
from app.lab.service import LabProbeNotFound
from app.pki.ca import PkiError
from app.template_store.store import TemplateNotFound

ERROR_RESPONSES: dict[int | str, dict] = {
    401: {"model": ErrorResponse, "description": "Not authenticated or authentication refused."},
    403: {"model": ErrorResponse, "description": "Role or separation-of-duty refusal."},
    404: {"model": ErrorResponse, "description": "Unknown resource."},
    409: {"model": ErrorResponse, "description": "Illegal state transition or conflict."},
    422: {"model": AcquisitionErrorResponse, "description": "Validation or acquisition error."},
    429: {"model": ErrorResponse, "description": "Rate limit exceeded."},
    503: {
        "model": ErrorResponse,
        "description": "Biometric service unavailable: use the alternative.",
    },
    501: {"model": ErrorResponse, "description": "Not implemented yet (contract only)."},
}


class NotImplementedYet(Exception):
    """Raised by contract-only route handlers until their step is built."""


class Unauthorized(Exception):
    """No valid session."""


class Forbidden(Exception):
    """Authenticated but not allowed."""


class NotFound(Exception):
    pass


def _body(status: int, error: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": error})


def install_error_handlers(app: FastAPI) -> None:
    def add(exc_type, status: int, error: str):
        async def handler(_: Request, __: Exception) -> JSONResponse:
            return _body(status, error)

        app.add_exception_handler(exc_type, handler)

    add(NotImplementedYet, 501, "not_implemented")
    add(Unauthorized, 401, "unauthorized")
    add(Forbidden, 403, "forbidden")
    add(SeparationOfDutiesError, 403, "forbidden")
    add(SubjectNotFound, 404, "not_found")
    add(NotFound, 404, "not_found")
    add(NotFoundError, 404, "not_found")
    add(LabProbeNotFound, 404, "not_found")
    add(TemplateNotFound, 404, "not_found")
    add(IllegalTransition, 409, "illegal_transition")
    add(Conflict, 409, "conflict")
    add(PolicyViolation, 403, "forbidden")
    add(AuthRefused, 401, "refused")  # same body whatever the cause
    add(PkiError, 422, "invalid_request")
    add(InvalidRequest, 422, "invalid_request")
    add(BiometricUnavailable, 503, "biometric_unavailable")
    add(FormulaIntegrityError, 503, "integrity_check_failed")  # never the tampered values

    async def acquisition_handler(_: Request, exc: AcquisitionError) -> JSONResponse:
        return JSONResponse(
            status_code=422, content={"error": "acquisition_error", "hints": exc.reasons}
        )

    app.add_exception_handler(AcquisitionError, acquisition_handler)

    async def challenge_limit_handler(_: Request, __: ChallengeLimitReached) -> JSONResponse:
        # Same body as the rate limiter: the client only learns to slow down.
        return JSONResponse(
            status_code=429, content={"error": "rate_limited"}, headers={"Retry-After": "60"}
        )

    app.add_exception_handler(ChallengeLimitReached, challenge_limit_handler)
