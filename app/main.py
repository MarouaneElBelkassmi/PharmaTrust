"""Application factory.

Structured monolith: one FastAPI app, one package per module (gateway, auth, pki, vault,
biometric, decision, identity, template_store, audit, formula, lab). The /lab routes are mounted
only in LAB_MODE, so the production configuration does not contain them at all.
"""

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles

from app.audit.router import router as audit_router
from app.auth.router import router as auth_router
from app.biometric.router import router as biometric_router
from app.config import Settings
from app.crypto.clock import Clock
from app.formula.router import router as formula_router
from app.gateway.errors import install_error_handlers
from app.gateway.ratelimit import RateLimitMiddleware, parse_trusted_proxies
from app.identity.router import router as identity_router
from app.pki.router import router as pki_router
from app.services import build_services

PRODUCTION_ROUTERS = (
    auth_router,
    identity_router,
    pki_router,
    biometric_router,
    formula_router,
    audit_router,
)


def create_app(
    settings: Settings | None = None,
    *,
    clock: Clock | None = None,
    face_backend=None,
    fingerprint_extractor=None,
) -> FastAPI:
    settings = settings or Settings()
    trusted_proxies = parse_trusted_proxies(settings.trusted_proxies)  # fails fast if invalid
    app = FastAPI(
        title="PharmaTrust API",
        version="0.1.0",
        description=(
            "Biometric signature of dosage parameters (face + fingerprint, 1:1). "
            "ENSET student project: the MES is simulated and fingerprint images come from "
            "public datasets or uploads, not from a sensor."
        ),
    )
    app.state.settings = settings
    app.state.trusted_proxies = trusted_proxies
    app.state.services = build_services(
        settings, clock, face_backend=face_backend, fingerprint_extractor=fingerprint_extractor
    )
    install_error_handlers(app)
    if settings.enable_rate_limit:
        app.add_middleware(
            RateLimitMiddleware,
            clock=app.state.services.clock,
            limit=settings.rate_limit_per_minute,
            auth_limit=settings.auth_rate_limit_per_minute,
            trusted_proxies=trusted_proxies,
            backend=app.state.services.rate_limit_backend,
        )

    # The decorator registers this function: it is used, semgrep cannot see it.
    @app.middleware("http")  # nosemgrep
    async def security_headers(
        request: Request, call_next
    ):  # nosemgrep: registered by the decorator
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/ui"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; "
                "connect-src 'self'; frame-ancestors 'none'"
            )
        else:
            response.headers["Cache-Control"] = "no-store"
        return response

    for router in PRODUCTION_ROUTERS:
        app.include_router(router, prefix=settings.api_prefix)

    if settings.lab_mode:
        from app.lab.router import router as lab_router

        app.include_router(lab_router, prefix=settings.api_prefix)

    frontend = Path(__file__).resolve().parent.parent / "frontend"
    if frontend.is_dir():
        app.mount("/ui", StaticFiles(directory=frontend, html=True), name="ui")
    return app
