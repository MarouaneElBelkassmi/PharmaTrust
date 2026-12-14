"""RBAC dependencies: authentication from the bearer session, then role checks."""

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.auth.sessions import Principal
from app.contracts.common import Role
from app.gateway.errors import Forbidden, Unauthorized

_bearer = HTTPBearer(auto_error=False)


def get_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> Principal:
    if credentials is None:
        raise Unauthorized
    principal = request.app.state.services.sessions.resolve(credentials.credentials)
    if principal is None:
        raise Unauthorized
    return principal


def require_roles(*allowed: Role):
    allowed_set = frozenset(allowed)

    def dependency(request: Request, principal: Principal = Depends(get_principal)) -> Principal:
        if not principal.roles & allowed_set:
            request.app.state.services.on_denied(request, principal, allowed_set)
            raise Forbidden
        return principal

    return dependency


def any_authenticated(principal: Principal = Depends(get_principal)) -> Principal:
    return principal
