"""Sliding-window rate limiting per client, with a stricter limit on authentication routes.

In memory (one process). Clients are identified by their address:
- on a direct connection, the socket address; a client-supplied X-Forwarded-For is IGNORED;
- when the socket peer is a configured trusted proxy (`PHARMATRUST_TRUSTED_PROXIES`, e.g. the
  Caddy edge), the X-Forwarded-For chain is read from the right and the first address that is not
  itself a trusted proxy is the client. Values a client prepends cannot change that address.
"""

import ipaddress

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

from app.state.memory import WINDOW_SECONDS, MemoryRateLimitBackend

__all__ = ["WINDOW_SECONDS", "RateLimitMiddleware", "client_address", "parse_trusted_proxies"]

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_trusted_proxies(value: str) -> tuple[Network, ...]:
    """'172.28.0.2, 10.0.0.0/8' -> networks. Raises ValueError on anything else (fail fast)."""
    return tuple(ipaddress.ip_network(item.strip()) for item in value.split(",") if item.strip())


def _ip(text: str):
    try:
        return ipaddress.ip_address(text.strip())
    except ValueError:
        return None


def client_address(peer: str | None, forwarded_for: str | None, trusted: tuple[Network, ...]):
    """The address the rate limit applies to (see module docstring)."""
    peer = peer or "unknown"

    def is_trusted(address) -> bool:
        return address is not None and any(address in net for net in trusted)

    if not forwarded_for or not is_trusted(_ip(peer)):
        return peer
    for hop in reversed(forwarded_for.split(",")):
        address = _ip(hop)
        if address is None:
            return peer  # malformed chain: count it against the proxy, never trust it
        if not is_trusted(address):
            return str(address)
    return peer


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(
        self, app, *, clock, limit: int, auth_limit: int, trusted_proxies=(), backend=None
    ):
        super().__init__(app)
        self.clock, self.limit, self.auth_limit = clock, limit, auth_limit
        self.trusted_proxies = tuple(trusted_proxies)
        self.backend = backend or MemoryRateLimitBackend()  # SQL when STATE_DB_URL is set

    async def dispatch(self, request, call_next):
        group = "auth" if "/auth/" in request.url.path else "api"
        client = client_address(
            request.client.host if request.client else None,
            request.headers.get("x-forwarded-for"),
            self.trusted_proxies,
        )
        limit = self.auth_limit if group == "auth" else self.limit
        retry = self.backend.hit(client, group, self.clock.now().timestamp(), limit)
        if retry is not None:
            return JSONResponse(
                status_code=429,
                content={"error": "rate_limited"},
                headers={"Retry-After": str(retry)},
            )
        return await call_next(request)
