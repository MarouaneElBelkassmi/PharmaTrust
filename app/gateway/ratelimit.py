"""Sliding-window rate limiting per client, with a stricter limit on authentication routes.

In memory (one process). Clients are identified by their socket address: behind a proxy, the
proxy must supply the real address (forwarded headers are deliberately NOT trusted here).
"""

from collections import defaultdict, deque

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

WINDOW_SECONDS = 60


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, *, clock, limit: int, auth_limit: int):
        super().__init__(app)
        self.clock, self.limit, self.auth_limit = clock, limit, auth_limit
        self._hits: dict[tuple[str, str], deque] = defaultdict(deque)

    async def dispatch(self, request, call_next):
        group = "auth" if "/auth/" in request.url.path else "api"
        client = request.client.host if request.client else "unknown"
        now = self.clock.now().timestamp()
        hits = self._hits[(client, group)]
        while hits and now - hits[0] >= WINDOW_SECONDS:
            hits.popleft()
        if len(hits) >= (self.auth_limit if group == "auth" else self.limit):
            retry = max(1, int(WINDOW_SECONDS - (now - hits[0])))
            return JSONResponse(
                status_code=429,
                content={"error": "rate_limited"},
                headers={"Retry-After": str(retry)},
            )
        hits.append(now)
        return await call_next(request)
