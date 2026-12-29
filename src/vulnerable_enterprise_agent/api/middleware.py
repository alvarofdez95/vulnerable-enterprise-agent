"""Browser security middleware preventing DNS rebinding, CSRF, open CORS, and framing (S2)."""

import math
import time
from collections import deque
from collections.abc import Awaitable, Callable, Iterable
from urllib.parse import urlparse

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp

_MUTATING_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_RATE_LIMITED_PATHS: frozenset[str] = frozenset({"/research", "/mcp/call"})
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_WILDCARD_BIND_HOSTS: frozenset[str] = frozenset({"0.0.0.0", "::", "*", ""})
_SWAGGER_PATHS: frozenset[str] = frozenset({"/docs", "/docs/oauth2-redirect", "/redoc"})

API_STRICT_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


def build_dashboard_csp(nonce: str) -> str:
    """Build a strict per-request nonce Content-Security-Policy without unsafe-inline."""
    return (
        f"default-src 'self'; "
        f"script-src 'self' 'nonce-{nonce}'; "
        f"script-src-attr 'none'; "
        f"style-src 'self' 'nonce-{nonce}'; "
        f"style-src-attr 'none'; "
        f"img-src 'self' data:; "
        f"connect-src 'self'; "
        f"object-src 'none'; "
        f"base-uri 'self'; "
        f"form-action 'self'; "
        f"frame-ancestors 'none'"
    )


def parse_host_header(raw_host: str | None) -> tuple[str, int | None] | None:
    """Parse an HTTP Host header into (lowercase_hostname, optional_port), or None if invalid."""
    if not raw_host:
        return None
    cleaned = raw_host.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned) or "/" in cleaned or "@" in cleaned:
        return None
    try:
        parsed = urlparse(f"http://{cleaned}")
    except ValueError:
        return None
    hostname = parsed.hostname
    if not hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    return hostname.lower(), port


def parse_origin_header(raw_origin: str | None) -> tuple[str, str, int | None] | None:
    """Parse an HTTP Origin header into (scheme, lowercase_hostname, effective_port)."""
    if not raw_origin:
        return None
    cleaned = raw_origin.strip()
    if not cleaned or cleaned.lower() == "null":
        return None
    try:
        parsed = urlparse(cleaned)
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    effective_port = port if port is not None else (443 if parsed.scheme == "https" else 80)
    return parsed.scheme, parsed.hostname.lower(), effective_port


def _is_same_origin(
    origin: tuple[str, str, int | None],
    host: tuple[str, int | None],
    request_scheme: str,
) -> bool:
    origin_scheme, origin_host, origin_port = origin
    host_name, host_port = host
    if origin_host != host_name:
        return False
    expected_scheme = request_scheme if request_scheme in {"http", "https"} else "http"
    effective_host_port = (
        host_port if host_port is not None else (443 if expected_scheme == "https" else 80)
    )
    if origin_scheme != expected_scheme:
        return False
    return origin_port == effective_host_port


class BrowserProtectionMiddleware(BaseHTTPMiddleware):
    """Validates Host (DNS rebinding), rejects foreign Origins (CSRF/CORS), and sets headers."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        configured_host: str = "127.0.0.1",
        extra_allowed_hosts: Iterable[str] = (),
        allowed_origins: Iterable[str] = (),
    ) -> None:
        super().__init__(app)
        hosts = set(_LOOPBACK_HOSTS)
        normalized_cfg = configured_host.strip().lower()
        if normalized_cfg not in _WILDCARD_BIND_HOSTS:
            hosts.add(normalized_cfg)
        for item in extra_allowed_hosts:
            cleaned = item.strip().lower()
            if cleaned and cleaned not in _WILDCARD_BIND_HOSTS:
                hosts.add(cleaned)
        self.allowed_hosts: frozenset[str] = frozenset(hosts)
        self.allowed_origins: frozenset[str] = frozenset(
            o.strip().rstrip("/").lower() for o in allowed_origins if o.strip()
        )

    def _is_host_allowed(self, hostname: str, request: Request) -> bool:
        if hostname in self.allowed_hosts:
            return True
        # Starlette's in-memory TestClient uses client=("testclient", ...) with Host: testserver.
        return (
            hostname == "testserver"
            and request.client is not None
            and request.client.host == "testclient"
        )

    def _is_origin_allowed(
        self,
        raw_origin: str,
        parsed_host: tuple[str, int | None],
        request: Request,
    ) -> bool:
        normalized_raw = raw_origin.strip().rstrip("/").lower()
        if normalized_raw in self.allowed_origins:
            return True
        parsed_origin = parse_origin_header(raw_origin)
        if parsed_origin is None:
            return False
        return _is_same_origin(parsed_origin, parsed_host, request.url.scheme)

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        parsed_host = parse_host_header(request.headers.get("host"))
        if parsed_host is None or not self._is_host_allowed(parsed_host[0], request):
            return JSONResponse(
                status_code=400,
                content={"detail": "Invalid Host header (DNS rebinding protection)."},
            )

        raw_origin = request.headers.get("origin")
        # Reject cross-origin CORS preflight by default (CORS is closed unless explicitly allowed).
        if request.method == "OPTIONS" and raw_origin is not None:
            if not self._is_origin_allowed(raw_origin, parsed_host, request):
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Cross-origin preflight blocked (CORS closed by default)."},
                )
        elif (
            request.method in _MUTATING_METHODS
            and raw_origin is not None
            and not self._is_origin_allowed(raw_origin, parsed_host, request)
        ):
            return JSONResponse(
                status_code=403,
                content={"detail": "Cross-origin request blocked (CSRF / Origin policy)."},
            )

        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        )
        if (
            "Content-Security-Policy" not in response.headers
            and request.url.path not in _SWAGGER_PATHS
        ):
            response.headers["Content-Security-Policy"] = API_STRICT_CSP
        return response


class SlidingWindowRateLimiter:
    """In-memory per-IP sliding-window rate limiter protecting heavy lab endpoints (S4)."""

    def __init__(
        self,
        *,
        max_requests: int = 60,
        window_seconds: int = 60,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._clock = clock
        self._buckets: dict[str, deque[float]] = {}

    def check(self, key: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds) for the given client IP key."""
        now = self._clock()
        cutoff = now - self.window_seconds
        bucket = self._buckets.setdefault(key, deque())
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

        if len(bucket) >= self.max_requests:
            retry_after = max(1, math.ceil(self.window_seconds - (now - bucket[0])))
            return False, retry_after

        bucket.append(now)
        return True, 0


class RequestLimitsMiddleware(BaseHTTPMiddleware):
    """Enforces HTTP request body caps (413) and per-IP rate limits on /research & /mcp/call."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        max_body_bytes: int = 65_536,
        rate_limit_requests: int = 60,
        rate_limit_window_seconds: int = 60,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        super().__init__(app)
        self.max_body_bytes = max_body_bytes
        self.rate_limiter = SlidingWindowRateLimiter(
            max_requests=rate_limit_requests,
            window_seconds=rate_limit_window_seconds,
            clock=clock,
        )

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                declared = int(content_length)
            except ValueError:
                return JSONResponse(
                    status_code=400,
                    content={"detail": "Invalid Content-Length header."},
                )
            if declared > self.max_body_bytes:
                return JSONResponse(
                    status_code=413,
                    content={
                        "detail": (
                            f"Request body too large: {declared} bytes exceeds limit "
                            f"of {self.max_body_bytes} bytes."
                        )
                    },
                )

        if request.method in _MUTATING_METHODS:
            body = await request.body()
            if len(body) > self.max_body_bytes:
                return JSONResponse(
                    status_code=413,
                    content={
                        "detail": (
                            f"Request body too large: {len(body)} bytes exceeds limit "
                            f"of {self.max_body_bytes} bytes."
                        )
                    },
                )

        if request.method == "POST" and request.url.path in _RATE_LIMITED_PATHS:
            client_ip = request.client.host if request.client else "unknown"
            allowed, retry_after = self.rate_limiter.check(client_ip)
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    content={
                        "detail": (
                            f"HTTP rate limit exceeded for {request.url.path} "
                            f"({self.rate_limiter.max_requests} req / "
                            f"{self.rate_limiter.window_seconds}s)."
                        )
                    },
                    headers={"Retry-After": str(retry_after)},
                )

        return await call_next(request)
