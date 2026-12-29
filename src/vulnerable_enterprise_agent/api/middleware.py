"""Browser security middleware preventing DNS rebinding, CSRF, open CORS, and framing (S2)."""

from collections.abc import Awaitable, Callable, Iterable
from urllib.parse import urlparse

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp

_MUTATING_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_WILDCARD_BIND_HOSTS: frozenset[str] = frozenset({"0.0.0.0", "::", "*", ""})
_SWAGGER_PATHS: frozenset[str] = frozenset({"/docs", "/docs/oauth2-redirect", "/redoc"})

API_STRICT_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


def build_dashboard_csp(nonce: str) -> str:
    """Build a strict per-request nonce Content-Security-Policy without unsafe-inline."""
    return (
        f"default-src 'self'; "
        f"script-src 'self' 'nonce-{nonce}'; "
        f"style-src 'self' 'nonce-{nonce}'; "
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
