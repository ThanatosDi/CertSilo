"""Security headers, and refusal of requests that another website makes a browser send.

A plain ASGI middleware: Starlette's ``BaseHTTPMiddleware`` would buffer and re-wrap responses.
"""

from urllib.parse import urlsplit

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from certsilo.config import Settings

HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}
CSP = "; ".join(
    [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self' 'unsafe-inline'",  # style attributes set by the UI components
        "img-src 'self' data:",
        "font-src 'self'",
        "connect-src 'self'",
        "frame-ancestors 'none'",
        "base-uri 'self'",
        "form-action 'self'",
    ]
)
# Swagger UI and ReDoc load their scripts from a CDN.
DOCS = {"/docs", "/docs/oauth2-redirect", "/redoc"}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
REFUSED = (
    "the request came from another address than expected; open CertSilo at CERTSILO_PUBLIC_URL, "
    "or let the reverse proxy keep the Host header"
)


def _host_port(netloc: str, scheme: str) -> tuple[str, int] | None:
    try:
        url = urlsplit(f"{scheme}://{netloc}")
        if not url.hostname or "@" in netloc:
            return None
        return url.hostname, url.port or (443 if scheme == "https" else 80)
    except ValueError:
        return None


def is_same_origin(headers: Headers, settings: Settings) -> bool:
    """Whether a request that changes something was made by CertSilo's own pages.

    The cookie is ``SameSite=Strict``, but that still allows other subdomains of the same site.
    Clients other than browsers send neither header and are accepted.
    """
    origin = headers.get("origin")
    if origin is None:
        return headers.get("sec-fetch-site", "none") in ("same-origin", "none")
    scheme, separator, netloc = origin.lower().partition("://")
    if not separator or scheme not in ("http", "https"):  # also "null"
        return False
    sent = _host_port(netloc, scheme)
    if settings.public_url:
        expected_scheme, _, expected = settings.public_url.partition("://")
        return sent is not None and (scheme, sent) == (
            expected_scheme,
            _host_port(expected, expected_scheme),
        )
    if sent is None or sent != _host_port(headers.get("host", "").lower(), scheme):
        return False
    # Browsers treat http://localhost as secure too, and keep Secure cookies for it.
    return scheme == "https" or not settings.cookie_secure or sent[0] == "localhost"


class SecurityMiddleware:
    def __init__(self, app: ASGIApp, settings: Settings):
        self.app = app
        self.settings = settings

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope["path"]
        is_api = path == "/api" or path.startswith("/api/")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in HEADERS.items():
                    headers[name] = value
                if not (self.settings.enable_docs and path in DOCS):
                    headers["Content-Security-Policy"] = CSP
                if is_api:
                    headers.setdefault("Cache-Control", "no-store")
            await send(message)

        app = self.app
        if (
            is_api
            and scope["method"] not in SAFE_METHODS
            and not is_same_origin(Headers(scope=scope), self.settings)
        ):
            app = JSONResponse({"detail": REFUSED}, 403)
        await app(scope, receive, send_with_headers)
