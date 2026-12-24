"""HTTP middleware: security headers, request IDs and request-size limits."""

import logging
import uuid

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

logger = logging.getLogger(__name__)

# Upload endpoints enforce their own caps (forensics 25 MB, phishing email files 10 MB); this is a
# coarse guard against oversized JSON bodies on every other route.
DEFAULT_MAX_BODY_BYTES = 1 * 1024 * 1024
UPLOAD_MAX_BODY_BYTES = 26 * 1024 * 1024
_UPLOAD_PATH_PREFIXES = ("/api/v1/forensics/", "/api/v1/phishing/analyze-file")

_DOCS_PATHS = ("/api/docs", "/api/redoc", "/api/openapi.json")


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        request_id = request.headers.get("x-request-id") or uuid.uuid4().hex
        # Only accept short, safe request IDs from clients.
        if len(request_id) > 64 or not request_id.replace("-", "").isalnum():
            request_id = uuid.uuid4().hex
        request.state.request_id = request_id

        response = await call_next(request)

        response.headers.setdefault("X-Request-ID", request_id)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-site")
        # Swagger UI loads assets from a CDN, so the strict JSON-API CSP is
        # skipped on docs routes (which are disabled in production anyway).
        if not request.url.path.startswith(_DOCS_PATHS):
            response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        if request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https":
            response.headers.setdefault("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
        return response


class _TooLarge(Exception):
    pass


class BodySizeLimitMiddleware:
    """Refuse bodies over the route's limit: by the declared size when there is one, and by counting what
    arrives, so a request that leaves out Content-Length (chunked) cannot fill the memory."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        limit = UPLOAD_MAX_BODY_BYTES if scope["path"].startswith(_UPLOAD_PATH_PREFIXES) else DEFAULT_MAX_BODY_BYTES
        too_large = JSONResponse(status_code=413, content={"detail": "Request body too large."})
        declared = dict(scope["headers"]).get(b"content-length")
        if declared is not None:
            if not declared.isdigit():
                return await JSONResponse(status_code=400, content={"detail": "Invalid Content-Length header."})(
                    scope, receive, send)
            if int(declared) > limit:
                return await too_large(scope, receive, send)
        received, started, over = 0, False, False

        async def counted():
            nonlocal received, over
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    over = True
                    raise _TooLarge
            return message

        async def tracked(message):
            nonlocal started
            if over and not started:
                return  # the framework's own answer to the interrupted read; replaced below
            started = True
            await send(message)

        try:
            await self.app(scope, counted, tracked)
        except _TooLarge:
            pass
        if over and not started:
            await too_large(scope, receive, send)
