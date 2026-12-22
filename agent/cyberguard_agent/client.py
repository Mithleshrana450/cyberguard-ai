"""HTTPS client for the CyberGuard agent API (standard library only).

TLS certificates are always verified (the default SSL context). Responses are
size-capped and parsed as JSON data only.
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request

from . import VERSION

TIMEOUT = 20
MAX_RESPONSE = 1024 * 1024


class AgentError(Exception):
    """The server rejected the request (do not retry the same payload)."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class AuthError(AgentError):
    """Credential invalid or revoked: the agent must stop."""


class RateLimited(AgentError):
    def __init__(self, message: str, retry_after: int = 60):
        super().__init__(message, 429)
        self.retry_after = retry_after


class TransientError(Exception):
    """Network problem or server error: retry later with the same payload."""


def _detail(body: bytes) -> str:
    try:
        data = json.loads(body.decode("utf-8", "replace"))
        if isinstance(data, dict) and isinstance(data.get("detail"), str):
            return data["detail"][:300]
    except ValueError:
        pass
    return body[:200].decode("utf-8", "replace")


class Client:
    def __init__(self, server: str, credential: str | None = None, timeout: int = TIMEOUT):
        self.server = server.rstrip("/")
        self.credential = credential
        self.timeout = timeout
        self._ctx = ssl.create_default_context()

    def post(self, path: str, payload: dict, auth: bool = True) -> dict:
        data = json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")
        headers = {"Content-Type": "application/json", "Accept": "application/json",
                   "User-Agent": f"CyberGuardAgent/{VERSION}"}
        if auth and self.credential:
            headers["Authorization"] = f"Bearer {self.credential}"
        url = f"{self.server}/api/v1/endpoints/agent/{path}"
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            # URL scheme is restricted to https (or http to this machine) by config.normalize_server.
            with urllib.request.urlopen(req, timeout=self.timeout, context=self._ctx) as resp:  # nosec B310
                body = resp.read(MAX_RESPONSE + 1)
        except urllib.error.HTTPError as exc:
            body = exc.read(MAX_RESPONSE)
            detail = _detail(body)
            if exc.code == 401:
                raise AuthError(detail or "unauthorized", 401) from None
            if exc.code == 429:
                try:
                    retry = int(exc.headers.get("Retry-After", "60"))
                except ValueError:
                    retry = 60
                raise RateLimited(detail, max(5, min(retry, 3600))) from None
            if exc.code >= 500:
                raise TransientError(f"server error {exc.code}: {detail}") from None
            raise AgentError(f"{exc.code}: {detail}", exc.code) from None
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise TransientError(f"cannot reach {self.server}: {getattr(exc, 'reason', exc)}") from None
        if len(body) > MAX_RESPONSE:
            raise TransientError("response too large")
        try:
            data = json.loads(body.decode("utf-8"))
        except ValueError:
            raise TransientError("server did not return JSON") from None
        if not isinstance(data, dict):
            raise TransientError("unexpected response")
        return data
