"""
Refresh-token cookie and CSRF protection (Phase 2b, closes CG-08).

* The refresh token is set as an httpOnly cookie scoped to the auth path, so
  page JavaScript (and therefore an XSS payload) can never read it.
* Requests that USE the cookie (refresh, logout) must also send
  `X-CSRF-Token`. The expected value is HMAC-SHA256(SECRET_KEY, refresh token),
  returned to the client in the login/refresh response body. Another site can
  make the browser send the cookie but cannot read the response, so it cannot
  know the token (classic signed double-submit, bound to the session, which
  also defeats cookie-tossing). The CSRF token alone is useless without the
  httpOnly cookie, so the client may keep it in localStorage.
"""

from __future__ import annotations

import hashlib
import hmac

from fastapi import HTTPException, Request, Response, status

from app.core.config import settings

CSRF_HEADER = "X-CSRF-Token"


def csrf_token_for(raw_refresh_token: str) -> str:
    return hmac.new(
        settings.SECRET_KEY.encode("utf-8"), b"csrf:" + raw_refresh_token.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def set_refresh_cookie(response: Response, raw_refresh_token: str) -> None:
    response.set_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        value=raw_refresh_token,
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400,
        path=settings.REFRESH_COOKIE_PATH,
        secure=settings.refresh_cookie_secure,
        httponly=True,
        samesite=settings.refresh_cookie_samesite,
    )


def clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        path=settings.REFRESH_COOKIE_PATH,
        secure=settings.refresh_cookie_secure,
        httponly=True,
        samesite=settings.refresh_cookie_samesite,
    )


def read_refresh_cookie(request: Request) -> str | None:
    raw = request.cookies.get(settings.REFRESH_COOKIE_NAME)
    if not raw or len(raw) < 16 or len(raw) > 256:
        return None
    return raw


def require_csrf(request: Request, raw_refresh_token: str) -> None:
    sent = request.headers.get(CSRF_HEADER, "")
    if not sent or not hmac.compare_digest(sent, csrf_token_for(raw_refresh_token)):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Missing or invalid CSRF token.")
