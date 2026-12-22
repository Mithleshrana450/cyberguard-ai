"""Phase 2b (CG-08): refresh token in an httpOnly cookie, CSRF protection, and new rate limits."""

from app.core.config import Settings, settings
from tests.conftest import post_with_session, session_from_login

PASSWORD = "StrongPass123"


def _signup_login(client, email):
    client.post("/api/v1/auth/register", json={"email": email, "password": PASSWORD, "full_name": "T"})
    return client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})


def _set_cookie_header(response) -> str:
    return "; ".join(v for k, v in response.headers.multi_items() if k.lower() == "set-cookie")


def test_login_sets_httponly_scoped_cookie_and_no_token_in_body(client):
    res = _signup_login(client, "c1@cookie.example.com")
    s = session_from_login(res)
    assert s["refresh"] and len(s["csrf_token"]) == 64 and s["expires_in"] == settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    header = _set_cookie_header(res).lower()
    assert "cg_refresh=" in header
    assert "httponly" in header
    assert "path=/api/v1/auth" in header
    assert "samesite=lax" in header
    assert res.headers.get("cache-control") == "no-store"
    assert s["refresh"] not in res.text  # the raw token never appears in the body


def test_refresh_requires_matching_csrf_header(client):
    s = session_from_login(_signup_login(client, "c2@cookie.example.com"))
    assert post_with_session(client, "/api/v1/auth/refresh", s["refresh"], None).status_code == 403
    assert post_with_session(client, "/api/v1/auth/refresh", s["refresh"], "0" * 64).status_code == 403
    # a CSRF token from a different session does not work either
    other = session_from_login(_signup_login(client, "c3@cookie.example.com"))
    assert post_with_session(client, "/api/v1/auth/refresh", s["refresh"], other["csrf_token"]).status_code == 403
    # CSRF failures do not consume or revoke the session
    ok = post_with_session(client, "/api/v1/auth/refresh", s["refresh"], s["csrf_token"])
    new = session_from_login(ok)
    assert new["refresh"] != s["refresh"] and new["access_token"]
    # the new access token works
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {new['access_token']}"})
    assert me.status_code == 200


def test_refresh_without_cookie_is_401(client):
    assert post_with_session(client, "/api/v1/auth/refresh", None, "x" * 64).status_code == 401
    # the old body-based flow is gone
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": "a" * 40}).status_code == 401


def test_dead_refresh_cookie_is_cleared(client):
    s = session_from_login(_signup_login(client, "c4@cookie.example.com"))
    post_with_session(client, "/api/v1/auth/logout", s["refresh"], s["csrf_token"])
    res = post_with_session(client, "/api/v1/auth/refresh", s["refresh"], s["csrf_token"])
    assert res.status_code == 401
    header = _set_cookie_header(res).lower()
    assert "cg_refresh=" in header and ("max-age=0" in header or "expires=" in header)


def test_logout_requires_csrf_and_clears_cookie(client):
    s = session_from_login(_signup_login(client, "c5@cookie.example.com"))
    assert post_with_session(client, "/api/v1/auth/logout", s["refresh"], None).status_code == 403
    # still valid after the rejected logout
    still = post_with_session(client, "/api/v1/auth/refresh", s["refresh"], s["csrf_token"])
    s = session_from_login(still)

    res = post_with_session(client, "/api/v1/auth/logout", s["refresh"], s["csrf_token"])
    assert res.status_code == 204
    assert "cg_refresh=" in _set_cookie_header(res).lower()
    assert post_with_session(client, "/api/v1/auth/refresh", s["refresh"], s["csrf_token"]).status_code == 401
    # logout with no cookie is harmless
    assert post_with_session(client, "/api/v1/auth/logout", None, None).status_code == 204


def test_cookie_security_settings():
    assert Settings(ENVIRONMENT="production", _env_file=None).refresh_cookie_secure is True
    assert Settings(ENVIRONMENT="development", _env_file=None).refresh_cookie_secure is False
    cross = Settings(ENVIRONMENT="development", REFRESH_COOKIE_SAMESITE="None", REFRESH_COOKIE_SECURE=False,
                     _env_file=None)
    assert cross.refresh_cookie_samesite == "none" and cross.refresh_cookie_secure is True  # forced
    assert Settings(REFRESH_COOKIE_SAMESITE="bogus", _env_file=None).refresh_cookie_samesite == "lax"


def test_cors_preflight_allows_csrf_header(client):
    res = client.options(
        "/api/v1/auth/refresh",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "x-csrf-token",
        },
    )
    assert res.status_code == 200
    assert "x-csrf-token" in res.headers.get("access-control-allow-headers", "").lower()
    assert res.headers.get("access-control-allow-credentials") == "true"


def test_phishing_and_incident_rate_limits(client):
    s = session_from_login(_signup_login(client, "rl@cookie.example.com"))
    h = {"Authorization": f"Bearer {s['access_token']}"}
    codes = [client.post("/api/v1/incidents", json={"title": f"Incident {i}", "description": "d", "severity": "low"},
                         headers=h).status_code for i in range(31)]
    assert codes[:30] == [201] * 30 and codes[30] == 429

    url_codes = [client.post("/api/v1/phishing/analyze-url", json={"url": "https://example.com/login"},
                             headers=h).status_code for _ in range(31)]
    assert url_codes[30] == 429 and 429 not in url_codes[:30]


def test_vercel_forwarded_ip_used_only_when_trusted(monkeypatch):
    from starlette.requests import Request

    from app.core.rate_limit import get_client_ip, get_network_ip

    req = Request({"type": "http", "headers": [(b"x-vercel-forwarded-for", b"198.51.100.7"),
                                               (b"cf-connecting-ip", b"76.76.21.9")],
                   "client": ("10.0.0.1", 1234)})
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", False)
    monkeypatch.setattr(settings, "TRUST_VERCEL_FORWARDED_FOR", True)
    assert get_client_ip(req) == "10.0.0.1"  # proxy headers not trusted at all
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", True)
    monkeypatch.setattr(settings, "TRUST_VERCEL_FORWARDED_FOR", False)
    assert get_client_ip(req) == "76.76.21.9"
    monkeypatch.setattr(settings, "TRUST_VERCEL_FORWARDED_FOR", True)
    assert get_client_ip(req) == "198.51.100.7" and get_network_ip(req) == "76.76.21.9"


def test_forged_forwarded_header_still_capped_per_network(client, monkeypatch):
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", True)
    monkeypatch.setattr(settings, "TRUST_VERCEL_FORWARDED_FOR", True)
    monkeypatch.setattr(settings, "PROXY_NETWORK_LIMIT_MULTIPLIER", 2)
    # Login limit is 20 / 5 min per client; a direct caller rotating forged client IPs
    # is stopped at 2 x 20 by the per-network counter.
    codes = [
        client.post("/api/v1/auth/login", json={"email": "x@example.com", "password": "nope"},
                    headers={"x-vercel-forwarded-for": f"203.0.113.{i}"}).status_code
        for i in range(41)
    ]
    assert codes[:40] == [401] * 40 and codes[40] == 429
    # Distinct real users behind the shared proxy each get their own client-level limit.
    monkeypatch.setattr(settings, "PROXY_NETWORK_LIMIT_MULTIPLIER", 10)
