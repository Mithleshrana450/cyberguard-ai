from tests.conftest import post_with_session, session_from_login
from tests.conftest import make_verified_asset, scan_body
"""
Phase 2 security regression tests.

One section per finding in docs/SECURITY_AUDIT.md (CG-xx). Every test here
reproduces the original attack and asserts it is now blocked, so a future
change that re-opens a hole fails CI.
"""

from unittest.mock import MagicMock, patch

import pytest

from app.models.user import User, UserRole
from tests.conftest import TestingSessionLocal


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _register(client, email, password="SecurePass123", name="Test User"):
    res = client.post("/api/v1/auth/register", json={"email": email, "password": password, "full_name": name})
    assert res.status_code == 201, res.text


def _set_role(email, role: UserRole):
    db = TestingSessionLocal()
    user = db.query(User).filter(User.email == email).first()
    user.role = role
    db.commit()
    db.close()


def _login(client, email, password="SecurePass123"):
    res = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    return session_from_login(res)


def _user(email, role=UserRole.VIEWER, client=None):
    _register(client, email)
    if role != UserRole.VIEWER:
        _set_role(email, role)
    return _login(client, email)


def _auth(tokens):
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def _mock_response(status_code=200, headers=None, text=""):
    m = MagicMock()
    m.status_code = status_code
    m.headers = headers or {}
    m.text = text
    return m


# --------------------------------------------------------------------------
# CG-01 SSRF
# --------------------------------------------------------------------------

@pytest.mark.parametrize(
    "target",
    [
        "http://127.0.0.1/",
        "http://localhost:8080/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://100.64.0.1/",
        "http://0.0.0.0/",
        "https://example.com:22/",
        "http://user:pass@example.com/",
        "ftp://example.com/",
        "file:///etc/passwd",
    ],
)
@patch("app.core.net_safety.fetch")
def test_scanner_blocks_internal_and_unsafe_targets(mock_get, client, target):
    tokens = _user("ssrf@example.com", client=client)
    res = client.post("/api/v1/scanner/scans", json={"target_url": target}, headers=_auth(tokens))
    assert res.status_code == 422, res.text
    mock_get.assert_not_called()


@patch("app.core.net_safety.fetch")
def test_scanner_blocks_hostname_resolving_to_private_ip(mock_get, client, monkeypatch):
    from app.core import net_safety

    monkeypatch.setattr(net_safety, "_resolve", lambda host: ["10.1.2.3"])
    tokens = _user("ssrf2@example.com", client=client)
    res = client.post(
        "/api/v1/scanner/scans", json={"target_url": "https://internal.attacker.example"}, headers=_auth(tokens)
    )
    assert res.status_code == 422
    mock_get.assert_not_called()


@patch("app.services.scanner_service.check_tls_certificate", return_value=[])
@patch("app.core.net_safety.fetch")
def test_scanner_does_not_follow_redirect_to_internal_address(mock_get, _tls, client):
    mock_get.return_value = _mock_response(302, {"Location": "http://169.254.169.254/latest/meta-data/"})
    tokens = _user("ssrf3@example.com", client=client)
    asset_id = make_verified_asset(client, _auth(tokens))
    res = client.post("/api/v1/scanner/scans", json=scan_body("https://example.com", asset_id), headers=_auth(tokens))
    assert res.status_code == 201
    body = res.json()
    assert body["status"] == "failed"
    assert body["error_message"].startswith("Blocked")
    # Exactly one request (the public URL); the internal redirect was never fetched.
    requested = [c.args[0] for c in mock_get.call_args_list]
    assert all("169.254" not in u for u in requested)


def test_is_public_ip_classification():
    from app.core.net_safety import is_public_ip

    assert is_public_ip("93.184.215.14")
    assert is_public_ip("2606:4700:4700::1111")
    for ip in ["127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.0.1", "169.254.169.254", "100.64.0.1",
               "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1", "224.0.0.1"]:
        assert not is_public_ip(ip), ip


def test_tls_check_refuses_internal_host(monkeypatch):
    from app.core import net_safety
    from app.services import tls_check

    monkeypatch.setattr(net_safety, "_resolve", lambda host: ["127.0.0.1"])
    called = []
    monkeypatch.setattr(tls_check.socket, "create_connection", lambda *a, **k: called.append(a))
    assert tls_check.check_tls_certificate("internal.example") == []
    assert called == []


# --------------------------------------------------------------------------
# CG-02 / CG-16 / CG-17 OTP brute force
# --------------------------------------------------------------------------

def test_password_reset_code_is_burned_after_max_attempts(client, monkeypatch):
    from app.services import auth_service

    sent = {}
    monkeypatch.setattr(auth_service, "send_password_reset_email", lambda e, n, c: sent.__setitem__(e, c))
    _register(client, "victim@example.com")
    assert client.post("/api/auth/forgot-password", json={"email": "victim@example.com"}).status_code == 200
    real_code = sent["victim@example.com"]
    wrong = "000000" if real_code != "000000" else "111111"

    for _ in range(5):
        r = client.post(
            "/api/auth/reset-password",
            json={"email": "victim@example.com", "code": wrong, "new_password": "Attacker123!"},
        )
        assert r.status_code == 400

    # Even the CORRECT code no longer works: the attacker's search space is gone.
    r = client.post(
        "/api/auth/reset-password",
        json={"email": "victim@example.com", "code": real_code, "new_password": "Attacker123!"},
    )
    assert r.status_code == 400
    _login(client, "victim@example.com")  # original password still valid


def test_verification_code_is_hashed_and_attempt_limited(client, monkeypatch):
    from app.services import auth_service

    sent = {}
    original = auth_service.send_verification_email
    monkeypatch.setattr(
        auth_service, "send_verification_email", lambda e, n, c: (sent.__setitem__(e, c), original(e, n, c))
    )
    db = TestingSessionLocal()
    user = User(email="pending@example.com", hashed_password="x", full_name="P", is_verified=False)
    db.add(user)
    db.commit()
    db.close()
    client.post("/api/auth/resend-verification", json={"email": "pending@example.com"})
    code = sent["pending@example.com"]

    db = TestingSessionLocal()
    stored = db.query(User).filter(User.email == "pending@example.com").first().verification_code
    db.close()
    assert stored != code and len(stored) == 64  # SHA-256 hex, not plaintext

    wrong = "000000" if code != "000000" else "111111"
    for _ in range(5):
        client.post("/api/auth/verify-email", json={"email": "pending@example.com", "code": wrong})
    r = client.post("/api/auth/verify-email", json={"email": "pending@example.com", "code": code})
    assert r.status_code == 400


def test_verify_email_does_not_reveal_unknown_accounts(client):
    r = client.post("/api/auth/verify-email", json={"email": "nobody@example.com", "code": "123456"})
    assert r.status_code == 400
    assert "not found" not in r.json()["detail"].lower()


# --------------------------------------------------------------------------
# CG-05 / CG-18 / CG-19 sessions
# --------------------------------------------------------------------------

def test_refresh_rotates_and_detects_reuse(client):
    tokens = _user("rotate@example.com", client=client)
    first = post_with_session(client, "/api/v1/auth/refresh", tokens["refresh"], tokens["csrf_token"])
    rotated = session_from_login(first)
    assert rotated["refresh"] != tokens["refresh"] and rotated["csrf_token"] != tokens["csrf_token"]

    # Replaying the old token (stolen-token scenario) is rejected...
    replay = post_with_session(client, "/api/v1/auth/refresh", tokens["refresh"], tokens["csrf_token"])
    assert replay.status_code == 401
    # ...and kills the whole family, including the legitimately rotated token.
    after = post_with_session(client, "/api/v1/auth/refresh", rotated["refresh"], rotated["csrf_token"])
    assert after.status_code == 401


def test_logout_works_without_access_token(client):
    tokens = _user("logout@example.com", client=client)
    r = post_with_session(client, "/api/v1/auth/logout", tokens["refresh"], tokens["csrf_token"])
    assert r.status_code == 204
    assert post_with_session(client, "/api/v1/auth/refresh", tokens["refresh"], tokens["csrf_token"]).status_code == 401


def test_deactivation_revokes_refresh_tokens(client):
    admin = _user("boss@example.com", UserRole.ADMIN, client=client)
    victim = _user("leaver@example.com", client=client)
    users = client.get("/api/v1/admin/users", headers=_auth(admin)).json()
    victim_id = next(u["id"] for u in users if u["email"] == "leaver@example.com")
    r = client.patch(f"/api/v1/admin/users/{victim_id}", json={"is_active": False}, headers=_auth(admin))
    assert r.status_code == 200
    assert post_with_session(client, "/api/v1/auth/refresh", victim["refresh"], victim["csrf_token"]).status_code == 401


# --------------------------------------------------------------------------
# CG-03 cross-user exposure
# --------------------------------------------------------------------------

def test_viewer_cannot_read_or_annotate_others_incidents(client):
    analyst = _user("analyst@example.com", UserRole.ANALYST, client=client)
    created = client.post(
        "/api/v1/incidents",
        json={"title": "Secret breach", "description": "confidential", "severity": "high"},
        headers=_auth(analyst),
    ).json()
    viewer = _user("viewer@example.com", client=client)

    assert client.get("/api/v1/incidents", headers=_auth(viewer)).json() == []
    assert client.get(f"/api/v1/incidents/{created['id']}", headers=_auth(viewer)).status_code == 404
    note = client.post(f"/api/v1/incidents/{created['id']}/notes", json={"content": "x"}, headers=_auth(viewer))
    assert note.status_code == 404
    # Analyst still sees it.
    assert client.get(f"/api/v1/incidents/{created['id']}", headers=_auth(analyst)).status_code == 200


def test_viewer_sees_own_reported_incident(client):
    viewer = _user("reporter@example.com", client=client)
    created = client.post(
        "/api/v1/incidents",
        json={"title": "Phish received", "description": "suspicious email", "severity": "low"},
        headers=_auth(viewer),
    ).json()
    listed = client.get("/api/v1/incidents", headers=_auth(viewer)).json()
    assert [i["id"] for i in listed] == [created["id"]]


def test_viewer_report_exports_exclude_alerts(client):
    """Org viewers lack siem:read, so alerts never leak through report exports;
    platform-level alerts (no organization) never appear in any tenant report."""
    from app.models.organization import OrganizationMember
    from app.models.security_event import AlertSeverity, AlertType, SecurityAlert
    from app.models.siem import SiemAlert
    from app.models.user import User
    from tests.conftest import set_org_role

    analyst = _user("a2@example.com", UserRole.ANALYST, client=client)
    db = TestingSessionLocal()
    uid = db.query(User).filter(User.email == "a2@example.com").first().id
    org_id = db.query(OrganizationMember).filter(OrganizationMember.user_id == uid).first().organization_id
    db.add(SiemAlert(organization_id=org_id, rule_id="r", title="Org alert", description="target: ceo@example.com",
                     severity="critical", src_ip="1.2.3.4", dedup_key="d"))
    db.add(SecurityAlert(alert_type=AlertType.BRUTE_FORCE_LOGIN, severity=AlertSeverity.CRITICAL,
                         title="Platform alert", description="x", source_ip="5.6.7.8"))
    db.commit()
    db.close()

    analyst_csv = client.get("/api/v1/reports/csv/alerts", headers=_auth(analyst)).text
    assert "Org alert" in analyst_csv and "Platform alert" not in analyst_csv

    set_org_role("a2@example.com", "viewer")
    # viewers cannot export at all; their summary says nothing about alerts (null, not a false zero)
    assert client.get("/api/v1/reports/csv/alerts", headers=_auth(analyst)).status_code == 403
    summary = client.get("/api/v1/reports/summary", headers=_auth(analyst))
    assert summary.json()["total_alerts"] is None and summary.json()["unresolved_alerts"] is None
    assert summary.json()["recent_alerts"] == [] and "Org alert" not in summary.text

    other = _user("v2@example.com", client=client)  # owner of a different organization
    other_csv = client.get("/api/v1/reports/csv/alerts", headers=_auth(other)).text
    assert "Org alert" not in other_csv and "ceo@example.com" not in other_csv


def test_incident_assignment_requires_active_analyst(client):
    admin = _user("adm@example.com", UserRole.ADMIN, client=client)
    viewer = _user("vv@example.com", client=client)
    viewer_id = client.get("/api/v1/auth/me", headers=_auth(viewer)).json()["id"]
    inc = client.post("/api/v1/incidents", json={"title": "t", "description": "d", "severity": "low"},
                      headers=_auth(admin)).json()
    r = client.patch(f"/api/v1/incidents/{inc['id']}", json={"assigned_to": viewer_id}, headers=_auth(admin))
    assert r.status_code == 400


# --------------------------------------------------------------------------
# CG-04 / CG-12 production configuration
# --------------------------------------------------------------------------

def test_production_settings_reject_default_secret_and_debug():
    from app.core.config import Settings, validate_production_settings

    bad = Settings(ENVIRONMENT="production", SECRET_KEY="change-me-in-env-file", DEBUG=True,
                   DATABASE_URL="postgresql://u:p@h/db")
    problems = validate_production_settings(bad)
    assert any("SECRET_KEY" in p for p in problems)
    assert any("DEBUG" in p for p in problems)

    good = Settings(ENVIRONMENT="production", SECRET_KEY="x" * 48, DEBUG=False,
                    DATABASE_URL="postgresql://u:p@h/db")
    assert validate_production_settings(good) == []
    assert validate_production_settings(Settings(ENVIRONMENT="development")) == []


# --------------------------------------------------------------------------
# CG-07 / CG-09 rate limiting and client IP
# --------------------------------------------------------------------------

def test_login_rate_limited_per_ip(client):
    statuses = [
        client.post("/api/v1/auth/login", json={"email": "x@example.com", "password": "nope"}).status_code
        for _ in range(21)
    ]
    assert statuses[:20] == [401] * 20
    assert statuses[20] == 429


def test_client_ip_ignores_forwarded_header_unless_trusted(monkeypatch):
    from starlette.requests import Request

    from app.core.config import settings
    from app.core.rate_limit import get_client_ip

    scope = {"type": "http", "headers": [(b"x-forwarded-for", b"6.6.6.6, 203.0.113.9")], "client": ("10.0.0.2", 1)}
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", False)
    assert get_client_ip(Request(scope)) == "10.0.0.2"
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", True)
    # Right-most hop (added by our proxy) wins; the spoofable left-most is ignored.
    assert get_client_ip(Request(scope)) == "203.0.113.9"


# --------------------------------------------------------------------------
# CG-10 threat-intel input validation
# --------------------------------------------------------------------------

@pytest.mark.parametrize(
    "lookup_type,value",
    [
        ("ip", "../../intelligence/search?query=x"),
        ("ip", "999.1.1.1"),
        ("domain", "../users/me"),
        ("domain", "exa mple.com"),
        ("hash", "abc/../../users"),
        ("hash", "zz" * 16),
        ("url", "javascript:alert(1)"),
    ],
)
def test_threat_intel_rejects_malformed_indicators(client, monkeypatch, lookup_type, value):
    from app.core.config import settings
    from app.services import ti_providers

    # Every provider configured: a malformed value must still never reach any of them.
    for key in ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "OTX_API_KEY", "URLHAUS_AUTH_KEY"):
        monkeypatch.setattr(settings, key, "test-key")
    called = []
    monkeypatch.setattr(ti_providers, "_http_get", lambda *a, **k: called.append(a))
    monkeypatch.setattr(ti_providers, "_http_post", lambda *a, **k: called.append(a))
    tokens = _user("intel@example.com", client=client)
    r = client.post("/api/v1/threat-intel/lookup", json={"lookup_type": lookup_type, "value": value},
                    headers=_auth(tokens))
    assert r.status_code == 422
    assert called == []


def test_normalize_indicator_canonicalises():
    from app.services.threat_intel_analysis import normalize_indicator

    assert normalize_indicator("domain", "Example.COM.") == "example.com"
    assert normalize_indicator("hash", "A" * 64) == "a" * 64
    assert normalize_indicator("ip", "2001:DB8::1") == "2001:db8::1"


# --------------------------------------------------------------------------
# CG-13 / CG-14 headers, limits, body size, readiness
# --------------------------------------------------------------------------

def test_security_headers_present(client):
    r = client.get("/api/v1/health")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
    assert r.headers["Cache-Control"] == "no-store"
    assert r.headers.get("X-Request-ID")


def test_list_limit_is_bounded(client):
    tokens = _user("limit@example.com", client=client)
    assert client.get("/api/v1/phishing/history?limit=100000", headers=_auth(tokens)).status_code == 422


def test_oversized_json_body_rejected(client):
    r = client.post(
        "/api/v1/auth/login",
        content=b"{" + b" " * (1024 * 1024 + 10) + b"}",
        headers={"Content-Type": "application/json"},
    )
    assert r.status_code == 413


def test_readiness_endpoint(client):
    r = client.get("/api/v1/ready")
    assert r.status_code == 200
    assert r.json()["checks"]["database"] == "ok"


def test_cors_rejects_lookalike_vercel_origin(client):
    r = client.options(
        "/api/v1/health",
        headers={"Origin": "https://cyberguard-ai-evil.vercel.app", "Access-Control-Request-Method": "GET"},
    )
    assert r.headers.get("access-control-allow-origin") != "https://cyberguard-ai-evil.vercel.app"


@pytest.mark.parametrize("store", ["test", "in_process"])
def test_a_counter_without_an_end_repairs_itself(store):
    """If the server stops between counting and setting the expiry, nobody stays blocked for good."""
    from app.core.redis_client import _InMemoryRedis, count_hit
    from tests.conftest import FakeRedis

    client = FakeRedis() if store == "test" else _InMemoryRedis()
    client.incr("k")  # the server stopped here: no expiry
    assert client.ttl("k") == -1
    assert [count_hit(client, "k", 60, 3) for _ in range(3)] == [2, 3, 4]
    assert 0 < client.ttl("k") <= 60
    client.expire("k", 5)
    count_hit(client, "k", 60, 3)
    assert client.ttl("k") <= 5  # a running window is not extended by further tries
    assert client.ttl("other") == -2
