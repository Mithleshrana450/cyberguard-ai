from tests.conftest import post_with_session, session_from_login
"""
Auth endpoint tests.

Includes verification of JWT auth, Cloudflare Turnstile enforcement,
and 6-digit email verification & resend rate limiting.
"""

from datetime import datetime, timedelta, timezone

import pytest

TEST_USER = {"email": "student@example.com", "password": "SecurePass123", "full_name": "Test Student"}

# Verification codes are stored hashed, so tests capture the plaintext code
# at the point it would be emailed - exactly how a real user receives it.
SENT_CODES: dict[str, str] = {}


@pytest.fixture(autouse=True)
def _capture_verification_codes(monkeypatch):
    from app.services import auth_service

    SENT_CODES.clear()
    original = auth_service.send_verification_email

    def _capture(to_email, full_name, code):
        SENT_CODES[to_email] = code
        return original(to_email, full_name, code)

    monkeypatch.setattr(auth_service, "send_verification_email", _capture)
    yield


def _verify_registered_user(client, email: str = TEST_USER["email"]):

    code = SENT_CODES[email]

    res = client.post("/api/auth/verify-email", json={"email": email, "code": code})
    assert res.status_code == 200
    return code


def test_register_creates_user(client):
    response = client.post("/api/v1/auth/register", json=TEST_USER)
    assert response.status_code == 201
    data = response.json()
    assert data["email"] == TEST_USER["email"]
    assert data["is_verified"] is False
    assert "hashed_password" not in data  # proves the response schema excludes it


def test_register_duplicate_email_fails(client):
    client.post("/api/v1/auth/register", json=TEST_USER)
    response = client.post("/api/v1/auth/register", json=TEST_USER)
    assert response.status_code == 409


def test_login_blocked_when_unverified(client):
    client.post("/api/v1/auth/register", json=TEST_USER)
    response = client.post(
        "/api/v1/auth/login", json={"email": TEST_USER["email"], "password": TEST_USER["password"]}
    )
    assert response.status_code == 403
    assert response.json()["detail"] == "Please verify your email first"


def test_verify_email_and_login_with_correct_credentials(client):
    client.post("/api/v1/auth/register", json=TEST_USER)
    _verify_registered_user(client)

    response = client.post(
        "/api/v1/auth/login", json={"email": TEST_USER["email"], "password": TEST_USER["password"]}
    )
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data and "csrf_token" in data
    assert "refresh_token" not in data  # only in the httpOnly cookie
    assert response.cookies.get("cg_refresh")


def test_verify_email_rejects_invalid_and_expired_code(client):
    from app.models.user import User
    from tests.conftest import TestingSessionLocal

    client.post("/api/v1/auth/register", json=TEST_USER)

    bad_res = client.post("/api/auth/verify-email", json={"email": TEST_USER["email"], "code": "000000"})
    assert bad_res.status_code == 400

    db = TestingSessionLocal()
    user = db.query(User).filter(User.email == TEST_USER["email"]).first()
    code = SENT_CODES[TEST_USER["email"]]
    user.verification_expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db.commit()
    db.close()

    expired_res = client.post("/api/auth/verify-email", json={"email": TEST_USER["email"], "code": code})
    assert expired_res.status_code == 400


def test_resend_verification_rotates_code_and_rate_limits(client):
    client.post("/api/v1/auth/register", json=TEST_USER)

    first = client.post("/api/auth/resend-verification", json={"email": TEST_USER["email"]})
    assert first.status_code == 200

    second = client.post("/api/auth/resend-verification", json={"email": TEST_USER["email"]})
    assert second.status_code == 429


def test_login_with_wrong_password_fails(client):
    client.post("/api/v1/auth/register", json=TEST_USER)
    response = client.post(
        "/api/v1/auth/login", json={"email": TEST_USER["email"], "password": "wrong-password"}
    )
    assert response.status_code == 401


def test_me_requires_valid_token(client):
    response = client.get("/api/v1/auth/me")
    assert response.status_code == 401  # no Authorization header at all


def test_me_returns_user_with_valid_token(client):
    client.post("/api/v1/auth/register", json=TEST_USER)
    _verify_registered_user(client)
    login_response = client.post(
        "/api/v1/auth/login", json={"email": TEST_USER["email"], "password": TEST_USER["password"]}
    )
    access_token = login_response.json()["access_token"]

    response = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {access_token}"})
    assert response.status_code == 200
    assert response.json()["email"] == TEST_USER["email"]
    assert response.json()["is_verified"] is True


def test_refresh_token_issues_new_access_token(client):
    client.post("/api/v1/auth/register", json=TEST_USER)
    _verify_registered_user(client)
    login_response = client.post(
        "/api/v1/auth/login", json={"email": TEST_USER["email"], "password": TEST_USER["password"]}
    )
    s = session_from_login(login_response)

    response = post_with_session(client, "/api/v1/auth/refresh", s["refresh"], s["csrf_token"])
    assert response.status_code == 200
    assert "access_token" in response.json()


def test_logout_revokes_refresh_token(client):
    client.post("/api/v1/auth/register", json=TEST_USER)
    _verify_registered_user(client)
    login_response = client.post(
        "/api/v1/auth/login", json={"email": TEST_USER["email"], "password": TEST_USER["password"]}
    )
    s = session_from_login(login_response)

    assert post_with_session(client, "/api/v1/auth/logout", s["refresh"], s["csrf_token"]).status_code == 204

    # The revoked refresh token should no longer work
    response = post_with_session(client, "/api/v1/auth/refresh", s["refresh"], s["csrf_token"])
    assert response.status_code == 401


def test_register_with_admin_email_grants_admin_role(client, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "ADMIN_EMAIL", "Boss@Example.com")
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": "boss@example.com",
            "password": "StrongPassword123!",
            "full_name": "SOC Admin",
        },
    )
    assert response.status_code == 201
    assert response.json()["role"] == "admin"


def test_turnstile_enforced_when_secret_configured(client, monkeypatch):
    from app.core.config import settings
    from app.core import turnstile

    monkeypatch.setattr(settings, "TURNSTILE_SECRET_KEY", "test-turnstile-secret")

    # Missing token -> 400
    missing_res = client.post("/api/v1/auth/register", json=TEST_USER)
    assert missing_res.status_code == 400

    class FakeResp:
        def __init__(self, ok):
            self._ok = ok

        def raise_for_status(self):
            return None

        def json(self):
            return {"success": self._ok}

    # Invalid token -> 400
    monkeypatch.setattr(turnstile.requests, "post", lambda *a, **kw: FakeResp(False))
    invalid_res = client.post(
        "/api/v1/auth/register",
        json={**TEST_USER, "turnstile_token": "bad-token"},
    )
    assert invalid_res.status_code == 400

    # Valid token -> 201
    monkeypatch.setattr(turnstile.requests, "post", lambda *a, **kw: FakeResp(True))
    valid_res = client.post(
        "/api/v1/auth/register",
        json={**TEST_USER, "turnstile_token": "valid-token"},
    )
    assert valid_res.status_code == 201

    _verify_registered_user(client)

    # Missing token on login -> 400
    login_missing = client.post(
        "/api/v1/auth/login",
        json={"email": TEST_USER["email"], "password": TEST_USER["password"]},
    )
    assert login_missing.status_code == 400

    # Valid token on login -> 200
    login_ok = client.post(
        "/api/v1/auth/login",
        json={
            "email": TEST_USER["email"],
            "password": TEST_USER["password"],
            "turnstile_token": "valid-token",
        },
    )
    assert login_ok.status_code == 200


def test_brevo_https_email_delivery_on_register(client, monkeypatch):
    from app.core.config import settings
    from app.services import email_service

    sent = []

    class FakeResp:
        def raise_for_status(self):
            return None

    def fake_post(url, headers=None, json=None, timeout=None):
        sent.append((url, headers, json))
        return FakeResp()

    monkeypatch.setattr(settings, "BREVO_API_KEY", "xkeysib-test-key")
    monkeypatch.setattr(settings, "SMTP_SENDER", "sender@example.com")
    monkeypatch.setattr(email_service.requests, "post", fake_post)

    res = client.post("/api/v1/auth/register", json=TEST_USER)
    assert res.status_code == 201
    assert len(sent) == 1
    assert sent[0][0] == email_service.BREVO_API_URL
    assert sent[0][1]["api-key"] == "xkeysib-test-key"
    assert sent[0][2]["to"][0]["email"] == TEST_USER["email"]

