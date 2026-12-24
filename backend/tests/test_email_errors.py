"""Email failures are described truthfully, and a failed sign-up leaves nothing behind."""

import smtplib

import pytest
import requests

from app.core.config import settings
from app.models.organization import Organization
from app.models.user import User
from app.services import email_service
from tests.conftest import TestingSessionLocal
from tests.test_network_monitoring import API, _signup

FORM = {"email": "new@example.com", "password": "StrongPass123", "full_name": "New"}


def _answer(monkeypatch, result):
    """The email provider answers with this HTTP status, or the request raises this error."""
    monkeypatch.setattr(settings, "BREVO_API_KEY", "secret-key")
    monkeypatch.setattr(settings, "SMTP_SENDER", "from@example.com")

    def post(*args, **kwargs):
        if isinstance(result, Exception):
            raise result
        r = requests.Response()
        r.status_code = result
        r._content = b'{"code":"unauthorized",\n"message":"IP not allowed"}'
        return r

    monkeypatch.setattr(email_service.requests, "post", post)


@pytest.mark.parametrize("result", [requests.ReadTimeout(), requests.ConnectionError(), 500, 503, 429])
def test_signup_during_an_outage_can_be_repeated(client, monkeypatch, result):
    _answer(monkeypatch, result)
    r = client.post(f"{API}/auth/register", json=FORM)
    assert r.status_code == 503
    assert "account was not created" in r.json()["detail"] and "try again in a few minutes" in r.json()["detail"]
    db = TestingSessionLocal()
    assert db.query(User).count() == db.query(Organization).count() == 0
    db.close()
    _answer(monkeypatch, 201)
    assert client.post(f"{API}/auth/register", json=FORM).status_code == 201


@pytest.mark.parametrize("status", [400, 401, 403])
def test_a_refused_email_does_not_ask_to_wait(client, monkeypatch, caplog, status):
    _answer(monkeypatch, status)
    r = client.post(f"{API}/auth/register", json=FORM)
    assert r.status_code == 502 and "try again" not in r.json()["detail"]
    assert "not created" in r.json()["detail"] and "IP not allowed" not in r.json()["detail"]
    line = next(m for m in caplog.messages if "delivery failed" in m)
    assert f"HTTP {status}" in line and "IP not allowed" in line and "\n" not in line
    assert "secret-key" not in caplog.text and FORM["email"] not in line


def test_test_email_and_forgot_password(client, monkeypatch):
    h = _signup(client, "known@example.com")
    _answer(monkeypatch, requests.ReadTimeout())
    r = client.post(f"{API}/notifications/test-email", headers=h)
    assert r.status_code == 503 and "not answering" in r.json()["detail"]
    # The answer must not show whether the account exists.
    known, unknown = (client.post(f"{API}/auth/forgot-password", json={"email": e})
                      for e in ("known@example.com", "nobody@example.com"))
    assert known.status_code == unknown.status_code == 200 and known.json() == unknown.json()


@pytest.mark.parametrize("exc, temporary", [
    (smtplib.SMTPAuthenticationError(535, b"bad"), False), (smtplib.SMTPRecipientsRefused({}), False),
    (smtplib.SMTPDataError(451, b"later"), True), (smtplib.SMTPServerDisconnected(), True), (TimeoutError(), True),
])
def test_smtp_errors(exc, temporary):
    assert email_service._delivery_error("SMTP", exc).temporary is temporary
