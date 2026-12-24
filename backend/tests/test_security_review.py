"""Security review of 24 December 2026: checked connections, body limits, accounts and tokens."""

import http.server
import threading

import pytest

from app.core import net_safety
from app.core.config import settings
from app.core.middleware import DEFAULT_MAX_BODY_BYTES
from app.core.security import create_access_token, decode_token
from app.models.user import User
from app.services import auth_service
from tests.conftest import TestingSessionLocal
from tests.test_network_monitoring import API, _signup


@pytest.fixture
def local_site():
    """A server on this computer that counts its visitors."""
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers["Host"])
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"internal")

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_port, seen
    server.shutdown()
    server.server_close()


def test_dns_that_changes_after_the_check_does_not_reach_an_internal_host(monkeypatch, local_site):
    port, seen = local_site
    monkeypatch.setattr(net_safety, "ALLOWED_PORTS", {port})
    answers = [["93.184.215.14"], ["127.0.0.1"]]  # public when checked, internal when connecting
    monkeypatch.setattr(net_safety, "_resolve", lambda host: answers.pop(0))
    with pytest.raises(net_safety.UnsafeDestinationError):
        net_safety.safe_get(f"http://rebind.example:{port}/")
    assert answers == [] and seen == []


def test_the_connection_uses_the_checked_address_and_the_real_host_name(monkeypatch, local_site):
    port, seen = local_site
    monkeypatch.setattr(net_safety, "assert_public_host", lambda host: ["127.0.0.1"])
    response = net_safety.fetch(f"http://shop.example:{port}/", timeout=5, headers={})
    assert response.text == "internal" and seen == [f"shop.example:{port}"]


def test_tls_still_uses_the_host_name(monkeypatch, local_site):
    port, _ = local_site
    monkeypatch.setattr(net_safety, "assert_public_host", lambda host: ["127.0.0.1"])
    connection = net_safety._CheckedHTTPS("shop.example", port)
    sock = connection._new_conn()
    assert sock.getpeername()[0] == "127.0.0.1" and connection.host == "shop.example"
    sock.close()


def test_ipv4_is_tried_before_ipv6(monkeypatch):
    monkeypatch.undo()
    infos = [(0, 0, 0, "", (ip, 0)) for ip in ("2606:4700::1", "93.184.215.14")]
    monkeypatch.setattr(net_safety.socket, "getaddrinfo", lambda *a, **k: infos)
    assert net_safety._resolve("both.example")[0] == "93.184.215.14"


def test_a_body_without_a_declared_size_is_limited(client):
    sent = []

    def chunks():
        for _ in range(DEFAULT_MAX_BODY_BYTES // 65536 + 20):
            sent.append(1)
            yield b"x" * 65536

    r = client.post(f"{API}/auth/login", content=chunks(), headers={"Content-Type": "application/json"})
    assert r.status_code == 413 and r.headers["x-content-type-options"] == "nosniff"
    ok = client.post(f"{API}/auth/login", content=iter([b'{"email":"a@example.com",', b'"password":"x"}']),
                     headers={"Content-Type": "application/json"})
    assert ok.status_code == 401
    assert client.post(f"{API}/auth/login", content=b"{}", headers={"Content-Length": "-5"}).status_code == 400


def test_capitals_do_not_make_a_second_account(client):
    _signup(client, "person@example.com")
    form = {"email": "Person@Example.com", "password": "StrongPass123", "full_name": "Copy"}
    assert client.post(f"{API}/auth/register", json=form).status_code == 409
    db = TestingSessionLocal()
    first = db.query(User).one()
    # An account from before this rule that differs only in capitals: the exact spelling wins.
    db.add(User(email="PERSON@example.com", hashed_password="x", full_name="Old", is_verified=True))
    db.commit()
    assert auth_service.find_user(db, "person@example.com").id == first.id
    assert auth_service.find_user(db, "PERSON@example.com").full_name == "Old"
    assert auth_service.find_user(db, " pErson@example.com ").id == first.id
    db.close()


def test_unknown_accounts_take_the_same_work_and_give_the_same_answers(client, monkeypatch):
    _signup(client, "known@example.com")
    checked = []
    real = auth_service.verify_password
    monkeypatch.setattr(auth_service, "verify_password", lambda p, h: (checked.append(h), real(p, h))[1])
    for email in ("known@example.com", "nobody@example.com"):
        r = client.post(f"{API}/auth/login", json={"email": email, "password": "wrong-password"})
        assert r.status_code == 401
    assert len(checked) == 2 and all(h.startswith("$2") for h in checked)
    answers = [client.post(f"{API}/auth/resend-verification", json={"email": e})
               for e in ("known@example.com", "nobody@example.com")]
    assert [a.status_code for a in answers] == [200, 200] and answers[0].json() == answers[1].json()


def test_reset_email_is_sent_after_the_answer(client, monkeypatch):
    _signup(client, "known@example.com")
    sent = []
    monkeypatch.setattr(auth_service, "send_password_reset_email", lambda *a: sent.append(a))
    db = TestingSessionLocal()
    send = auth_service.request_password_reset(db, "KNOWN@example.com")
    assert sent == []
    send()
    assert sent[0][0] == "known@example.com" and auth_service.request_password_reset(db, "no@example.com") is None
    db.close()


def test_forged_tokens_are_refused():
    import jwt

    good = create_access_token("someone", "admin")
    assert decode_token(good)["sub"] == "someone"
    claims = jwt.decode(good, settings.SECRET_KEY, algorithms=["HS256"])
    forged = [jwt.encode(claims, "", algorithm="none"), jwt.encode(claims, "another-secret-of-enough-length-123", "HS256"),
              jwt.encode({**claims, "exp": 1}, settings.SECRET_KEY, "HS256"), good[:-3], "", "a.b.c"]
    assert [decode_token(t) for t in forged] == [None] * len(forged)
