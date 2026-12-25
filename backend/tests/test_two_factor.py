"""Two-factor sign-in: set-up, the second step, backup codes, turning it off and the administrator's reset."""

import time

import pytest

from app.models.admin import AuditLog
from app.models.security_event import LoginEvent
from app.models.two_factor import BackupCode, TwoFactor
from app.models.user import User, UserRole
from app.services import email_service, two_factor
from tests.conftest import TestingSessionLocal, post_with_session, session_from_login

API = "/api/v1"
PASSWORD = "Str0ng!Passw0rd"
EMAIL = "tara@example.com"


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    """A clock the tests move themselves, so every code is predictable."""
    now = [float(int(time.time()) // 30 * 30)]
    monkeypatch.setattr(two_factor.time, "time", lambda: now[0])
    return now


def _login(client, email=EMAIL, password=PASSWORD):
    client.cookies.clear()
    return client.post(f"{API}/auth/login", json={"email": email, "password": password})


def _signup(client, email=EMAIL):
    r = client.post(f"{API}/auth/register", json={"email": email, "password": PASSWORD, "full_name": "Tester"})
    assert r.status_code in (200, 201), r.text
    return {"Authorization": f"Bearer {_login(client, email).json()['access_token']}"}


def _code(secret, clock, offset=0):
    return two_factor.code_at(secret, int(clock[0]) // 30 + offset)


def _turn_on(client, h, clock):
    r = client.post(f"{API}/auth/two-factor/setup", json={"password": PASSWORD}, headers=h)
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    r = client.post(f"{API}/auth/two-factor/enable", json={"code": _code(secret, clock)}, headers=h)
    assert r.status_code == 200, r.text
    clock[0] += 60
    return secret, r.json()["backup_codes"]


def _second(client, ticket, code):
    client.cookies.clear()
    return client.post(f"{API}/auth/login/two-factor", json={"ticket": ticket, "code": code})


def test_codes_match_the_published_standard():
    # RFC 6238, appendix B (SHA-1), last six digits.
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    for at, code in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (20000000000, "353130")):
        assert two_factor.code_at(secret, at // 30) == code


def test_set_up_and_sign_in(client, clock):
    h = _signup(client)
    assert client.get(f"{API}/auth/two-factor", headers=h).json()["enabled"] is False
    r = client.post(f"{API}/auth/two-factor/setup", json={"password": "wrong"}, headers=h)
    assert r.status_code == 400
    setup = client.post(f"{API}/auth/two-factor/setup", json={"password": PASSWORD}, headers=h).json()
    assert setup["uri"].startswith("otpauth://totp/") and len(setup["qr"]) == len(setup["qr"][0])
    db = TestingSessionLocal()
    assert setup["secret"] not in db.query(TwoFactor).one().secret_encrypted
    db.close()
    # An unconfirmed set-up changes nothing at sign-in.
    assert "access_token" in _login(client).json()
    assert client.post(f"{API}/auth/two-factor/enable", json={"code": "000000"}, headers=h).status_code == 400
    r = client.post(f"{API}/auth/two-factor/enable", json={"code": _code(setup["secret"], clock)}, headers=h)
    assert r.status_code == 200 and len(set(r.json()["backup_codes"])) == 10
    clock[0] += 60

    r = _login(client)
    assert r.status_code == 200 and set(r.json()) == {"two_factor_required", "ticket"}
    assert "set-cookie" not in r.headers
    ticket = r.json()["ticket"]
    assert client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {ticket}"}).status_code == 401
    r = _second(client, ticket, _code(setup["secret"], clock))
    assert r.status_code == 200 and "cg_refresh" in r.headers["set-cookie"]
    me = client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {r.json()['access_token']}"})
    assert me.json()["email"] == EMAIL


def test_a_code_works_once_and_old_codes_do_not(client, clock):
    secret, _ = _turn_on(client, _signup(client), clock)
    ticket = _login(client).json()["ticket"]
    assert _second(client, ticket, _code(secret, clock, -2)).status_code == 400
    assert _second(client, ticket, _code(secret, clock, 2)).status_code == 400
    code = _code(secret, clock)
    assert _second(client, ticket, code).status_code == 200
    assert _second(client, ticket, code).status_code == 400
    assert _second(client, ticket, _code(secret, clock, -1)).status_code == 400
    assert _second(client, ticket, _code(secret, clock, 1)).status_code == 200


def test_wrong_codes_are_limited_across_tickets(client, clock):
    secret, backup = _turn_on(client, _signup(client), clock)
    for _ in range(5):
        assert _second(client, _login(client).json()["ticket"], "ZZZZZ-ZZZZZ").status_code == 400
    ticket = _login(client).json()["ticket"]
    assert _second(client, ticket, _code(secret, clock)).status_code == 429
    assert _second(client, ticket, backup[0]).status_code == 429


def test_failed_second_steps_are_recorded_and_success_only_at_the_end(client, clock):
    secret, _ = _turn_on(client, _signup(client), clock)
    db = TestingSessionLocal()
    count = lambda ok: db.query(LoginEvent).filter(LoginEvent.success.is_(ok)).count()  # noqa: E731
    good, bad = count(True), count(False)
    ticket = _login(client).json()["ticket"]
    assert (count(True), count(False)) == (good, bad)
    _second(client, ticket, "ZZZZZ-ZZZZZ")
    assert (count(True), count(False)) == (good, bad + 1)
    _second(client, ticket, _code(secret, clock))
    assert (count(True), count(False)) == (good + 1, bad + 1)
    db.close()


def test_backup_codes_work_once_in_any_spelling(client, clock):
    h = _signup(client)
    _, backup = _turn_on(client, h, clock)
    ticket = _login(client).json()["ticket"]
    assert _second(client, ticket, f" {backup[0].lower().replace('-', ' ')} ").status_code == 200
    assert _second(client, ticket, backup[0]).status_code == 400
    assert client.get(f"{API}/auth/two-factor", headers=h).json()["backup_codes_left"] == 9
    db = TestingSessionLocal()
    assert not {c.code_hash for c in db.query(BackupCode)} & set(backup)
    db.close()


def test_a_backup_code_is_only_valid_for_its_owner(client, clock):
    _, theirs = _turn_on(client, _signup(client, "other@example.com"), clock)
    _turn_on(client, _signup(client), clock)
    assert _second(client, _login(client).json()["ticket"], theirs[0]).status_code == 400


def test_tickets_expire_and_end_with_a_new_password(client, clock, monkeypatch):
    from app.core.security import hash_password

    secret, _ = _turn_on(client, _signup(client), clock)
    ticket = _login(client).json()["ticket"]
    access = _signup(client, "x@example.com")["Authorization"].split()[1]
    for bad in ("nonsense", access):
        assert _second(client, bad, _code(secret, clock)).status_code == 401
    db = TestingSessionLocal()
    user = db.query(User).filter(User.email == EMAIL).one()
    user.hashed_password = hash_password("An0ther!Passw0rd")
    db.commit()
    assert _second(client, ticket, _code(secret, clock)).status_code == 401
    # A new password does not skip the second step.
    assert "ticket" in _login(client, password="An0ther!Passw0rd").json()
    monkeypatch.setattr(two_factor, "TICKET_MINUTES", -1)
    assert _second(client, two_factor.issue_ticket(user), _code(secret, clock)).status_code == 401
    db.close()


def test_turning_on_signs_out_other_devices_only(client, clock):
    _signup(client)
    other, mine = session_from_login(_login(client)), session_from_login(_login(client))
    h = {"Authorization": f"Bearer {mine['access_token']}"}
    secret = client.post(f"{API}/auth/two-factor/setup", json={"password": PASSWORD}, headers=h).json()["secret"]
    client.cookies.set("cg_refresh", mine["refresh"])
    assert client.post(f"{API}/auth/two-factor/enable", json={"code": _code(secret, clock)}, headers=h).status_code == 200
    assert post_with_session(client, f"{API}/auth/refresh", mine["refresh"], mine["csrf_token"]).status_code == 200
    assert post_with_session(client, f"{API}/auth/refresh", other["refresh"], other["csrf_token"]).status_code == 401


def test_turning_off_and_new_codes_need_password_and_code(client, clock):
    h = _signup(client)
    secret, old = _turn_on(client, h, clock)
    assert client.post(f"{API}/auth/two-factor/setup", json={"password": PASSWORD}, headers=h).status_code == 409
    for path in ("backup-codes", "disable"):
        url = f"{API}/auth/two-factor/{path}"
        assert client.post(url, json={"password": "wrong", "code": _code(secret, clock)}, headers=h).status_code == 400
        assert client.post(url, json={"password": PASSWORD, "code": "ZZZZZZZZZZ"}, headers=h).status_code == 400
        assert client.post(url, json={"password": PASSWORD, "code": _code(secret, clock)}).status_code == 401
    r = client.post(f"{API}/auth/two-factor/backup-codes", json={"password": PASSWORD, "code": _code(secret, clock)}, headers=h)
    assert r.status_code == 200
    new = r.json()["backup_codes"]
    assert client.post(f"{API}/auth/two-factor/disable", json={"password": PASSWORD, "code": old[0]}, headers=h).status_code == 400
    assert client.post(f"{API}/auth/two-factor/disable", json={"password": PASSWORD, "code": new[0]}, headers=h).status_code == 204
    assert "access_token" in _login(client).json()
    db = TestingSessionLocal()
    assert db.query(TwoFactor).count() == db.query(BackupCode).count() == 0
    actions = {a.action for a in db.query(AuditLog)}
    assert {"two_factor.enabled", "two_factor.new_codes", "two_factor.disabled"} <= actions
    db.close()


def test_password_guesses_in_settings_are_limited(client, clock):
    h = _signup(client)
    for _ in range(5):
        assert client.post(f"{API}/auth/two-factor/setup", json={"password": "wrong"}, headers=h).status_code == 400
    assert client.post(f"{API}/auth/two-factor/setup", json={"password": PASSWORD}, headers=h).status_code == 429


def test_only_a_platform_admin_can_reset_someone_else(client, clock):
    h, admin = _signup(client), _signup(client, "root@example.com")
    _turn_on(client, h, clock)
    db = TestingSessionLocal()
    ids = {u.email: str(u.id) for u in db.query(User)}
    url = f"{API}/admin/users/{ids[EMAIL]}/two-factor/reset"
    assert client.post(url, headers=admin).status_code == 403
    db.query(User).filter(User.email == "root@example.com").update({"role": UserRole.ADMIN})
    db.commit()
    db.close()
    users = {u["email"]: u["two_factor"] for u in client.get(f"{API}/admin/users", headers=admin).json()}
    assert users == {EMAIL: True, "root@example.com": False}
    assert client.post(f"{API}/admin/users/{ids['root@example.com']}/two-factor/reset", headers=admin).status_code == 400
    assert client.post(url, headers=admin).status_code == 204
    assert client.post(url, headers=admin).status_code == 409
    assert "access_token" in _login(client).json()


def test_changed_server_key_leaves_backup_codes_working(client, clock, monkeypatch):
    from app.core.config import settings

    secret, backup = _turn_on(client, _signup(client), clock)
    monkeypatch.setattr(settings, "SECRET_KEY", "another-key-0123456789abcdef0123456789")
    ticket = _login(client).json()["ticket"]
    assert _second(client, ticket, _code(secret, clock)).status_code == 400
    assert _second(client, ticket, backup[0]).status_code == 200


def test_people_are_told_by_email_and_a_failure_changes_nothing(client, clock, monkeypatch):
    sent = []
    monkeypatch.setattr(email_service, "is_email_configured", lambda: True)

    def send(to, subject, plain, html):
        sent.append((to, plain))
        raise RuntimeError("provider down")

    h = _signup_without_email(client, monkeypatch)
    monkeypatch.setattr(email_service, "_send", send)
    secret, backup = _turn_on(client, h, clock)
    assert sent[0][0] == EMAIL and "turned on" in sent[0][1]
    assert not any(value in sent[0][1] for value in [secret, *backup])
    assert client.get(f"{API}/auth/two-factor", headers=h).json()["enabled"] is True


def _signup_without_email(client, monkeypatch):
    monkeypatch.setattr(email_service, "_send", lambda *a: None)
    return _signup(client)
