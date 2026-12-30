"""Repairs from the audit of 30 December 2026. Each test failed before its repair."""

import gzip
import ssl
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import requests
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from app.core import net_safety
from app.core.config import settings
from app.models.admin import AuditLog
from app.models.job import Job, JobKind, JobStatus, ScanSchedule
from app.models.organization import OrganizationMember
from app.models.scan import FindingSeverity, Scan
from app.models.user import User, UserRole
from app.services import auth_service, job_runner, scan_analysis, scanner_service, tls_check
from tests.conftest import TEST_DATABASE_URL, FakeResponse, TestingSessionLocal, make_verified_asset, scan_body

GOOD = {"Strict-Transport-Security": "max-age=31536000", "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=()", "Content-Type": "text/html"}
BARE = {"Content-Type": "text/html"}
API = "/api/v1"


@pytest.fixture
def db():
    session = TestingSessionLocal()
    yield session
    session.close()


def _signup(client, email):
    form = {"email": email, "password": "Sup3rSecret!pw", "full_name": "T"}
    assert client.post(f"{API}/auth/register", json=form).status_code == 201
    r = client.post(f"{API}/auth/login", json=form)
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _org_id(db, email):
    return db.query(OrganizationMember.organization_id).join(User, User.id == OrganizationMember.user_id).filter(
        User.email == email).scalar()


@pytest.fixture
def site(client, monkeypatch):
    """A verified example.com whose answers are set per host in `pages`."""
    class Site:
        pages, tls_calls = {}, []

        def scan(self, url, how="jobs"):
            r = client.post(f"{API}/scanner/{how}", json=scan_body(url, self.asset), headers=self.h)
            assert r.status_code in (201, 202), r.text
            return r.json()

        def vulns(self):
            items = client.get(f"{API}/vulnerabilities?limit=200", headers=self.h).json()["items"]
            return {(v["location"], v["check_id"]): v["status"] for v in items}

    def fetch(url, **kw):
        status, headers = Site.pages.get(url.split("/robots.txt")[0].rstrip("/"), (200, GOOD))
        return FakeResponse(404 if url.endswith("robots.txt") and status == 200 else status, headers, "<html>", url)

    def tls(host, port=443, status=None, **kw):
        Site.tls_calls.append((host, port))
        status.update(tls=True, tlsconfig=True)
        return []

    Site.pages, Site.tls_calls = {}, []
    monkeypatch.setattr(net_safety, "fetch", fetch)
    monkeypatch.setattr(scanner_service, "check_tls_certificate", tls)
    s = Site()
    s.h = _signup(client, "owner@stage0.example.org")
    s.asset = make_verified_asset(client, s.h)
    return s


# --- N-01, N-02: size and time of answers -------------------------------------------------------------------

_BOMB = gzip.compress(b"x" * 50_000_000, 1)  # made here, so that it is not part of the measured memory


class _Handler(BaseHTTPRequestHandler):
    sent = 0

    def log_message(self, *args):
        pass

    def do_GET(self):
        kind = self.path.strip("/")
        try:
            if kind.startswith("slow-redirect"):
                time.sleep(0.6)
                self.send_response(302)
                self.send_header("Location", "/slow-redirect")
                return self.end_headers()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            if kind in ("bomb", "gzip"):
                self.send_header("Content-Encoding", "gzip")
            if kind == "brotli":
                self.send_header("Content-Encoding", "br")
            if kind == "slow-headers":
                for _ in range(40):
                    self.wfile.write(b"X-A: b\r\n") if not self._headers_buffer else self.flush_headers()
                    time.sleep(0.2)
            self.end_headers()
            if kind == "bomb":
                self.wfile.write(_BOMB)
            elif kind == "gzip":
                self.wfile.write(gzip.compress("Grüße".encode()))
            elif kind == "slow":
                for _ in range(40):
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    time.sleep(0.2)
            elif kind == "big":
                for _ in range(48):
                    self.wfile.write(b"x" * 1048576)
                    _Handler.sent += 1048576
            else:
                self.wfile.write(b"hello")
        except OSError:
            pass


@pytest.fixture
def server(monkeypatch):
    s = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    monkeypatch.setattr(net_safety, "ALLOWED_PORTS", {s.server_port})
    monkeypatch.setattr(net_safety, "assert_public_host", lambda h: ["127.0.0.1"])
    yield f"http://127.0.0.1:{s.server_port}"
    s.shutdown()
    s.server_close()


def test_a_large_body_is_not_downloaded(server):
    _Handler.sent = 0
    response, _ = net_safety.safe_get(server + "/big")
    assert net_safety.read_text_capped(response, max_bytes=4096) == "x" * 4096
    time.sleep(0.3)
    assert _Handler.sent < 16 * 1048576  # what fits in the buffers of both systems


def test_a_compressed_bomb_is_not_unpacked(server):
    import tracemalloc

    response, _ = net_safety.safe_get(server + "/bomb")
    tracemalloc.start()
    assert len(net_safety.read_text_capped(response, max_bytes=4096)) == 4096
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 2_000_000


def test_normal_and_unreadable_bodies(server):
    assert net_safety.read_text_capped(net_safety.safe_get(server + "/")[0]) == "hello"
    assert net_safety.read_text_capped(net_safety.safe_get(server + "/gzip")[0]) == "Grüße"
    with pytest.raises(requests.RequestException):
        net_safety.read_text_capped(net_safety.safe_get(server + "/brotli")[0])


@pytest.mark.parametrize("path", ["slow", "slow-redirect", "slow-headers"])
def test_total_time_is_limited(server, path):
    started = time.monotonic()
    with pytest.raises(requests.Timeout):
        net_safety.read_text_capped(net_safety.safe_get(f"{server}/{path}", timeout=5, total=1.5)[0])
    assert time.monotonic() - started < 3


# --- N-03, N-11: vulnerabilities per host -------------------------------------------------------------------

def test_a_clean_scan_of_one_host_does_not_clear_another(site):
    site.pages["https://a.example.com"] = (200, BARE)
    site.scan("https://a.example.com")
    site.scan("https://b.example.com")
    key = ("a.example.com", "headers.missing.content-security-policy")
    assert site.vulns()[key] == "open"
    site.pages["https://b.example.com:8443"] = (200, BARE)
    site.scan("https://b.example.com:8443")
    assert site.vulns()[("b.example.com:8443", key[1])] == "open" and site.vulns()[key] == "open"
    site.pages.clear()
    site.scan("https://a.example.com:443")  # the usual port is the same place
    assert site.vulns()[key] == "verified" and site.vulns()[("b.example.com:8443", key[1])] == "open"


def test_only_the_http_address_can_show_that_http_is_fixed(site):
    site.pages["http://example.com"] = (200, GOOD)
    site.scan("http://example.com")
    key = ("http://example.com", "https.not_https")
    site.scan("https://example.com")
    assert site.vulns()[key] == "open"
    site.pages["http://example.com"] = (301, {"Location": "https://example.com/"})
    site.scan("http://example.com")
    assert site.vulns()[key] == "verified"


def test_the_older_scan_route_records_vulnerabilities(site):
    site.pages["https://example.com"] = (200, BARE)
    assert site.scan("https://example.com", "scans")["findings"]
    assert ("example.com", "headers.missing.content-security-policy") in site.vulns()


def test_migration_gives_existing_rows_their_host_and_reopens_false_fixes(tmp_path):
    url = f"sqlite:///{(tmp_path / 'm.db').as_posix()}"
    root = Path(__file__).resolve().parents[1]

    def alembic(*args):
        import os
        subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root, check=True, capture_output=True,
                       env={**os.environ, "DATABASE_URL": url})

    alembic("upgrade", "z2a7c4e1f8b6")
    org, asset, user, scan_a, scan_b = (uuid.uuid4().hex for _ in range(5))
    now = "2026-12-01 00:00:00"
    engine = create_engine(url)

    def insert(table, **values):  # fills required columns this test does not care about
        for c in connection.execute(text(f"PRAGMA table_info({table})")).mappings():
            if c["notnull"] and c["dflt_value"] is None:
                values.setdefault(c["name"], now if "DATE" in c["type"] else 0 if "INT" in c["type"] else "x")
        connection.execute(text(f"INSERT INTO {table} ({','.join(values)}) VALUES (:{',:'.join(values)})"), values)

    ids = {}
    with engine.begin() as connection:
        insert("assets", id=asset, organization_id=org, hostname="example.com", criticality=3)
        for sid, host in ((scan_a, "a"), (scan_b, "b")):
            insert("scans", id=sid, organization_id=org, user_id=user, target_url=f"https://{host}.example.com/x")
        for check, status, last_seen, verified_by in (
                ("headers.missing.x", "verified", scan_a, scan_b), ("headers.missing.y", "verified", scan_a, scan_a),
                ("headers.missing.z", "open", None, None), ("dns.spf_missing", "verified", scan_a, scan_b)):
            ids[check] = uuid.uuid4().hex
            insert("vulnerabilities", id=ids[check], organization_id=org, asset_id=asset, check_id=check,
                   fingerprint=check, source="scanner", status=status, last_scan_id=last_seen, last_seen_at=now)
            if verified_by:
                insert("vulnerability_events", id=uuid.uuid4().hex, organization_id=org, vulnerability_id=ids[check],
                       event="verified", to_status="verified", scan_id=verified_by, created_at=now)
    alembic("upgrade", "head")
    with engine.connect() as connection:
        rows = {r.check_id: r for r in connection.execute(text("SELECT * FROM vulnerabilities"))}
    assert {k: (r.location, r.status) for k, r in rows.items()} == {
        "headers.missing.x": ("a.example.com", "open"), "headers.missing.y": ("a.example.com", "verified"),
        "headers.missing.z": ("example.com", "open"), "dns.spf_missing": ("", "verified")}
    from app.services.vuln_service import fingerprint_for
    assert rows["headers.missing.x"].fingerprint == fingerprint_for(
        uuid.UUID(asset), "headers.missing.x", "a.example.com")
    alembic("downgrade", "z2a7c4e1f8b6")
    engine.dispose()


# --- N-04, N-05, N-08, N-12: what the checks say -------------------------------------------------------------

def test_a_redirect_to_https_is_not_reported_as_unencrypted(site):
    site.pages["http://example.com"] = (301, {"Location": "https://example.com/"})
    scan = site.scan("http://example.com", "scans")
    assert scan["findings"] == [] and scan["security_score"] == 100


def test_the_certificate_of_the_scanned_port_is_checked(site):
    site.scan("https://example.com:8443")
    site.scan("https://example.com")
    assert site.tls_calls == [("example.com", 8443), ("example.com", 443)]


def _headers(**changed):
    headers = {**GOOD, **{k.replace("_", "-"): v for k, v in changed.items()}}
    found = scan_analysis.analyze_headers({k: v for k, v in headers.items() if v is not None}, "https://x.example")
    return [(f.check_id.removeprefix("headers."), f.severity.value) for f in found]


@pytest.mark.parametrize("changed, expected", [
    ({}, []),
    ({"Strict_Transport_Security": "max-age=0"}, [("weak.strict-transport-security", "high")]),
    ({"Strict_Transport_Security": "includeSubDomains"}, [("weak.strict-transport-security", "high")]),
    ({"Strict_Transport_Security": 'max-age="300"'}, [("weak.strict-transport-security", "low")]),
    ({"Content_Security_Policy": "default-src * 'unsafe-inline'"}, [("weak.content-security-policy", "low")]),
    ({"Content_Security_Policy": "img-src 'self'"}, [("weak.content-security-policy", "low")]),
    ({"Content_Security_Policy": "script-src 'unsafe-inline' https: 'nonce-abc' 'strict-dynamic'"}, []),
    ({"Content_Security_Policy": "default-src *, script-src 'self'"}, []),  # both policies apply
    ({"X_Frame_Options": "ALLOWALL"}, [("weak.x-frame-options", "medium")]),
    ({"X_Frame_Options": None}, [("missing.x-frame-options", "medium")]),
    ({"X_Frame_Options": None, "Content_Security_Policy": "default-src 'self'; frame-ancestors 'none'"}, []),
    ({"X_Frame_Options": None, "Content_Security_Policy": "default-src 'self'; frame-ancestors *"},
     [("missing.x-frame-options", "medium")]),
    ({"X_Content_Type_Options": "yes"}, [("weak.x-content-type-options", "low")]),
    ({"Referrer_Policy": "unsafe-url"}, [("weak.referrer-policy", "low")]),
])
def test_headers_that_do_not_protect_are_reported(changed, expected):
    assert _headers(**changed) == expected


def _verification_error(code):
    exc = ssl.SSLCertVerificationError("certificate verify failed")
    exc.verify_code, exc.verify_message = code, "x"
    return exc


@pytest.mark.parametrize("code, check, severity", [(10, "tls.cert_expired", FindingSeverity.CRITICAL),
                                                   (18, "tls.cert_invalid", FindingSeverity.HIGH)])
def test_an_expired_certificate_is_named(monkeypatch, server, code, check, severity):
    monkeypatch.setattr(tls_check, "assert_public_host", lambda h: ["127.0.0.1"])

    def refuse(*args, **kwargs):
        raise _verification_error(code)

    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", refuse)
    found = tls_check.check_tls_certificate("x.example", port=int(server.rsplit(":", 1)[1]))
    assert [(f.check_id, f.severity) for f in found] == [(check, severity)]


def test_a_scan_reports_a_bad_certificate_instead_of_failing(site, monkeypatch):
    expired = scan_analysis.Finding(category=scan_analysis.FindingCategory.TLS, severity=FindingSeverity.CRITICAL,
                                    title="t", description="d", recommendation="r", check_id="tls.cert_expired")

    def fetch(url, **kw):
        raise requests.exceptions.SSLError()

    monkeypatch.setattr(net_safety, "fetch", fetch)
    monkeypatch.setattr(scanner_service, "check_tls_certificate", lambda *a, **k: [expired])
    scan = site.scan("https://example.com", "scans")
    assert scan["status"] == "completed" and [f["check_id"] for f in scan["findings"]] == ["tls.cert_expired"]
    monkeypatch.setattr(scanner_service, "check_tls_certificate", lambda *a, **k: [])
    assert site.scan("https://example.com", "scans")["status"] == "failed"


def test_a_silent_server_is_unknown_not_unsupported(monkeypatch):
    import socket

    listener = socket.create_server(("127.0.0.1", 0))  # accepts and never answers
    port = listener.getsockname()[1]
    assert tls_check._probe("127.0.0.1", "x.example", port, ssl.TLSVersion.TLSv1_3, 0.3) is None
    monkeypatch.setattr(tls_check, "HANDSHAKE_TIME", 0.3)
    assert tls_check._probe("127.0.0.1", "x.example", port, ssl.TLSVersion.TLSv1_3, 5) is None
    listener.close()
    assert tls_check._probe("127.0.0.1", "x.example", port, ssl.TLSVersion.TLSv1_3, 3) is None


def test_a_server_without_tls13_is_still_reported(server):
    port = int(server.rsplit(":", 1)[1])  # answers with plain HTTP: a clear refusal
    assert tls_check._probe("127.0.0.1", "x.example", port, ssl.TLSVersion.TLSv1_3, 3) is False


# --- N-06, N-09: jobs ---------------------------------------------------------------------------------------

def _job(db, org_id, **values):
    job = Job(organization_id=org_id, kind=JobKind.SCAN, **{"status": JobStatus.RUNNING, **values})
    db.add(job)
    db.commit()
    return job


def test_an_abandoned_job_ends_when_someone_looks(client, site, db):
    org = _org_id(db, "owner@stage0.example.org")
    now = datetime.now(timezone.utc)
    alive = _job(db, org, started_at=now - timedelta(hours=1), heartbeat_at=now)
    gone = _job(db, org, started_at=now - timedelta(hours=1), heartbeat_at=now - timedelta(minutes=6))
    assert client.get(f"{API}/jobs/{alive.id}", headers=site.h).json()["status"] == "running"
    assert client.get(f"{API}/jobs/{gone.id}", headers=site.h).json()["status"] == "failed"


def test_cancelling(client, site, db, monkeypatch):
    org = _org_id(db, "owner@stage0.example.org")
    queued = _job(db, org, status=JobStatus.QUEUED)
    url = f"{API}/jobs/{queued.id}/cancel"
    assert client.post(url, headers=_signup(client, "other@stage0.example.org")).status_code == 404
    assert client.post(url, headers=site.h).json()["status"] == "cancelled"
    assert client.post(url, headers=site.h).status_code == 409
    job_runner.run_job(queued.id)
    db.refresh(queued)
    assert queued.status == JobStatus.CANCELLED

    fetched = []
    real = net_safety.fetch

    def cancel_during(address, **kw):
        fetched.append(address)
        running = client.get(f"{API}/jobs", headers=site.h).json()[0]
        assert client.post(f"{API}/jobs/{running['id']}/cancel", headers=site.h).status_code == 200
        return real(address, **kw)

    monkeypatch.setattr(net_safety, "fetch", cancel_during)
    site.pages["https://example.com"] = (200, BARE)
    job = site.scan("https://example.com")
    assert job["status"] == "cancelled" and job["finished_at"]
    assert len(fetched) == 1 and site.tls_calls == [] and site.vulns() == {}
    db.expire_all()
    scan = db.query(Scan).one()
    assert scan.status.value == "failed" and scan.error_message == "Cancelled"
    assert db.query(AuditLog).filter(AuditLog.action == "scan.cancelled").count() == 2


# --- N-07, N-13, N-14: audit log and sessions ----------------------------------------------------------------

def test_a_platform_admin_who_opens_an_organization_leaves_a_trace(client, site, db):
    root = _signup(client, "root@stage0.example.org")
    db.query(User).filter(User.email == "root@stage0.example.org").update({"role": UserRole.ADMIN})
    db.commit()
    org = str(_org_id(db, "owner@stage0.example.org"))
    for _ in range(3):
        assert client.get(f"{API}/assets", headers={**root, "X-Organization-Id": org}).status_code == 200
    log = client.get(f"{API}/organizations/current/audit-logs", headers=site.h).json()
    assert [e["action"] for e in log].count("platform_admin.entered") == 1


def test_the_audit_log_cannot_be_changed(client, site, db):
    assert db.query(AuditLog).count()
    for statement in ("UPDATE audit_logs SET details = 'x'", "DELETE FROM audit_logs"):
        with pytest.raises(DBAPIError, match="append-only"):
            db.execute(text(statement))
        db.rollback()


def test_the_system_can_write_to_the_audit_log(client, site, db):
    org = _org_id(db, "owner@stage0.example.org")
    schedule = ScanSchedule(organization_id=org, asset_id=uuid.UUID(site.asset), target_url="https://example.com",
                            frequency="daily", next_run_at=datetime.now(timezone.utc))
    db.add(schedule)
    db.commit()
    job = _job(db, org, schedule_id=schedule.id, status=JobStatus.QUEUED, payload="{}")
    job_runner.run_job(job.id)  # nobody is responsible for it any more
    db.expire_all()
    assert schedule.enabled is False
    entry = db.query(AuditLog).filter(AuditLog.action == "scan_schedule.disabled").one()
    assert entry.actor_id is None
    log = client.get(f"{API}/organizations/current/audit-logs", headers=site.h).json()
    assert any(e["actor_id"] is None for e in log)


@pytest.mark.skipif(not TEST_DATABASE_URL, reason="SQLite has no row locks")
def test_a_refresh_token_used_twice_at_once_works_once(client, db):
    _signup(client, "twice@stage0.example.org")
    user = db.query(User).filter(User.email == "twice@stage0.example.org").one()
    for _ in range(5):
        raw = auth_service._issue_token_pair(db, user, family_id=uuid.uuid4())["refresh_token"]
        barrier, results = threading.Barrier(4), []

        def use():
            session = TestingSessionLocal()
            barrier.wait()
            try:
                auth_service.refresh_access_token(session, raw)
                results.append("ok")
            except Exception as exc:  # noqa: BLE001
                results.append(getattr(exc, "status_code", repr(exc)))
            finally:
                session.close()

        threads = [threading.Thread(target=use) for _ in range(4)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        assert sorted(results, key=str) == [401, 401, 401, "ok"]
