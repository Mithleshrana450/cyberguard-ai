"""Phase 4.1 (jobs, schedules, cron) and 4.2 (vulnerability management, DNS/TLS/fingerprint checks)."""

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

from app.core.config import settings
from app.models.asset import Asset, VerificationStatus
from app.models.job import Job, JobStatus, ScanSchedule
from app.models.organization import OrganizationMember
from app.models.scan import FindingSeverity
from app.models.vulnerability import Vulnerability, VulnStatus
from app.services import dns_check, kev_service, scan_analysis, scanner_service
from tests.conftest import TestingSessionLocal, make_verified_asset, scan_body, set_org_role

PASSWORD = "StrongPass123"
GOOD_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000",
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=()",
}
CRON = "c" * 32


def _signup(client, email):
    client.post("/api/v1/auth/register", json={"email": email, "password": PASSWORD, "full_name": "Tester"})
    tok = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD}).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def _resp(headers=None, text="", status_code=200):
    r = MagicMock()
    r.headers = headers or {}
    r.text = text
    r.status_code = status_code
    return r


class FakeSite:
    """Stands in for the network: page headers/HTML, robots.txt and TLS results."""

    def __init__(self, monkeypatch, headers=None, html="", tls=None, tls_ran=True):
        self.headers = dict(headers or {})
        self.html = html
        self.tls = list(tls or [])
        self.tls_ran = tls_ran
        monkeypatch.setattr(scanner_service, "safe_get", self._get)
        monkeypatch.setattr(scanner_service, "check_tls_certificate", self._tls)

    def _get(self, url, **kw):
        if url.endswith("/robots.txt"):
            return _resp(text="", status_code=404), []
        return _resp(headers=self.headers, text=self.html), []

    def _tls(self, hostname, status=None, **kw):
        if status is not None and self.tls_ran:
            status["tls"] = True
        return list(self.tls)


def _scan(client, h, asset_id, url="https://example.com"):
    r = client.post("/api/v1/scanner/jobs", json=scan_body(url, asset_id), headers=h)
    assert r.status_code == 202, r.text
    return r.json()


def _vulns(client, h, **params):
    r = client.get("/api/v1/vulnerabilities", params=params, headers=h)
    assert r.status_code == 200, r.text
    return r.json()


def _by_check(client, h):
    return {v["check_id"]: v for v in _vulns(client, h)["items"]}


# --------------------------------------------------------------------------
# pure analysis
# --------------------------------------------------------------------------

def test_dns_analysis_flags_missing_and_weak_records():
    ids = {f.check_id for f in dns_check.analyze_dns("example.com", {"txt": [], "dmarc": [], "caa": [], "dnskey": []})}
    assert ids == {"dns.spf_missing", "dns.dmarc_missing", "dns.caa_missing", "dns.dnssec_missing"}

    weak = dns_check.analyze_dns("example.com", {
        "txt": ["v=spf1 include:mail.example.net +all"], "dmarc": ["v=DMARC1; p=none; rua=mailto:x@example.com"],
        "caa": ['0 issue "letsencrypt.org"'], "dnskey": ["257 3 13 AAAA"],
    })
    assert {f.check_id for f in weak} == {"dns.spf_permissive", "dns.dmarc_monitor_only"}
    assert next(f for f in weak if f.check_id == "dns.spf_permissive").severity == FindingSeverity.HIGH

    good = dns_check.analyze_dns("example.com", {
        "txt": ["v=spf1 -all"], "dmarc": ["v=DMARC1; p=reject"], "caa": ['0 issue "pki.goog"'], "dnskey": ["x"],
    })
    assert good == []
    multi = dns_check.analyze_dns("example.com", {"txt": ["v=spf1 -all", "v=spf1 ~all"], "dmarc": ["v=DMARC1; p=reject"],
                                                  "caa": ["x"], "dnskey": ["x"]})
    assert [f.check_id for f in multi] == ["dns.spf_multiple"]


def test_technology_fingerprinting_is_passive_and_deduplicated():
    techs = scan_analysis.detect_technologies(
        {"Server": "nginx/1.25.3", "X-Powered-By": "PHP/8.2.1", "Set-Cookie": "PHPSESSID=abc; path=/", "CF-RAY": "x"},
        '<html><meta name="generator" content="WordPress 6.4.2"><link href="/wp-content/themes/a.css"></html>',
    )
    by = {t["name"]: t for t in techs}
    assert by["nginx"]["version"] == "1.25.3"
    assert by["PHP"]["version"] == "8.2.1"
    assert by["WordPress"]["version"] == "6.4.2"
    assert "Cloudflare" in by
    assert len([t for t in techs if t["name"] == "PHP"]) == 1
    assert [f.check_id for f in scan_analysis.analyze_generator('<meta name="generator" content="WordPress 6.4.2">')] == [
        "fingerprint.generator_version"]
    assert scan_analysis.analyze_generator('<meta name="generator" content="Hugo">') == []


def test_findings_carry_stable_check_ids():
    findings = scan_analysis.analyze_headers({}, "https://example.com")
    assert all(f.check_id.startswith("headers.missing.") for f in findings)
    assert {f.check_id.split(".", 1)[0] for f in findings} <= set(scan_analysis.CHECK_GROUPS)


# --------------------------------------------------------------------------
# background scan jobs -> vulnerabilities
# --------------------------------------------------------------------------

def test_scan_job_creates_deduplicated_vulnerabilities(client, monkeypatch):
    h = _signup(client, "owner@vuln.example.com")
    asset_id = make_verified_asset(client, h)
    FakeSite(monkeypatch, headers={"Server": "nginx/1.2"}, html="")

    job = _scan(client, h, asset_id)
    assert job["status"] == "succeeded" and job["progress"] == 100 and job["scan_id"]
    assert "new" in job["message"]
    scan = client.get(f"/api/v1/scanner/scans/{job['scan_id']}", headers=h).json()
    assert "headers" in scan["checks_run"] and "tls" in scan["checks_run"]
    assert any(t["name"] == "nginx" for t in scan["technologies"])

    vulns = _by_check(client, h)
    assert "headers.missing.strict-transport-security" in vulns
    assert "disclosure.server_version" in vulns
    hsts = vulns["headers.missing.strict-transport-security"]
    assert hsts["status"] == "open" and hsts["severity"] == "high" and hsts["cwe"] == "CWE-319"
    assert hsts["due_at"] and hsts["asset_identifier"] == "example.com"
    first_total = _vulns(client, h)["total"]

    # Same issues again: still one vulnerability each, seen twice.
    _scan(client, h, asset_id)
    assert _vulns(client, h)["total"] == first_total
    assert _by_check(client, h)["headers.missing.strict-transport-security"]["occurrences"] == 2

    events = client.get(f"/api/v1/vulnerabilities/{hsts['id']}/events", headers=h).json()
    assert [e["event"] for e in events] == ["detected"]


def test_fix_is_verified_by_rescan_and_regression_reopens(client, monkeypatch):
    h = _signup(client, "fix@vuln.example.com")
    asset_id = make_verified_asset(client, h)
    site = FakeSite(monkeypatch, headers={})
    first = _scan(client, h, asset_id)
    hsts = _by_check(client, h)["headers.missing.strict-transport-security"]

    site.headers = dict(GOOD_HEADERS)
    second = _scan(client, h, asset_id)
    assert "verified fixed" in second["message"]
    v = client.get(f"/api/v1/vulnerabilities/{hsts['id']}", headers=h).json()
    assert v["status"] == "verified" and v["resolved_at"]

    diff = client.get(f"/api/v1/scanner/scans/{second['scan_id']}/diff", headers=h).json()
    assert diff["previous_scan_id"] == first["scan_id"]
    assert "headers.missing.strict-transport-security" in {i["check_id"] for i in diff["resolved"]}
    assert diff["new"] == []

    site.headers = {}
    _scan(client, h, asset_id)
    v = client.get(f"/api/v1/vulnerabilities/{hsts['id']}", headers=h).json()
    assert v["status"] == "open" and v["resolved_at"] is None
    events = [e["event"] for e in client.get(f"/api/v1/vulnerabilities/{hsts['id']}/events", headers=h).json()]
    assert events == ["reopened", "verified", "detected"]


def test_check_that_did_not_run_never_marks_a_vulnerability_fixed(client, monkeypatch):
    h = _signup(client, "tls@vuln.example.com")
    asset_id = make_verified_asset(client, h)
    expired = scan_analysis.Finding(category=scan_analysis.FindingCategory.TLS, severity=FindingSeverity.CRITICAL,
                                    title="TLS certificate has expired", description="d", recommendation="r",
                                    check_id="tls.cert_expired", cwe="CWE-298")
    site = FakeSite(monkeypatch, headers=GOOD_HEADERS, tls=[expired])
    _scan(client, h, asset_id)
    assert _by_check(client, h)["tls.cert_expired"]["status"] == "open"

    # TLS handshake failed this time: no evidence the certificate was fixed.
    site.tls, site.tls_ran = [], False
    _scan(client, h, asset_id)
    assert _by_check(client, h)["tls.cert_expired"]["status"] == "open"

    site.tls_ran = True
    _scan(client, h, asset_id)
    assert _by_check(client, h)["tls.cert_expired"]["status"] == "verified"


def test_dns_checks_run_for_domain_assets(client, monkeypatch):
    h = _signup(client, "dns@vuln.example.com")
    asset_id = make_verified_asset(client, h)
    FakeSite(monkeypatch, headers=GOOD_HEADERS)
    queried = []

    def fake_query(name, rtype):
        queried.append((name, rtype))
        return {"TXT": ["v=spf1 +all"] if name == "example.com" else []}.get(rtype, [])

    monkeypatch.setattr(dns_check, "_query", fake_query)
    job = _scan(client, h, asset_id)
    scan = client.get(f"/api/v1/scanner/scans/{job['scan_id']}", headers=h).json()
    assert "dns" in scan["checks_run"]
    assert ("_dmarc.example.com", "TXT") in queried
    vulns = _by_check(client, h)
    assert vulns["dns.spf_permissive"]["severity"] == "high"
    assert "dns.dmarc_missing" in vulns
    assert "dns.dnssec_missing" not in vulns  # informational only, not tracked


def test_scan_job_rechecks_authorization_when_it_starts(client, monkeypatch):
    h = _signup(client, "late@vuln.example.com")
    asset_id = make_verified_asset(client, h)
    FakeSite(monkeypatch, headers=GOOD_HEADERS)
    monkeypatch.setattr(settings, "JOBS_INLINE", False)
    from app.services import job_runner

    dispatched = []
    monkeypatch.setattr(job_runner, "dispatch", lambda job_id: dispatched.append(job_id))
    job = _scan(client, h, asset_id)
    assert job["status"] == "queued"

    db = TestingSessionLocal()
    db.query(Asset).filter(Asset.id == uuid.UUID(asset_id)).update({"verification_status": VerificationStatus.UNVERIFIED})
    db.commit()
    db.close()
    job_runner.run_job(dispatched[0])
    job = client.get(f"/api/v1/jobs/{job['id']}", headers=h).json()
    assert job["status"] == "failed" and job["error"].startswith("Not authorized:")
    assert job["scan_id"] is None


def test_job_endpoints_are_tenant_scoped_and_capped(client, monkeypatch):
    a = _signup(client, "a@jobs.example.com")
    b = _signup(client, "b@jobs.example.com")
    asset_id = make_verified_asset(client, a)
    FakeSite(monkeypatch, headers=GOOD_HEADERS)
    job = _scan(client, a, asset_id)
    assert client.get(f"/api/v1/jobs/{job['id']}", headers=b).status_code == 404
    assert client.get("/api/v1/jobs", headers=b).json() == []
    assert len(client.get("/api/v1/jobs", headers=a).json()) == 1

    monkeypatch.setattr(settings, "MAX_ACTIVE_JOBS_PER_ORG", 0)
    r = client.post("/api/v1/scanner/jobs", json=scan_body("https://example.com", asset_id), headers=a)
    assert r.status_code == 429


def test_recover_fails_orphaned_running_jobs():
    from app.services import job_runner

    db = TestingSessionLocal()
    from app.models.organization import Organization

    org = Organization(name="Recover", slug="recover-test")
    db.add(org)
    db.commit()
    old = Job(organization_id=org.id, kind="scan", status=JobStatus.RUNNING,
              started_at=datetime.now(timezone.utc) - timedelta(hours=2))
    fresh = Job(organization_id=org.id, kind="scan", status=JobStatus.RUNNING, started_at=datetime.now(timezone.utc))
    db.add_all([old, fresh])
    db.commit()
    assert job_runner.recover(db, stale_only=True)["failed"] == 1
    db.refresh(fresh)
    assert fresh.status == JobStatus.RUNNING
    assert job_runner.recover(db, stale_only=False)["failed"] == 1
    db.refresh(old)
    assert old.status == JobStatus.FAILED and "Interrupted" in old.error
    db.close()


# --------------------------------------------------------------------------
# workflow, assignment, permissions, isolation
# --------------------------------------------------------------------------

def _one_vuln(client, h, monkeypatch, email_asset="example.com"):
    asset_id = make_verified_asset(client, h, host=email_asset)
    FakeSite(monkeypatch, headers={})
    _scan(client, h, asset_id, f"https://{email_asset}")
    return _by_check(client, h)["headers.missing.strict-transport-security"], asset_id


def test_status_workflow_rules(client, monkeypatch):
    h = _signup(client, "wf@vuln.example.com")
    v, _ = _one_vuln(client, h, monkeypatch)
    url = f"/api/v1/vulnerabilities/{v['id']}/status"

    assert client.post(url, json={"status": "verified"}, headers=h).status_code == 409  # open -> verified not allowed
    assert client.post(url, json={"status": "accepted_risk"}, headers=h).status_code == 422  # reason required
    too_far = (datetime.now(timezone.utc) + timedelta(days=400)).isoformat()
    assert client.post(url, json={"status": "accepted_risk", "reason": "Legacy app", "accepted_until": too_far},
                       headers=h).status_code == 422
    until = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    r = client.post(url, json={"status": "accepted_risk", "reason": "Compensating WAF rule", "accepted_until": until},
                    headers=h)
    assert r.status_code == 200 and r.json()["status"] == "accepted_risk" and r.json()["accepted_until"]

    r = client.post(url, json={"status": "open"}, headers=h)
    assert r.json()["status"] == "open" and r.json()["accepted_until"] is None
    assert client.post(url, json={"status": "in_progress"}, headers=h).json()["status"] == "in_progress"
    assert client.post(url, json={"status": "fixed"}, headers=h).json()["status"] == "fixed"
    assert client.post(url, json={"status": "fixed"}, headers=h).status_code == 409

    client.post(f"/api/v1/vulnerabilities/{v['id']}/comments", json={"note": "Deployed nginx change"}, headers=h)
    events = client.get(f"/api/v1/vulnerabilities/{v['id']}/events", headers=h).json()
    assert events[0]["event"] == "comment" and events[0]["actor_email"] == "wf@vuln.example.com"
    assert [e["to_status"] for e in events if e["event"] == "status_changed"] == [
        "fixed", "in_progress", "open", "accepted_risk"]

    logs = client.get("/api/v1/organizations/current/audit-logs", headers=h).json()
    assert any(l["action"] == "vulnerability.status_changed" for l in logs)


def test_assignment_due_date_and_filters(client, monkeypatch):
    h = _signup(client, "as@vuln.example.com")
    other = _signup(client, "other@vuln.example.com")
    v, _ = _one_vuln(client, h, monkeypatch)
    me = client.get("/api/v1/organizations/current/members", headers=h).json()[0]["id"]
    stranger = client.get("/api/v1/organizations/current/members", headers=other).json()[0]["id"]

    url = f"/api/v1/vulnerabilities/{v['id']}"
    assert client.patch(url, json={"assignee_member_id": stranger}, headers=h).status_code == 422
    r = client.patch(url, json={"assignee_member_id": me}, headers=h)
    assert r.status_code == 200 and r.json()["assignee_email"] == "as@vuln.example.com"
    assert _vulns(client, h, assignee="me")["total"] == 1
    assert v["id"] not in {x["id"] for x in _vulns(client, h, assignee="unassigned")["items"]}

    past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    assert client.patch(url, json={"due_at": past}, headers=h).json()["overdue"] is True
    assert _vulns(client, h, overdue="true")["total"] == 1
    summary = client.get("/api/v1/vulnerabilities/summary", headers=h).json()
    assert summary["overdue"] == 1 and summary["active_total"] >= 1
    assert summary["active_by_severity"]["high"] >= 1
    assert _vulns(client, h, severity="critical")["total"] == 0
    assert client.get("/api/v1/vulnerabilities", params={"status": "bogus"}, headers=h).status_code == 422


def test_vulnerabilities_are_isolated_between_organizations(client, monkeypatch):
    a = _signup(client, "a@iso.example.com")
    b = _signup(client, "b@iso.example.com")
    v, asset_id = _one_vuln(client, a, monkeypatch)
    assert _vulns(client, b)["total"] == 0
    for method, path, body in [
        ("get", f"/api/v1/vulnerabilities/{v['id']}", None),
        ("get", f"/api/v1/vulnerabilities/{v['id']}/events", None),
        ("patch", f"/api/v1/vulnerabilities/{v['id']}", {"due_at": None}),
        ("post", f"/api/v1/vulnerabilities/{v['id']}/status", {"status": "in_progress"}),
        ("post", f"/api/v1/vulnerabilities/{v['id']}/comments", {"note": "x"}),
        ("post", f"/api/v1/vulnerabilities/{v['id']}/retest", {"authorization_confirmed": True}),
    ]:
        r = getattr(client, method)(path, headers=b, **({"json": body} if body is not None else {}))
        assert r.status_code == 404, (path, r.status_code)
    # Manual vulnerability may not point at another tenant's asset.
    r = client.post("/api/v1/vulnerabilities", json={"title": "Stolen asset", "severity": "low", "asset_id": asset_id},
                    headers=b)
    assert r.status_code == 404


def test_viewer_reads_but_cannot_change(client, monkeypatch):
    h = _signup(client, "view@vuln.example.com")
    v, _ = _one_vuln(client, h, monkeypatch)
    set_org_role("view@vuln.example.com", "viewer")
    assert client.get("/api/v1/vulnerabilities", headers=h).status_code == 200
    assert client.post(f"/api/v1/vulnerabilities/{v['id']}/status", json={"status": "fixed"},
                       headers=h).status_code == 403
    assert client.post("/api/v1/vulnerabilities", json={"title": "x y z", "severity": "low"}, headers=h).status_code == 403
    assert client.post("/api/v1/scanner/schedules", json={}, headers=h).status_code in (403, 422)


def test_retest_runs_a_new_scan_and_verifies(client, monkeypatch):
    h = _signup(client, "re@vuln.example.com")
    v, _ = _one_vuln(client, h, monkeypatch)
    FakeSite(monkeypatch, headers=GOOD_HEADERS)
    url = f"/api/v1/vulnerabilities/{v['id']}/retest"
    assert client.post(url, json={}, headers=h).status_code == 400  # authorization not confirmed
    r = client.post(url, json={"authorization_confirmed": True}, headers=h)
    assert r.status_code == 202 and r.json()["status"] == "succeeded"
    assert client.get(f"/api/v1/vulnerabilities/{v['id']}", headers=h).json()["status"] == "verified"


# --------------------------------------------------------------------------
# manual findings, KEV, export
# --------------------------------------------------------------------------

def test_manual_vulnerability_with_kev_flag_and_csv_export(client, monkeypatch):
    h = _signup(client, "kev@vuln.example.com")
    assert client.post("/api/v1/vulnerabilities", json={"title": "Bad CVE", "severity": "high",
                                                        "cve_ids": ["CVE-24-1"]}, headers=h).status_code == 422
    r = client.post("/api/v1/vulnerabilities", json={
        "title": "=HYPERLINK(\"http://evil\")", "severity": "critical", "cve_ids": ["cve-2021-44228"],
        "cwe": "CWE-502", "cvss_score": 10,
    }, headers=h)
    assert r.status_code == 201, r.text
    v = r.json()
    assert v["cve_ids"] == ["CVE-2021-44228"] and v["known_exploited"] is False and v["source"] == "manual"
    assert client.post(f"/api/v1/vulnerabilities/{v['id']}/retest", json={"authorization_confirmed": True},
                       headers=h).status_code == 409

    db = TestingSessionLocal()
    result = kev_service.apply_catalog(db, {"vulnerabilities": [
        {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j", "vulnerabilityName": "Log4Shell",
         "dateAdded": "2021-12-10", "dueDate": "2021-12-24", "knownRansomwareCampaignUse": "Known"},
        {"cveID": "not-a-cve"},
    ]})
    db.close()
    assert result["entries"] == 1 and result["vulnerabilities_reflagged"] == 1
    assert client.get(f"/api/v1/vulnerabilities/{v['id']}", headers=h).json()["known_exploited"] is True
    assert _vulns(client, h, kev="true")["total"] == 1
    assert client.get("/api/v1/vulnerabilities/summary", headers=h).json()["kev_catalog"]["entries"] == 1

    csv = client.get("/api/v1/vulnerabilities/export.csv", headers=h)
    assert csv.status_code == 200 and csv.headers["content-type"].startswith("text/csv")
    assert "'=HYPERLINK" in csv.text and "CVE-2021-44228" in csv.text


def test_kev_sync_requires_platform_admin(client):
    h = _signup(client, "notadmin@vuln.example.com")
    assert client.post("/api/v1/vulnerabilities/kev/sync", headers=h).status_code == 403


# --------------------------------------------------------------------------
# schedules and cron
# --------------------------------------------------------------------------

def _schedule(client, h, asset_id, url="https://example.com", freq="weekly", confirm=True):
    return client.post("/api/v1/scanner/schedules", json={
        "asset_id": asset_id, "target_url": url, "frequency": freq, "authorization_confirmed": confirm}, headers=h)


def test_schedule_gate_duplicates_and_plan_limit(client):
    h = _signup(client, "sch@vuln.example.com")
    asset_id = make_verified_asset(client, h)
    assert _schedule(client, h, asset_id, confirm=False).status_code == 400
    assert _schedule(client, h, asset_id, url="https://elsewhere.org").status_code == 403
    r = _schedule(client, h, asset_id)
    assert r.status_code == 201 and r.json()["enabled"] is True
    assert _schedule(client, h, asset_id).status_code == 409
    assert _schedule(client, h, asset_id, url="https://a.example.com").status_code == 201
    assert _schedule(client, h, asset_id, url="https://b.example.com").status_code == 201
    assert _schedule(client, h, asset_id, url="https://c.example.com").status_code == 402  # free plan: 3
    usage = client.get("/api/v1/organizations/current/usage", headers=h).json()
    assert usage["usage"]["schedules"] == 3

    sid = r.json()["id"]
    assert client.patch(f"/api/v1/scanner/schedules/{sid}", json={"enabled": False}, headers=h).json()["enabled"] is False
    assert client.patch(f"/api/v1/scanner/schedules/{sid}", json={"enabled": True}, headers=h).status_code == 400
    assert client.patch(f"/api/v1/scanner/schedules/{sid}", json={"enabled": True, "authorization_confirmed": True},
                        headers=h).json()["enabled"] is True
    assert client.delete(f"/api/v1/scanner/schedules/{sid}", headers=h).status_code == 204


def _make_due(schedule_id):
    db = TestingSessionLocal()
    db.query(ScanSchedule).filter(ScanSchedule.id == uuid.UUID(schedule_id)).update(
        {"next_run_at": datetime.now(timezone.utc) - timedelta(minutes=1)})
    db.commit()
    db.close()


def test_cron_tick_auth_and_runs_due_schedules(client, monkeypatch):
    h = _signup(client, "cron@vuln.example.com")
    asset_id = make_verified_asset(client, h)
    FakeSite(monkeypatch, headers={})
    monkeypatch.setattr(kev_service, "fetch_catalog", lambda url=None: {"vulnerabilities": [{"cveID": "CVE-2024-0001"}]})
    sid = _schedule(client, h, asset_id).json()["id"]

    assert client.post("/api/v1/internal/cron/tick").status_code == 404  # disabled without CRON_SECRET
    monkeypatch.setattr(settings, "CRON_SECRET", CRON)
    assert client.post("/api/v1/internal/cron/tick", headers={"X-Cron-Secret": "wrong"}).status_code == 401

    r = client.post("/api/v1/internal/cron/tick", headers={"X-Cron-Secret": CRON})
    assert r.status_code == 200 and r.json()["schedules"]["started"] == 0  # not due yet
    assert r.json()["kev"]["entries"] == 1

    _make_due(sid)
    r = client.post("/api/v1/internal/cron/tick", headers={"X-Cron-Secret": CRON})
    assert r.json()["schedules"]["started"] == 1 and r.json()["kev"] == "fresh"
    jobs = client.get("/api/v1/jobs", headers=h).json()
    assert jobs[0]["schedule_id"] == sid and jobs[0]["status"] == "succeeded"
    assert _vulns(client, h)["total"] > 0
    sched = client.get("/api/v1/scanner/schedules", headers=h).json()[0]
    assert sched["last_job_id"] == jobs[0]["id"] and sched["last_error"] is None
    assert datetime.fromisoformat(sched["next_run_at"].replace("Z", "+00:00")).replace(tzinfo=timezone.utc) > \
        datetime.now(timezone.utc) + timedelta(days=6)

    # Not due again: a second tick does nothing.
    assert client.post("/api/v1/internal/cron/tick", headers={"X-Cron-Secret": CRON}).json()["schedules"]["due"] == 0


def test_scheduled_scan_stops_when_authorization_lapses(client, monkeypatch):
    h = _signup(client, "lapse@vuln.example.com")
    asset_id = make_verified_asset(client, h)
    FakeSite(monkeypatch, headers=GOOD_HEADERS)
    monkeypatch.setattr(kev_service, "sync_if_due", lambda db: None)
    monkeypatch.setattr(settings, "CRON_SECRET", CRON)
    sid = _schedule(client, h, asset_id).json()["id"]

    db = TestingSessionLocal()
    db.query(Asset).filter(Asset.id == uuid.UUID(asset_id)).update(
        {"verified_at": datetime.now(timezone.utc) - timedelta(days=120)})
    db.commit()
    db.close()
    _make_due(sid)
    client.post("/api/v1/internal/cron/tick", headers={"X-Cron-Secret": CRON})
    job = client.get("/api/v1/jobs", headers=h).json()[0]
    assert job["status"] == "failed" and "older than" in job["error"]
    sched = client.get("/api/v1/scanner/schedules", headers=h).json()[0]
    assert sched["enabled"] is False and sched["last_error"].startswith("Not authorized:")


def test_scheduled_scan_fails_if_creator_lost_scan_permission(client, monkeypatch):
    h = _signup(client, "demoted@vuln.example.com")
    asset_id = make_verified_asset(client, h)
    FakeSite(monkeypatch, headers=GOOD_HEADERS)
    monkeypatch.setattr(kev_service, "sync_if_due", lambda db: None)
    monkeypatch.setattr(settings, "CRON_SECRET", CRON)
    sid = _schedule(client, h, asset_id).json()["id"]
    set_org_role("demoted@vuln.example.com", "viewer")
    _make_due(sid)
    client.post("/api/v1/internal/cron/tick", headers={"X-Cron-Secret": CRON})
    db = TestingSessionLocal()
    job = db.query(Job).filter(Job.schedule_id == uuid.UUID(sid)).one()
    assert job.status == JobStatus.FAILED and "may no longer run scans" in job.error
    assert db.query(ScanSchedule).filter(ScanSchedule.id == uuid.UUID(sid)).one().enabled is False
    db.close()


def test_short_cron_secret_is_rejected(client, monkeypatch):
    monkeypatch.setattr(settings, "CRON_SECRET", "short")
    assert client.post("/api/v1/internal/cron/tick", headers={"X-Cron-Secret": "short"}).status_code == 503
