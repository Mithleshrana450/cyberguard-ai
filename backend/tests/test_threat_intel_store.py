"""Phase 4.4: multi-provider lookups, result combining and the IOC store."""

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

from app.core import plans
from app.core.config import settings
from app.models.admin import AuditLog
from app.models.threat_intel import Ioc, Verdict
from app.services import ioc_service, ti_providers
from app.services.threat_intel_analysis import InvalidIndicatorError
from app.services.threat_intel_service import combine
from app.services.ti_providers import ProviderResult
from tests.conftest import TestingSessionLocal, set_org_role

PASSWORD = "StrongPass123"
VT_BAD = {"data": {"attributes": {"last_analysis_stats": {"malicious": 6, "suspicious": 1, "harmless": 60,
                                                          "undetected": 5, "timeout": 0}}}}
VT_CLEAN = {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 70,
                                                            "undetected": 5, "timeout": 0}}}}


def _signup(client, email):
    client.post("/api/v1/auth/register", json={"email": email, "password": PASSWORD, "full_name": "Tester"})
    tok = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD}).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def _resp(code=200, body=None):
    r = MagicMock()
    r.status_code = code
    r.json.return_value = body if body is not None else {}
    return r


class FakeProviders:
    """Routes provider HTTP calls by host to canned responses and records them."""

    def __init__(self, monkeypatch, keys=("VIRUSTOTAL_API_KEY",), **responses):
        for k in keys:
            monkeypatch.setattr(settings, k, "test-key")
        self.responses = responses
        self.calls = []
        monkeypatch.setattr(ti_providers, "_http_get", self._call)
        monkeypatch.setattr(ti_providers, "_http_post", self._call)

    def _call(self, url, **kw):
        self.calls.append(url)
        for host, name in (("virustotal", "vt"), ("abuseipdb", "abuse"), ("otx", "otx"), ("urlhaus", "urlhaus")):
            if host in url:
                value = self.responses.get(name, _resp(404))
                if isinstance(value, Exception):
                    raise value
                return value
        raise AssertionError(url)


def _lookup(client, h, t, v):
    return client.post("/api/v1/threat-intel/lookup", json={"lookup_type": t, "value": v}, headers=h)


# ---------------------------------------------------------------- pure

def test_provider_interpreters():
    vt = ti_providers.interpret_virustotal({"malicious": 6, "suspicious": 0, "harmless": 50})
    assert (vt.verdict, vt.score) == ("malicious", 95)
    assert ti_providers.interpret_virustotal({"malicious": 1}).score == 70
    assert ti_providers.interpret_virustotal({"suspicious": 2}).verdict == "suspicious"
    assert ti_providers.interpret_virustotal({"harmless": 9}).verdict == "clean"

    ab = ti_providers.interpret_abuseipdb({"abuseConfidenceScore": 100, "totalReports": 523, "countryCode": "NL"})
    assert (ab.verdict, ab.score) == ("malicious", 100) and "523" in ab.summary
    assert ti_providers.interpret_abuseipdb({"abuseConfidenceScore": 50, "totalReports": 2}).verdict == "suspicious"
    assert ti_providers.interpret_abuseipdb({"abuseConfidenceScore": 90, "isWhitelisted": True}).verdict == "clean"

    assert ti_providers.interpret_otx({"pulse_info": {"count": 12}}).verdict == "malicious"
    assert ti_providers.interpret_otx({"pulse_info": {"count": 2}}).verdict == "suspicious"
    assert ti_providers.interpret_otx({"pulse_info": {"count": 0}}).verdict == "unknown"  # absence != clean
    assert ti_providers.interpret_otx({"pulse_info": {"count": 30}, "validation": [{"source": "whitelist"}]}).verdict == "clean"

    assert ti_providers.interpret_urlhaus("url", {"query_status": "ok", "url_status": "online", "threat": "malware_download"}).score == 95
    assert ti_providers.interpret_urlhaus("url", {"query_status": "ok", "url_status": "offline"}).verdict == "suspicious"
    assert ti_providers.interpret_urlhaus("host", {"query_status": "ok", "url_count": 3, "urls": [{"url_status": "online"}]}).score == 90
    assert ti_providers.interpret_urlhaus("payload", {"query_status": "ok", "signature": "Emotet"}).verdict == "malicious"
    assert ti_providers.interpret_urlhaus("url", {"query_status": "no_results"}).status == "not_found"


def test_combine_scoring_and_confidence():
    P = ProviderResult
    one = combine([P("virustotal", "ok", "malicious", 85, "x"), P("otx", "ok", "unknown", 0, "y")])
    assert (one["verdict"], one["score"], one["confidence"]) == (Verdict.MALICIOUS, 85, "medium")
    two = combine([P("virustotal", "ok", "malicious", 85, "x"), P("abuseipdb", "ok", "malicious", 80, "y")])
    assert (two["score"], two["confidence"]) == (95, "high")
    capped = combine([P("virustotal", "ok", "malicious", 95), P("abuseipdb", "ok", "malicious", 100),
                      P("otx", "ok", "malicious", 75)])
    assert capped["score"] == 100
    clean = combine([P("virustotal", "ok", "clean", 0), P("abuseipdb", "ok", "clean", 0)])
    assert (clean["verdict"], clean["confidence"]) == (Verdict.CLEAN, "medium")
    unknown = combine([P("virustotal", "not_found"), P("otx", "ok", "unknown", 0)])
    assert unknown["verdict"] == Verdict.UNKNOWN
    # Failures and unconfigured providers never contribute a verdict.
    only_err = combine([P("virustotal", "error", summary="boom"), P("otx", "not_configured")])
    assert only_err["verdict"] == Verdict.UNKNOWN and only_err["score"] == 0


def test_detect_refangs_and_normalizes():
    assert ioc_service.detect("hxxps://evil[.]example/path")[0].value == "url"
    assert ioc_service.detect("hxxps://evil[.]example/path")[1] == "https://evil.example/path"
    assert ioc_service.detect("203.0.113[.]5") == (ioc_service.LookupType.IP, "203.0.113.5")
    assert ioc_service.detect("EVIL(.)Example.")[1] == "evil.example"
    assert ioc_service.detect("D41D8CD98F00B204E9800998ECF8427E")[0].value == "hash"
    with pytest.raises(InvalidIndicatorError):
        ioc_service.detect("not a thing!")
    with pytest.raises(InvalidIndicatorError):
        ioc_service.detect("evil.example", "ip")


# ---------------------------------------------------------------- lookups

def test_multi_provider_lookup_combines_and_tracks_ioc(client, monkeypatch):
    h = _signup(client, "multi@example.com")
    fake = FakeProviders(monkeypatch, keys=("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "OTX_API_KEY"),
                         vt=_resp(200, VT_BAD),
                         abuse=_resp(200, {"data": {"abuseConfidenceScore": 100, "totalReports": 40}}),
                         otx=_resp(200, {"pulse_info": {"count": 0}}))
    r = _lookup(client, h, "ip", "203.0.113[.]50")  # defanged input is accepted
    assert r.status_code == 201, r.text
    assert r.json()["query_value"] == "203.0.113.50"
    body = r.json()
    assert body["verdict"] == "malicious" and body["score"] == 100 and body["confidence"] == "high"
    assert body["malicious_count"] == 6
    by = {p["provider"]: p for p in body["providers"]}
    assert by["urlhaus"]["status"] == "not_configured" and by["otx"]["verdict"] == "unknown"
    assert by["abuseipdb"]["reference"].startswith("https://www.abuseipdb.com/check/")
    assert len(fake.calls) == 3  # unconfigured URLhaus was never called

    iocs = client.get("/api/v1/threat-intel/iocs", headers=h).json()
    assert iocs["total"] == 1
    item = iocs["items"][0]
    assert (item["value"], item["source"], item["verdict"], item["score"]) == ("203.0.113.50", "lookup", "malicious", 100)
    assert item["expires_at"] and not item["expired"]

    # Second lookup: all provider answers come from the per-provider cache.
    _lookup(client, h, "ip", "203.0.113.50")
    assert len(fake.calls) == 3
    hist = client.get("/api/v1/threat-intel/history", headers=h).json()
    assert len(hist) == 2 and hist[0]["providers"]
    assert client.get(f"/api/v1/threat-intel/history/{hist[0]['id']}", headers=h).json()["score"] == 100


def test_clean_lookup_not_tracked_and_failures_not_invented(client, monkeypatch):
    h = _signup(client, "clean@example.com")
    FakeProviders(monkeypatch, vt=_resp(200, VT_CLEAN))
    assert _lookup(client, h, "domain", "example.org").json()["verdict"] == "clean"
    assert client.get("/api/v1/threat-intel/iocs", headers=h).json()["total"] == 0

    FakeProviders(monkeypatch, vt=_resp(500))
    r = _lookup(client, h, "domain", "down.example")
    assert r.status_code == 502 and "VirusTotal" in r.json()["detail"]
    FakeProviders(monkeypatch, vt=ConnectionError("x"))
    assert _lookup(client, h, "domain", "down2.example").status_code == 502
    FakeProviders(monkeypatch, vt=_resp(429))
    assert _lookup(client, h, "domain", "slow.example").status_code == 429
    # Nothing was stored for the failed lookups.
    assert len(client.get("/api/v1/threat-intel/history", headers=h).json()) == 1

    # AbuseIPDB alone cannot answer a domain -> no configured provider for the type.
    monkeypatch.setattr(settings, "VIRUSTOTAL_API_KEY", "")
    monkeypatch.setattr(settings, "ABUSEIPDB_API_KEY", "k")
    assert _lookup(client, h, "domain", "example.net").status_code == 503


def test_partial_failure_still_answers(client, monkeypatch):
    h = _signup(client, "partial@example.com")
    FakeProviders(monkeypatch, keys=("VIRUSTOTAL_API_KEY", "URLHAUS_AUTH_KEY"), vt=_resp(500),
                  urlhaus=_resp(200, {"query_status": "ok", "url_status": "online", "threat": "malware_download",
                                      "urlhaus_reference": "https://urlhaus.abuse.ch/url/1/"}))
    r = _lookup(client, h, "url", "http://bad.example/payload.exe")
    body = r.json()
    assert r.status_code == 201 and body["verdict"] == "malicious" and body["confidence"] == "medium"
    statuses = {p["provider"]: p["status"] for p in body["providers"]}
    assert statuses["virustotal"] == "error" and statuses["urlhaus"] == "ok"


def test_providers_status_never_exposes_keys(client, monkeypatch):
    h = _signup(client, "prov@example.com")
    monkeypatch.setattr(settings, "OTX_API_KEY", "super-secret-otx")
    r = client.get("/api/v1/threat-intel/providers", headers=h)
    assert r.status_code == 200 and "super-secret-otx" not in r.text
    by = {p["id"]: p for p in r.json()}
    assert by["otx"]["configured"] and not by["virustotal"]["configured"] and by["abuseipdb"]["types"] == ["ip"]


# ---------------------------------------------------------------- store

def test_manual_ioc_crud_and_analyst_verdict_wins(client, monkeypatch):
    h = _signup(client, "crud@example.com")
    r = client.post("/api/v1/threat-intel/iocs", json={"value": "hxxp://phish[.]example/login", "verdict": "malicious",
                                                       "tags": "Phishing, Campaign X", "on_watchlist": True}, headers=h)
    assert r.status_code == 201, r.text
    ioc = r.json()
    assert ioc["ioc_type"] == "url" and ioc["value"] == "http://phish.example/login"
    assert ioc["tags"] == ["phishing", "campaign-x"] and ioc["source"] == "manual"
    assert client.post("/api/v1/threat-intel/iocs", json={"value": "http://phish.example/login"},
                       headers=h).status_code == 409
    never = client.post("/api/v1/threat-intel/iocs", json={"value": "abc.example", "verdict": "clean",
                                                           "expires_in_days": 0}, headers=h).json()
    assert never["expires_at"] is None

    # A lookup saying clean does not override the analyst's malicious verdict.
    FakeProviders(monkeypatch, vt=_resp(200, VT_CLEAN))
    rc = client.post(f"/api/v1/threat-intel/iocs/{ioc['id']}/recheck", headers=h)
    assert rc.status_code == 201
    after = client.get(f"/api/v1/threat-intel/iocs/{ioc['id']}", headers=h).json()
    assert after["verdict"] == "malicious" and after["last_checked_at"] and after["last_lookup_id"] == rc.json()["id"]

    r = client.patch(f"/api/v1/threat-intel/iocs/{ioc['id']}",
                     json={"verdict": "clean", "on_watchlist": False, "expires_in_days": 7}, headers=h)
    assert r.json()["verdict"] == "clean" and not r.json()["on_watchlist"]
    assert client.delete(f"/api/v1/threat-intel/iocs/{ioc['id']}", headers=h).status_code == 204
    assert client.get(f"/api/v1/threat-intel/iocs/{ioc['id']}", headers=h).status_code == 404
    db = TestingSessionLocal()
    actions = {a.action for a in db.query(AuditLog)}
    assert {"intel.ioc_created", "intel.ioc_updated", "intel.ioc_deleted"} <= actions
    db.close()


def test_lookup_updates_lookup_sourced_ioc(client, monkeypatch):
    h = _signup(client, "relook@example.com")
    FakeProviders(monkeypatch, vt=_resp(200, VT_BAD))
    _lookup(client, h, "domain", "flip.example")
    FakeProviders(monkeypatch, vt=_resp(200, VT_CLEAN))
    ioc = client.get("/api/v1/threat-intel/iocs", headers=h).json()["items"][0]
    assert ioc["source"] == "lookup" and ioc["verdict"] == "malicious"
    assert client.post("/api/v1/threat-intel/iocs/00000000-0000-0000-0000-000000000000/recheck",
                       headers=h).status_code == 404
    # Within the hour the cached malicious answer is reused; clear the cache to see the new verdict.
    from tests.conftest import fake_redis
    assert client.post(f"/api/v1/threat-intel/iocs/{ioc['id']}/recheck", headers=h).json()["verdict"] == "malicious"
    fake_redis._store.clear()
    rc = client.post(f"/api/v1/threat-intel/iocs/{ioc['id']}/recheck", headers=h)
    assert rc.json()["verdict"] == "clean"
    assert client.get(f"/api/v1/threat-intel/iocs/{ioc['id']}", headers=h).json()["verdict"] == "clean"


def test_bulk_import_filters_summary_and_export(client):
    h = _signup(client, "import@example.com")
    text = """# campaign x
    hxxp://bad[.]example/a.exe, 203.0.113.9 ; evil(.)example  # trailing comment
    d41d8cd98f00b204e9800998ecf8427e
    not_valid!! 203.0.113.9
    =cmd|calc.example
    """
    r = client.post("/api/v1/threat-intel/iocs/import", json={"text": text, "verdict": "malicious", "tags": "campaign-x",
                                                              "on_watchlist": True}, headers=h)
    body = r.json()
    assert r.status_code == 200 and body["created"] == 4 and body["invalid"] == 2 and len(body["errors"]) == 2
    r = client.post("/api/v1/threat-intel/iocs/import", json={"text": "evil.example 198.51.100.1", "verdict": "suspicious",
                                                              "tags": "second"}, headers=h)
    assert (r.json()["created"], r.json()["updated"]) == (1, 1)

    get = lambda **p: client.get("/api/v1/threat-intel/iocs", params=p, headers=h).json()
    assert get()["total"] == 5
    assert get(ioc_type="ip")["total"] == 2
    assert get(verdict="suspicious")["total"] == 2
    assert get(watchlist=True)["total"] == 4
    assert get(tag="campaign-x")["total"] == 4
    assert get(q="bad.example")["total"] == 1
    evil = get(q="evil.example")["items"][0]
    assert set(evil["tags"]) == {"campaign-x", "second"} and evil["on_watchlist"]

    s = client.get("/api/v1/threat-intel/iocs/summary", headers=h).json()
    assert s["total"] == 5 and s["by_verdict"] == {"malicious": 3, "suspicious": 2} and s["watchlist"] == 4
    assert s["limit"] == 1000

    db = TestingSessionLocal()
    row = db.query(Ioc).filter(Ioc.value == "198.51.100.1").first()
    row.expires_at = datetime.now(timezone.utc) - timedelta(hours=1)
    row.description = "=HYPERLINK(\"http://x\")"
    db.commit()
    db.close()
    assert get(state="expired")["total"] == 1 and get(state="active")["total"] == 4
    csv = client.get("/api/v1/threat-intel/iocs/export.csv", headers=h)
    assert csv.status_code == 200 and "text/csv" in csv.headers["content-type"]
    assert "'=HYPERLINK" in csv.text and "evil.example" in csv.text

    assert client.post("/api/v1/threat-intel/iocs/import", json={"text": " ".join(f"10.0.{i // 250}.{i % 250}" for i in range(1001))},
                       headers=h).status_code == 413


def test_ioc_plan_limit(client, monkeypatch):
    h = _signup(client, "iocplan@example.com")
    free = plans.PLANS["free"]
    monkeypatch.setitem(plans.PLANS, "free", plans.Plan(**{**free.__dict__, "max_iocs": 2}))
    r = client.post("/api/v1/threat-intel/iocs/import", json={"text": "a.example b.example c.example"}, headers=h)
    assert r.status_code == 402
    client.post("/api/v1/threat-intel/iocs/import", json={"text": "a.example b.example"}, headers=h)
    assert client.post("/api/v1/threat-intel/iocs", json={"value": "c.example"}, headers=h).status_code == 402
    # A malicious lookup still succeeds when the store is full; it just is not tracked.
    FakeProviders(monkeypatch, vt=_resp(200, VT_BAD))
    assert _lookup(client, h, "domain", "d.example").status_code == 201
    assert client.get("/api/v1/threat-intel/iocs", headers=h).json()["total"] == 2


def test_ioc_permissions_and_isolation(client):
    ha = _signup(client, "perma@example.com")
    hb = _signup(client, "permb@example.com")
    ioc = client.post("/api/v1/threat-intel/iocs", json={"value": "iso.example"}, headers=ha).json()
    assert client.get(f"/api/v1/threat-intel/iocs/{ioc['id']}", headers=hb).status_code == 404
    assert client.patch(f"/api/v1/threat-intel/iocs/{ioc['id']}", json={"verdict": "clean"}, headers=hb).status_code == 404
    assert client.delete(f"/api/v1/threat-intel/iocs/{ioc['id']}", headers=hb).status_code == 404
    assert client.get("/api/v1/threat-intel/iocs", headers=hb).json()["total"] == 0

    set_org_role("perma@example.com", "auditor")
    assert client.get("/api/v1/threat-intel/iocs", headers=ha).status_code == 200
    assert client.post("/api/v1/threat-intel/iocs", json={"value": "x.example"}, headers=ha).status_code == 403
    assert client.post(f"/api/v1/threat-intel/iocs/{ioc['id']}/recheck", headers=ha).status_code == 403
    set_org_role("perma@example.com", "incident_responder")
    assert client.post("/api/v1/threat-intel/iocs", json={"value": "x.example"}, headers=ha).status_code == 201
    set_org_role("perma@example.com", "viewer")
    assert client.get("/api/v1/threat-intel/iocs", headers=ha).status_code == 403


def test_lookup_stored_providers_are_json(client, monkeypatch):
    h = _signup(client, "json@example.com")
    FakeProviders(monkeypatch, vt=_resp(200, VT_BAD))
    _lookup(client, h, "hash", "d41d8cd98f00b204e9800998ecf8427e")
    from app.models.threat_intel import ThreatLookup
    db = TestingSessionLocal()
    row = db.query(ThreatLookup).first()
    data = json.loads(row.providers)
    assert {d["provider"] for d in data} == {"virustotal", "otx", "urlhaus"} and row.confidence == "medium"
    db.close()
