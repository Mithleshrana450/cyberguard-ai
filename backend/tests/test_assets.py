"""Phase 3.4: Asset Intelligence, ownership verification and the scanner gate."""

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

from app.models.admin import AuditLog
from app.models.asset import (
    Asset,
    AssetEnvironment,
    AssetType,
    AssetVerification,
    VerificationMethod,
)
from app.services import asset_service
from app.services.asset_analysis import (
    InvalidAssetError,
    compute_asset_risk,
    host_is_covered,
    normalize_identifier,
    normalize_tags,
)
from tests.conftest import TestingSessionLocal, make_verified_asset, scan_body, set_org_role

PASSWORD = "StrongPass123"


def _signup(client, email):
    client.post("/api/v1/auth/register", json={"email": email, "password": PASSWORD, "full_name": "T"})
    tok = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD}).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def _create(client, h, asset_type="domain", identifier="example.com", **kw):
    return client.post("/api/v1/assets", json={"asset_type": asset_type, "identifier": identifier, **kw}, headers=h)


def _resp(status_code=200, headers=None, text=""):
    m = MagicMock()
    m.status_code = status_code
    m.headers = headers or {}
    m.text = text
    return m


@pytest.fixture
def owner(client):
    return _signup(client, "owner@assets.example.com")


# --------------------------------------------------------------------------
# pure helpers
# --------------------------------------------------------------------------

@pytest.mark.parametrize(
    "atype,raw,ident,host",
    [
        (AssetType.DOMAIN, "Example.COM.", "example.com", "example.com"),
        (AssetType.DOMAIN, "https://www.example.com/path", "www.example.com", "www.example.com"),
        (AssetType.SUBDOMAIN, "api.example.com", "api.example.com", "api.example.com"),
        (AssetType.WEB_APPLICATION, "https://app.example.com:8443/portal/", "https://app.example.com:8443/portal",
         "app.example.com"),
        (AssetType.WEB_APPLICATION, "app.example.com", "https://app.example.com", "app.example.com"),
        (AssetType.DOMAIN, "bücher.example", "xn--bcher-kva.example", "xn--bcher-kva.example"),
        (AssetType.IP_ADDRESS, " 203.0.113.7 ", "203.0.113.7", "203.0.113.7"),
        (AssetType.IP_RANGE, "203.0.113.9/24", "203.0.113.0/24", None),
        (AssetType.CLOUD_ACCOUNT, "aws:123456789012", "aws:123456789012", None),
    ],
)
def test_normalize_identifier(atype, raw, ident, host):
    assert normalize_identifier(atype, raw) == (ident, host)


@pytest.mark.parametrize(
    "atype,raw",
    [
        (AssetType.DOMAIN, "localhost"),
        (AssetType.DOMAIN, "exa mple.com"),
        (AssetType.DOMAIN, "-bad-.com"),
        (AssetType.DOMAIN, "10.0.0.1"),
        (AssetType.DOMAIN, "ftp://example.com"),
        (AssetType.WEB_APPLICATION, "https://user:pw@example.com"),
        (AssetType.IP_ADDRESS, "999.1.1.1"),
        (AssetType.IP_RANGE, "not-a-cidr"),
        (AssetType.DOMAIN, ""),
    ],
)
def test_normalize_identifier_rejects(atype, raw):
    with pytest.raises(InvalidAssetError):
        normalize_identifier(atype, raw)


def test_normalize_tags():
    assert normalize_tags("Prod, PCI DSS,prod, ,web") == "prod,pci-dss,web"
    with pytest.raises(InvalidAssetError):
        normalize_tags("<script>")
    with pytest.raises(InvalidAssetError):
        normalize_tags(",".join(f"t{i}" for i in range(21)))


def test_host_coverage_rules():
    dns, http = VerificationMethod.DNS_TXT, VerificationMethod.HTTP_FILE
    assert host_is_covered("example.com", "example.com", AssetType.DOMAIN, http)
    assert host_is_covered("shop.example.com", "example.com", AssetType.DOMAIN, dns)
    assert not host_is_covered("shop.example.com", "example.com", AssetType.DOMAIN, http)  # file proves 1 host
    assert not host_is_covered("shop.example.com", "example.com", AssetType.SUBDOMAIN, dns)
    assert not host_is_covered("evilexample.com", "example.com", AssetType.DOMAIN, dns)
    assert not host_is_covered("example.com.evil.net", "example.com", AssetType.DOMAIN, dns)
    assert not host_is_covered("example.com", None, AssetType.DOMAIN, dns)


def test_risk_score_is_none_without_scan_data():
    assert compute_asset_risk(None, 5, AssetEnvironment.PRODUCTION) is None
    assert compute_asset_risk([], 5, AssetEnvironment.PRODUCTION) == 0
    assert compute_asset_risk(["critical", "high"], 5, AssetEnvironment.PRODUCTION) == 60
    assert compute_asset_risk(["critical", "high"], 1, AssetEnvironment.PRODUCTION) == 36
    assert compute_asset_risk(["critical", "high"], 5, AssetEnvironment.STAGING) == 48
    assert compute_asset_risk(["critical"] * 9, 5, AssetEnvironment.PRODUCTION) == 100


# --------------------------------------------------------------------------
# CRUD, RBAC, isolation
# --------------------------------------------------------------------------

def test_create_list_get_update_delete(client, owner):
    r = _create(client, owner, name="Main site", criticality=5, tags="prod, web")
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["verification_status"] == "unverified" and a["scannable"] is False
    assert a["risk_score"] is None and a["tags"] == ["prod", "web"]

    assert _create(client, owner, identifier="EXAMPLE.com").status_code == 409
    assert _create(client, owner, identifier="bad host").status_code == 422
    assert _create(client, owner, criticality=6).status_code == 422

    assert [x["id"] for x in client.get("/api/v1/assets", headers=owner).json()] == [a["id"]]
    assert client.get("/api/v1/assets?q=main", headers=owner).json()[0]["id"] == a["id"]
    assert client.get("/api/v1/assets?verification=verified", headers=owner).json() == []

    u = client.patch(f"/api/v1/assets/{a['id']}", json={"criticality": 2, "status": "inactive"}, headers=owner)
    assert u.status_code == 200 and u.json()["criticality"] == 2
    events = [h["event"] for h in client.get(f"/api/v1/assets/{a['id']}/history", headers=owner).json()]
    assert events == ["updated", "created"]

    assert client.delete(f"/api/v1/assets/{a['id']}", headers=owner).status_code == 204
    assert client.get(f"/api/v1/assets/{a['id']}", headers=owner).status_code == 404


def test_changing_identifier_resets_verification(client, owner):
    asset_id = make_verified_asset(client, owner)
    r = client.patch(f"/api/v1/assets/{asset_id}", json={"identifier": "other.example.com"}, headers=owner).json()
    assert r["verification_status"] == "unverified" and r["verified_at"] is None and r["scannable"] is False


def test_viewer_can_read_but_not_manage(client, owner):
    asset_id = _create(client, owner).json()["id"]
    set_org_role("owner@assets.example.com", "viewer")
    assert client.get("/api/v1/assets", headers=owner).status_code == 200
    assert _create(client, owner, identifier="x.example.com").status_code == 403
    assert client.patch(f"/api/v1/assets/{asset_id}", json={"criticality": 1}, headers=owner).status_code == 403
    assert client.post(f"/api/v1/assets/{asset_id}/verification", json={"method": "dns_txt"},
                       headers=owner).status_code == 403


def test_assets_are_tenant_isolated(client, owner):
    asset_id = _create(client, owner).json()["id"]
    other = _signup(client, "other@tenant.example.com")
    assert client.get("/api/v1/assets", headers=other).json() == []
    assert client.get(f"/api/v1/assets/{asset_id}", headers=other).status_code == 404
    assert client.patch(f"/api/v1/assets/{asset_id}", json={"name": "x"}, headers=other).status_code == 404
    assert client.delete(f"/api/v1/assets/{asset_id}", headers=other).status_code == 404
    assert client.get(f"/api/v1/assets/{asset_id}/history", headers=other).status_code == 404
    assert client.post(f"/api/v1/assets/{asset_id}/verification", json={"method": "dns_txt"},
                       headers=other).status_code == 404
    # the same identifier is allowed in another organization
    assert _create(client, other).status_code == 201


def test_department_and_owner_must_belong_to_org(client, owner):
    other = _signup(client, "o2@tenant.example.com")
    dept = client.post("/api/v1/organizations/current/departments", json={"name": "IT"}, headers=other).json()
    other_uid = client.get("/api/v1/auth/me", headers=other).json()["id"]
    assert _create(client, owner, department_id=dept["id"]).status_code == 400
    assert _create(client, owner, owner_user_id=other_uid).status_code == 400


# --------------------------------------------------------------------------
# CSV import
# --------------------------------------------------------------------------

CSV = (
    "name,asset_type,identifier,environment,criticality,tags\n"
    "Site,domain,example.org,production,5,prod\n"
    "API,api,https://api.example.org/v1,staging,4,\n"
    "Dup,domain,EXAMPLE.org,production,3,\n"
    "Bad,domain,not a host,production,3,\n"
    "BadType,spaceship,x,production,3,\n"
    "BadCrit,ip_address,203.0.113.5,production,9,\n"
)


def _upload(client, h, content, dry_run=False):
    return client.post(f"/api/v1/assets/import?dry_run={'true' if dry_run else 'false'}",
                       files={"file": ("assets.csv", content.encode(), "text/csv")}, headers=h)


def test_csv_import_dry_run_then_real(client, owner):
    dry = _upload(client, owner, CSV, dry_run=True).json()
    assert dry["dry_run"] and dry["created"] == 2 and len(dry["errors"]) == 4
    assert client.get("/api/v1/assets", headers=owner).json() == []

    real = _upload(client, owner, CSV).json()
    assert real["created"] == 2
    assert {e["row"] for e in real["errors"]} == {4, 5, 6, 7}
    assert len(client.get("/api/v1/assets", headers=owner).json()) == 2


def test_csv_import_validation(client, owner):
    assert _upload(client, owner, "name,identifier\nx,example.com\n").status_code == 400  # no asset_type
    big = "asset_type,identifier\n" + "".join(f"domain,h{i}.example.com\n" for i in range(501))
    assert _upload(client, owner, big).status_code == 400
    assert _upload(client, owner, "a" * (300 * 1024)).status_code == 413


# --------------------------------------------------------------------------
# verification
# --------------------------------------------------------------------------

def test_dns_verification_flow(client, owner, monkeypatch):
    asset_id = _create(client, owner).json()["id"]
    started = client.post(f"/api/v1/assets/{asset_id}/verification", json={"method": "dns_txt"}, headers=owner)
    assert started.status_code == 201
    ins = started.json()["challenge"]["instructions"]
    assert ins["record_name"] == "_cyberguard-verification.example.com"
    assert ins["record_value"].startswith("cyberguard-verification=")
    assert started.json()["asset"]["verification_status"] == "pending"

    monkeypatch.setattr(asset_service, "_resolve_txt", lambda name: ["cyberguard-verification=wrong"])
    miss = client.post(f"/api/v1/assets/{asset_id}/verification/check", headers=owner).json()
    assert miss["verified"] is False and "not found" in miss["challenge"]["last_error"]

    queried = []
    monkeypatch.setattr(asset_service, "_resolve_txt", lambda name: queried.append(name) or [ins["record_value"]])
    ok = client.post(f"/api/v1/assets/{asset_id}/verification/check", headers=owner).json()
    assert ok["verified"] is True and queried == ["_cyberguard-verification.example.com"]
    assert ok["asset"]["verification_status"] == "verified" and ok["asset"]["scannable"] is True

    db = TestingSessionLocal()
    assert db.query(AuditLog).filter(AuditLog.action == "asset.verified").count() == 1
    db.close()

    revoked = client.delete(f"/api/v1/assets/{asset_id}/verification", headers=owner).json()
    assert revoked["verification_status"] == "unverified" and revoked["scannable"] is False


def test_http_file_verification_follows_no_redirects(client, owner, monkeypatch):
    asset_id = _create(client, owner, asset_type="subdomain", identifier="www.example.com").json()["id"]
    ch = client.post(f"/api/v1/assets/{asset_id}/verification", json={"method": "http_file"}, headers=owner).json()
    value = ch["challenge"]["instructions"]["file_contents"]
    assert ch["challenge"]["instructions"]["file_url"] == "https://www.example.com/.well-known/cyberguard-verification.txt"

    calls = []

    def redirecting(url, **kw):
        calls.append((url, kw.get("max_redirects")))
        raise asset_service.UnsafeDestinationError("Too many redirects (>0).")

    monkeypatch.setattr(asset_service, "safe_get", redirecting)
    res = client.post(f"/api/v1/assets/{asset_id}/verification/check", headers=owner).json()
    assert res["verified"] is False and "Redirects are not followed" in res["challenge"]["last_error"]
    assert all(mr == 0 for _, mr in calls)

    monkeypatch.setattr(asset_service, "safe_get", lambda url, **kw: (_resp(200, text=f"{value}\n"), []))
    ok = client.post(f"/api/v1/assets/{asset_id}/verification/check", headers=owner).json()
    assert ok["verified"] is True and ok["asset"]["verification_method"] == "http_file"


def test_verification_rejects_unsupported_types_and_methods(client, owner):
    cloud = _create(client, owner, asset_type="cloud_account", identifier="aws:1234").json()["id"]
    assert client.post(f"/api/v1/assets/{cloud}/verification", json={"method": "dns_txt"},
                       headers=owner).status_code == 400
    ip = _create(client, owner, asset_type="ip_address", identifier="203.0.113.10").json()["id"]
    assert client.post(f"/api/v1/assets/{ip}/verification", json={"method": "dns_txt"},
                       headers=owner).status_code == 400
    assert client.post(f"/api/v1/assets/{ip}/verification", json={"method": "http_file"},
                       headers=owner).status_code == 201
    assert client.post(f"/api/v1/assets/{cloud}/verification/check", headers=owner).status_code == 400


def test_expired_and_exhausted_challenges(client, owner, monkeypatch):
    asset_id = _create(client, owner).json()["id"]
    client.post(f"/api/v1/assets/{asset_id}/verification", json={"method": "dns_txt"}, headers=owner)
    db = TestingSessionLocal()
    db.query(AssetVerification).update({"expires_at": datetime.now(timezone.utc) - timedelta(minutes=1)})
    db.commit()
    db.close()
    assert client.post(f"/api/v1/assets/{asset_id}/verification/check", headers=owner).status_code == 400

    client.post(f"/api/v1/assets/{asset_id}/verification", json={"method": "dns_txt"}, headers=owner)
    db = TestingSessionLocal()
    db.query(AssetVerification).filter(AssetVerification.status == "pending").update(
        {"attempts": asset_service.MAX_CHECK_ATTEMPTS})
    db.commit()
    db.close()
    assert client.post(f"/api/v1/assets/{asset_id}/verification/check", headers=owner).status_code == 429


# --------------------------------------------------------------------------
# scanner gate
# --------------------------------------------------------------------------

def _scan(client, h, body):
    return client.post("/api/v1/scanner/scans", json=body, headers=h)


@patch("app.services.scanner_service.requests.get")
def test_scanner_gate_refusals(mock_get, client, owner):
    unverified = _create(client, owner, identifier="unverified.example.com").json()["id"]
    verified = make_verified_asset(client, owner, host="example.com", method="http_file")

    assert _scan(client, owner, {"target_url": "https://example.com"}).status_code == 400  # no asset
    assert _scan(client, owner, {"target_url": "https://example.com", "asset_id": verified}).status_code == 400
    assert _scan(client, owner, scan_body("https://unverified.example.com", unverified)).status_code == 403
    r = _scan(client, owner, scan_body("https://shop.example.com", verified))  # HTTP-file covers 1 host only
    assert r.status_code == 403 and "not covered" in r.json()["detail"]
    assert _scan(client, owner, scan_body("https://evil.test", verified)).status_code == 403
    assert _scan(client, owner, scan_body("https://example.com", str(uuid.uuid4()))).status_code == 404

    other = _signup(client, "thief@tenant.example.com")
    assert _scan(client, other, scan_body("https://example.com", verified)).status_code == 404
    mock_get.assert_not_called()


@patch("app.services.scanner_service.requests.get")
def test_scanner_refuses_stale_or_inactive_assets(mock_get, client, owner):
    asset_id = make_verified_asset(client, owner)
    db = TestingSessionLocal()
    db.query(Asset).update({"verified_at": datetime.now(timezone.utc) - timedelta(days=91)})
    db.commit()
    db.close()
    r = _scan(client, owner, scan_body("https://example.com", asset_id))
    assert r.status_code == 403 and "Re-verify" in r.json()["detail"]

    asset2 = make_verified_asset(client, owner, host="example.net")
    client.patch(f"/api/v1/assets/{asset2}", json={"status": "decommissioned"}, headers=owner)
    assert _scan(client, owner, scan_body("https://example.net", asset2)).status_code == 403
    mock_get.assert_not_called()


@patch("app.services.scanner_service.check_tls_certificate", return_value=[])
@patch("app.services.scanner_service.requests.get")
def test_dns_verified_domain_covers_subdomains_and_updates_risk(mock_get, _tls, client, owner):
    mock_get.return_value = _resp(200, {})  # no security headers -> findings
    asset_id = make_verified_asset(client, owner, host="example.com", method="dns_txt", criticality=5)
    r = _scan(client, owner, scan_body("https://shop.example.com/login", asset_id))
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["asset_id"] == asset_id and body["status"] == "completed" and body["findings"]

    asset = client.get(f"/api/v1/assets/{asset_id}", headers=owner).json()
    assert asset["risk_score"] is not None and asset["risk_score"] > 0 and asset["last_scanned_at"]
    db = TestingSessionLocal()
    started = db.query(AuditLog).filter(AuditLog.action == "scan.started").all()
    db.close()
    assert len(started) == 1 and "authorization confirmed" in started[0].details


@patch("app.services.scanner_service.check_tls_certificate", return_value=[])
@patch("app.services.scanner_service.requests.get")
def test_scan_does_not_follow_redirect_off_the_asset(mock_get, _tls, client, owner):
    mock_get.return_value = _resp(302, {"Location": "https://third-party.example.net/"})
    asset_id = make_verified_asset(client, owner, host="example.com", method="http_file")
    body = _scan(client, owner, scan_body("https://example.com", asset_id)).json()
    assert body["status"] == "failed" and "outside the authorized asset" in body["error_message"]
    requested = [c.args[0] for c in mock_get.call_args_list]
    assert requested and all("third-party" not in u for u in requested)
