"""Phase 5.4: the figures on the dashboard, in analytics, reports and the assistant."""

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.core.tenancy import resolve_tenant
from app.models.asset import Asset, AssetStatus, AssetType
from app.models.endpoint import Device
from app.models.incident import ActionStatus, Incident, IncidentAction, IncidentSeverity, IncidentStatus
from app.models.scan import FindingSeverity, Scan, ScanFinding, FindingCategory, ScanStatus
from app.models.siem import SiemAlert, SiemAlertStatus
from app.models.user import User
from app.models.vulnerability import Vulnerability, VulnStatus
from app.services import security_metrics
from app.services.assistant_context import build_context_summary, gather_user_security_context
from tests.test_network_monitoring import API
from tests.test_notifications import _org, db, team  # noqa: F401 - fixtures

NOW = datetime.now(timezone.utc)
HOUR, DAY = timedelta(hours=1), timedelta(days=1)


def _get(client, who, period="7d"):
    r = client.get(f"{API}/dashboard/summary", params={"range": period}, headers=who[0])
    assert r.status_code == 200, r.text
    return r.json()


@pytest.fixture
def add(db, team):  # noqa: F811
    org, owner = _org(db), uuid.UUID(team["owner"][1])

    class Add:
        def save(self, row):
            db.add(row)
            db.commit()
            return row

        def alert(self, ago=HOUR, severity="high", status=SiemAlertStatus.NEW, demo=False, title="Alert"):
            return self.save(SiemAlert(organization_id=org, rule_id="r", title=title, severity=severity, status=status,
                                       dedup_key=uuid.uuid4().hex, is_demo=demo, created_at=NOW - ago))

        def vuln(self, ago=HOUR, severity=FindingSeverity.CRITICAL, status=VulnStatus.OPEN, title="Weakness", **kw):
            return self.save(Vulnerability(organization_id=org, fingerprint=uuid.uuid4().hex, title=title,
                                           severity=severity, status=status, first_seen_at=NOW - ago, **kw))

        def incident(self, ago=HOUR, severity=IncidentSeverity.HIGH, status=IncidentStatus.NEW, **kw):
            return self.save(Incident(organization_id=org, created_by=owner, title="Incident", description="d",
                                      severity=severity, status=status, created_at=NOW - ago, **kw))

        def asset(self, name="a.example", status=AssetStatus.ACTIVE):
            return self.save(Asset(organization_id=org, name=name, asset_type=AssetType.DOMAIN, identifier=name,
                                   status=status))

        def scan(self, asset, score, ago=HOUR, status=ScanStatus.COMPLETED):
            return self.save(Scan(organization_id=org, user_id=owner, asset_id=asset and asset.id,
                                  target_url=f"https://{asset.name if asset else 'old.example'}", status=status,
                                  security_score=score, started_at=NOW - ago, completed_at=NOW - ago))

    return Add()


def test_needs_sign_in_and_a_known_range(client, team):  # noqa: F811
    assert client.get(f"{API}/dashboard/summary").status_code == 401
    assert client.get(f"{API}/dashboard/summary?range=5y", headers=team["owner"][0]).status_code == 422


def test_an_empty_organization_has_no_score_instead_of_zero(client, team):  # noqa: F811
    d = _get(client, team["owner"])
    assert d["score"] == {"value": None, "sites": 0, "change": None, "lowest": None}
    assert d["attention"] == [] and len(d["trend"]) == 28 and d["counts"]["alerts"] == {"now": 0, "before": 0}


def test_one_problem_seen_by_many_scans_counts_once(client, team, db, add):  # noqa: F811
    asset = add.asset()
    for days in (3, 2, 1):
        scan = add.scan(asset, 50, ago=days * DAY)
        add.save(ScanFinding(scan_id=scan.id, category=FindingCategory.TLS, severity=FindingSeverity.CRITICAL,
                             title="t", description="d", recommendation="r"))
    v = add.vuln(3 * DAY)
    assert _get(client, team["owner"])["open"]["vulnerabilities"]["critical"] == 1
    v.status, v.resolved_at = VulnStatus.FIXED, NOW - HOUR
    db.commit()
    d = _get(client, team["owner"])
    assert d["open"]["vulnerabilities"]["critical"] == 0 and d["counts"]["fixed"]["now"] == 1 and d["attention"] == []


@pytest.mark.parametrize("period,inside,before,outside", [
    ("24h", 23 * HOUR, 25 * HOUR, 49 * HOUR), ("7d", 6 * DAY, 8 * DAY, 15 * DAY),
    ("30d", 29 * DAY, 31 * DAY, 61 * DAY), ("90d", 89 * DAY, 91 * DAY, 181 * DAY)])
def test_periods_and_the_period_before(client, team, add, period, inside, before, outside):  # noqa: F811
    for ago in (timedelta(0), inside, before, outside):
        add.alert(ago)
        add.incident(ago)
        add.vuln(ago)
    d = _get(client, team["owner"], period)
    for name in ("alerts", "incidents", "vulnerabilities"):
        assert d["counts"][name] == {"now": 2, "before": 1}
        steps = [s[name] for s in d["trend"]]
        assert sum(steps) == 2 and steps[-1] == 1
    assert len(d["trend"]) == security_metrics.RANGES[period][0]


def test_records_land_in_the_right_step(client, team, add):  # noqa: F811
    for minutes in (30, 90, 95, 23 * 60 + 30):
        add.alert(timedelta(minutes=minutes))
    steps = [s["alerts"] for s in _get(client, team["owner"], "24h")["trend"]]
    assert steps[-1] == 1 and steps[-2] == 2 and steps[0] == 1 and sum(steps) == 4


def test_demo_alerts_never_count(client, team, db, add):  # noqa: F811
    add.alert(demo=True, severity="critical")
    d = _get(client, team["owner"])
    assert d["counts"]["alerts"]["now"] == 0 and d["attention"] == [] and d["open"]["alerts"]["critical"] == 0
    head = team["owner"][0]
    assert client.get(f"{API}/reports/summary", headers=head).json()["total_alerts"] == 0
    assert client.get(f"{API}/analytics/summary", headers=head).json()["executive_summary"]["total_alerts"] == 0


def test_score_uses_the_latest_scan_of_each_active_asset(client, team, add):  # noqa: F811
    a, b, gone = add.asset("a.example"), add.asset("b.example"), add.asset("c.example", AssetStatus.INACTIVE)
    add.scan(a, 40, ago=10 * DAY)
    add.scan(a, 80, ago=DAY)
    add.scan(b, 60, ago=2 * HOUR)
    add.scan(b, None, ago=HOUR, status=ScanStatus.FAILED)
    add.scan(gone, 0)
    add.scan(None, 0)
    s = _get(client, team["owner"])["score"]
    assert s["value"] == 70 and s["sites"] == 2 and s["lowest"]["target_url"] == "https://b.example"
    assert s["change"] == 40  # only a.example had a result a week ago; the new site is not a decline
    assert _get(client, team["owner"], "24h")["score"]["change"] == 0


def test_attention_names_the_records(client, team, db, add):  # noqa: F811
    for n in range(4):
        add.vuln((n + 1) * DAY, title=f"Critical {n}")
    kev = add.vuln(severity=FindingSeverity.LOW, known_exploited=True, title="Exploited")
    add.vuln(severity=FindingSeverity.HIGH, title="Not here")
    add.alert(severity="medium")
    alert = add.alert(severity="critical")
    add.alert(severity="critical", status=SiemAlertStatus.FALSE_POSITIVE)
    late = add.incident(due_at=NOW - DAY)
    add.incident(due_at=NOW + DAY)
    add.incident(due_at=NOW - DAY, status=IncidentStatus.RESOLVED)
    for host, ago in (("pc-off", DAY), ("pc-on", timedelta(0))):
        add.save(Device(organization_id=_org(db), hostname=host, platform="linux", machine_key=uuid.uuid4().hex,
                        credential_prefix=host, credential_hash=uuid.uuid4().hex, last_seen_at=datetime.now(timezone.utc) - ago))
    groups = {g["kind"]: g for g in _get(client, team["owner"])["attention"]}
    assert set(groups) == {"critical_vulnerabilities", "serious_alerts", "overdue_incidents", "offline_devices"}
    vulns = groups["critical_vulnerabilities"]
    assert vulns["count"] == 5 and len(vulns["items"]) == 3 and vulns["items"][0]["id"] == str(kev.id)
    assert vulns["items"][1]["title"] == "Critical 3"  # then the oldest
    assert [i["id"] for i in groups["serious_alerts"]["items"]] == [str(alert.id)]
    assert [i["id"] for i in groups["overdue_incidents"]["items"]] == [str(late.id)]
    assert [i["title"] for i in groups["offline_devices"]["items"]] == ["pc-off"]


def test_approvals_are_only_those_this_person_may_decide(client, team, db, add):  # noqa: F811
    org, ana = _org(db), uuid.UUID(team["ana"][1])
    incident = add.incident(close_requested_by=ana, close_requested_at=NOW)
    for kind, by in (("firewall_block", "ana"), ("suspend_member", "ana"), ("firewall_block", "mgr")):
        add.save(IncidentAction(organization_id=org, incident_id=incident.id, kind=kind, target="x", reason="r",
                                status=ActionStatus.PENDING, requested_by=uuid.UUID(team[by][1])))
    count = lambda who: {g["kind"]: g["count"] for g in _get(client, team[who])["attention"]}.get("approvals")  # noqa: E731
    assert count("owner") == 4
    assert count("mgr") == 2  # not their own request, and suspending members is not for this role
    assert count("ana") is None and count("vic") is None


def test_each_role_sees_only_its_modules_and_never_a_false_zero(client, team, add):  # noqa: F811
    add.alert(severity="critical")
    add.vuln()
    d = _get(client, team["vic"])  # a viewer reads scans, vulnerabilities and incidents
    assert d["counts"]["alerts"] is None and d["open"]["alerts"] is None and d["trend"][0]["alerts"] is None
    assert d["counts"]["vulnerabilities"]["now"] == 1 and d["score"] is not None
    assert {g["kind"] for g in d["attention"]} == {"critical_vulnerabilities"}
    report = client.get(f"{API}/reports/summary", headers=team["vic"][0]).json()
    assert report["total_alerts"] is None and report["recent_alerts"] == []


def test_analytics_hides_modules_the_role_cannot_read(client, team, db, add):  # noqa: F811
    from tests.conftest import set_org_role

    add.alert()
    add.incident()
    set_org_role("nt-owner@example.com", "vulnerability_manager")
    a = client.get(f"{API}/analytics/summary", headers=team["owner"][0]).json()
    assert a["alert_trend"] is None and a["phishing_risk_distribution"] is None
    assert a["executive_summary"]["total_alerts"] is None and a["executive_summary"]["total_incidents"] == 1


def test_analytics_totals_match_the_chosen_days(client, team, add):  # noqa: F811
    add.alert(2 * DAY)
    add.alert(20 * DAY)
    add.incident(DAY, status=IncidentStatus.CLOSED)
    add.incident(20 * DAY)
    head = team["owner"][0]
    for days, alerts, rate in ((7, 1, 100), (30, 2, 50)):
        a = client.get(f"{API}/analytics/summary?days={days}", headers=head).json()
        assert a["executive_summary"]["total_alerts"] == alerts == sum(d["count"] for d in a["alert_trend"])
        assert a["alert_severity_distribution"] == {"high": alerts}
        assert a["executive_summary"]["incident_resolution_rate_percent"] == rate


def test_reports_contain_the_real_alerts_and_full_totals(client, team, add, db):  # noqa: F811
    db.add_all([SiemAlert(organization_id=_org(db), rule_id="r", title=f"Attack {n}", severity="high",
                          dedup_key=str(n), src_ip="203.0.113.9") for n in range(105)])
    db.commit()
    add.alert(status=SiemAlertStatus.RESOLVED, title="Handled")
    head = team["owner"][0]
    summary = client.get(f"{API}/reports/summary", headers=head).json()
    assert summary["total_alerts"] == 106 and summary["unresolved_alerts"] == 105
    csv = client.get(f"{API}/reports/csv/alerts", headers=head).text
    assert "Attack" in csv and "203.0.113.9" in csv
    assert client.get(f"{API}/reports/pdf", headers=head).content.startswith(b"%PDF")
    assert client.get(f"{API}/reports/pdf", headers=team["ana"][0]).status_code == 200


def test_the_assistant_gets_the_same_figures(client, team, db, add):  # noqa: F811
    add.alert()
    add.vuln()
    add.scan(add.asset(), 80)
    owner = db.query(User).filter_by(email="nt-owner@example.com").one()
    text = build_context_summary(gather_user_security_context(db, resolve_tenant(db, owner, None)))
    assert "Open SIEM alerts: 1" in text and "Open critical vulnerabilities: 1" in text and "80/100" in text
    viewer = db.query(User).filter_by(email="nt-vic@example.com").one()
    org = _org(db)
    text = build_context_summary(gather_user_security_context(db, resolve_tenant(db, viewer, org)))
    assert "SIEM" not in text and "Open critical vulnerabilities: 1" in text
