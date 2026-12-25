"""Phase 5.5: security reports on screen and as PDF, CSV and JSON."""

import csv
import io
import json
import uuid
from datetime import datetime, timezone

import pytest

from app.models.admin import AuditLog
from app.models.asset import AssetStatus
from app.models.incident import IncidentSeverity, IncidentStatus
from app.models.organization import Organization
from app.models.scan import FindingSeverity
from app.models.siem import SiemAlert, SiemAlertStatus
from app.models.vulnerability import VulnStatus
from app.services import security_report, security_report_pdf
from app.services.csv_export import dicts_to_csv
from tests.test_dashboard import DAY, HOUR, NOW, add  # noqa: F401 - fixture
from tests.test_network_monitoring import API
from tests.test_notifications import _org, db, team  # noqa: F401 - fixtures

KINDS = list(security_report.KINDS)


def _preview(client, who, kind="executive", code=200, **params):
    r = client.get(f"{API}/reports/preview/{kind}", params=params, headers=who[0])
    assert r.status_code == code, r.text
    return r.json()


def _export(client, who, kind, fmt, code=200, **params):
    r = client.get(f"{API}/reports/export/{kind}/{fmt}", params=params, headers=who[0])
    assert r.status_code == code, r.text
    return r


def _figures(report):
    return {f["label"]: (f["value"], f["before"]) for f in report["figures"]}


@pytest.fixture
def pdf_text(monkeypatch):
    """The words that go into a PDF (the file itself is compressed)."""
    words, original = [], security_report_pdf.Paragraph

    def paragraph(text, style):
        words.append(text)
        return original(text, style)
    monkeypatch.setattr(security_report_pdf, "Paragraph", paragraph)
    return words


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("filled", [False, True])
def test_every_report_in_every_format(client, team, add, kind, filled):  # noqa: F811
    if filled:
        add.vuln()
        add.alert()
        add.incident()
        add.scan(add.asset(), 70)
    who = team["owner"]
    report = _preview(client, who, kind)
    for key in ("title", "organization", "created_at", "created_by", "start", "end", "how"):
        assert report[key], key
    for section in report["sections"]:
        assert sum(c["width"] for c in section["columns"]) == 174
        assert all(c["key"] in row for row in section["rows"] for c in section["columns"])
    pdf = _export(client, who, kind, "pdf")
    assert pdf.content.startswith(b"%PDF") and pdf.headers["content-type"] == "application/pdf"
    assert f'{report["filename"]}.pdf' in pdf.headers["content-disposition"]
    assert _figures(json.loads(_export(client, who, kind, "json").content)) == _figures(report)
    assert _export(client, who, kind, "csv").text.strip()


def test_figures_match_the_dashboard(client, team, add):  # noqa: F811
    for ago in (HOUR, 10 * DAY, 40 * DAY):
        add.vuln(ago)
        add.alert(ago)
        add.incident(ago)
    add.vuln(60 * DAY, status=VulnStatus.FIXED, resolved_at=NOW - DAY)
    add.scan(add.asset(), 64)
    f = _figures(_preview(client, team["owner"], period="30d"))
    d = client.get(f"{API}/dashboard/summary?range=30d", headers=team["owner"][0]).json()
    for label, name in (("New vulnerabilities", "vulnerabilities"), ("New incidents", "incidents"),
                        ("New SIEM alerts", "alerts"), ("Vulnerabilities fixed", "fixed")):
        assert f[label] == (d["counts"][name]["now"], d["counts"][name]["before"])
    assert f["Site score at the end of the period"][0] == d["score"]["value"] == 64
    assert f["Open vulnerabilities now"][0] == sum(d["open"]["vulnerabilities"].values()) == 3
    fix = _figures(_preview(client, team["owner"], "vulnerabilities"))
    assert fix["Average time to fix"][0] == 59.0


def test_a_chosen_period_includes_both_days_completely(client, team, add):  # noqa: F811
    def at(day, hour, minute=0):
        return NOW - datetime(2026, 3, day, hour, minute, tzinfo=timezone.utc)
    for moment in (at(1, 0), at(10, 23, 59), at(11, 0)):
        add.vuln(moment)
    add.vuln(NOW - datetime(2026, 2, 28, 23, 59, tzinfo=timezone.utc))
    r = _preview(client, team["owner"], "vulnerabilities", period="custom", first_day="2026-03-01",
                 last_day="2026-03-10", show="period")
    assert _figures(r)["New"] == (2, 1) and r["sections"][0]["total"] == 2
    assert r["filename"].endswith("-20260301-20260310")


def test_the_score_of_a_past_period_ignores_later_scans(client, team, add):  # noqa: F811
    asset = add.asset()
    add.scan(asset, 30, ago=20 * DAY)
    add.scan(asset, 90, ago=DAY)
    day = (NOW - 15 * DAY).date()
    r = _preview(client, team["owner"], "websites", period="custom", first_day=str(day), last_day=str(day))
    assert _figures(r)["Site score at the end of the period"][0] == 30 and r["sections"][1]["rows"][0]["score"] == 30


@pytest.mark.parametrize("first,last", [(None, None), ("2026-03-02", "2026-03-01"), ("1999-01-01", "2026-01-01"),
                                        ("2024-01-01", "2025-06-01"), ("2999-01-01", "2999-01-02"), ("0001-01-01", "0001-01-02")])
def test_impossible_periods_are_refused(client, team, first, last):  # noqa: F811
    params = {k: v for k, v in (("first_day", first), ("last_day", last)) if v}
    _preview(client, team["owner"], code=422, period="custom", **params)


def test_filters(client, team, add):  # noqa: F811
    for severity in (FindingSeverity.CRITICAL, FindingSeverity.HIGH, FindingSeverity.LOW, FindingSeverity.INFO):
        add.vuln(100 * DAY, severity=severity, title=severity.value)
    add.vuln(DAY, status=VulnStatus.VERIFIED, resolved_at=NOW, title="done")
    who = team["owner"]
    titles = lambda **p: [r["title"] for r in _preview(client, who, "vulnerabilities", **p)["sections"][0]["rows"]]  # noqa: E731
    assert titles() == ["critical", "high", "low", "info"]
    assert titles(severity="high") == ["critical", "high"] and titles(severity="critical") == ["critical"]
    assert titles(show="period") == ["done"]
    assert _figures(_preview(client, who, "vulnerabilities", severity="high"))["Open now"][0] == 2
    _preview(client, who, "vulnerabilities", code=422, severity="info' OR 1=1")
    _preview(client, who, "nothing", code=404)
    _export(client, who, "alerts", "exe", code=422)


def test_accepted_risks_are_shown_with_their_reason(client, team, add, pdf_text):  # noqa: F811
    add.vuln(status=VulnStatus.ACCEPTED_RISK, status_reason="Old printer, replaced in May")
    _export(client, team["owner"], "vulnerabilities", "pdf")
    assert "Old printer, replaced in May" in pdf_text


def test_overdue_and_people_in_incidents(client, team, add):  # noqa: F811
    add.incident(due_at=NOW - DAY, assigned_to=uuid.UUID(team["ana"][1]), severity=IncidentSeverity.CRITICAL)
    add.incident(due_at=NOW - DAY, status=IncidentStatus.CLOSED, closed_at=NOW, severity=IncidentSeverity.LOW)
    r = _preview(client, team["owner"], "incidents", show="period")
    first, second = r["sections"][0]["rows"]
    assert first["overdue"] is True and first["assigned_to"] and second["overdue"] is False
    assert _figures(r)["Overdue now"][0] == 1 and _figures(r)["Closed"][0] == 1


def test_cut_lists_say_so(client, team, db, pdf_text, monkeypatch):  # noqa: F811
    monkeypatch.setattr(security_report, "PDF_ROWS", 12)
    db.add_all([SiemAlert(organization_id=_org(db), rule_id="r", title=f"Attack {n}", severity="high",
                          dedup_key=str(n)) for n in range(120)])
    db.commit()
    who = team["owner"]
    section = _preview(client, who, "alerts")["sections"][0]
    assert (section["total"], section["shown"], len(section["rows"])) == (120, 10, 10)
    _export(client, who, "executive", "pdf")
    assert any("first 10 of 120. The separate report" in w for w in pdf_text)
    _export(client, who, "alerts", "pdf")
    assert "This list shows the first 12 of 120." in pdf_text
    rows = list(csv.DictReader(io.StringIO(_export(client, who, "alerts", "csv").text)))
    assert len(rows) == 120 and rows[0]["title"].startswith("Attack")
    old = client.get(f"{API}/reports/csv/alerts", headers=who[0]).text  # stopped at 100 without saying so
    assert len(list(csv.DictReader(io.StringIO(old)))) == 120


def test_roles_get_only_their_modules_and_are_told(client, team, db, add):  # noqa: F811
    add.alert(title="Hidden alert", severity="critical")
    vic = team["vic"]
    r = _preview(client, vic)
    assert "SIEM alerts" in r["not_included"] and "Devices" in r["not_included"]
    assert "Hidden alert" not in json.dumps(r) and "New SIEM alerts" not in _figures(r)
    _preview(client, vic, "alerts", code=403)
    kinds = {k["kind"] for k in client.get(f"{API}/reports/kinds", headers=vic[0]).json()}
    assert "alerts" not in kinds and {"executive", "vulnerabilities", "incidents", "websites"} <= kinds
    for path in ("export/executive/pdf", "export/executive/json", "pdf"):  # viewers read, but cannot download
        assert client.get(f"{API}/reports/{path}", headers=vic[0]).status_code == 403
    for path in ("kinds", "preview/executive", "export/executive/pdf"):
        assert client.get(f"{API}/reports/{path}").status_code == 401


def test_other_organizations_and_demo_data_never_appear(client, team, db, add):  # noqa: F811
    other = add.save(Organization(name="Other", slug="other-r"))
    add.save(SiemAlert(organization_id=other.id, rule_id="r", title="Foreign", severity="critical", dedup_key="f"))
    add.alert(demo=True, severity="critical", title="Demo thing")
    for kind in KINDS:
        text = _export(client, team["owner"], kind, "json").text
        assert "Foreign" not in text and "Demo thing" not in text
    assert _figures(_preview(client, team["owner"], "alerts"))["Open now"][0] == 0


def test_text_from_outside_is_only_text(client, team, db, add, pdf_text):  # noqa: F811
    title = '=HYPERLINK("http://evil.example","x")<b>&amp;<img src="file:///etc/passwd"/> \u0416'
    add.alert(title=title, severity="critical")
    add.vuln(title=title[:200], recommendation="<para>" + "long " * 5000)
    db.query(Organization).filter_by(id=_org(db)).update({"name": "R&D <i>Ltd</i> \u0939"})
    db.commit()
    who = team["owner"]
    for kind in ("executive", "alerts", "vulnerabilities"):
        assert _export(client, who, kind, "pdf").content.startswith(b"%PDF")
    assert not any("<img" in w or "<para>" in w for w in pdf_text) and any("\\u0416" in w for w in pdf_text)
    for url in ("export/alerts/csv", "csv/alerts"):
        row = next(csv.DictReader(io.StringIO(client.get(f"{API}/reports/{url}", headers=who[0]).text)))
        assert row["title"] == "'" + title
    assert dicts_to_csv([{"n": -5, "t": "+1"}]).splitlines()[1] == "-5,'+1"


def test_the_summary_in_words(client, team, add):  # noqa: F811
    empty = _preview(client, team["owner"])["summary"]
    assert empty == ["No website was scanned yet, so there is no site score.",
                     "No open vulnerability is critical or known to be used in attacks.", "0 incidents are open."]
    add.vuln()
    add.incident(due_at=NOW - DAY)
    asset = add.asset()
    add.scan(asset, 50, ago=40 * DAY)
    add.scan(asset, 80)
    assert _preview(client, team["owner"])["summary"] == [
        "Your sites score 80 out of 100, up from 50.",
        "1 vulnerability is critical or already used in attacks elsewhere. Fix these first.",
        "1 incident is open, 1 overdue."]


def test_downloads_are_in_the_audit_log(client, team, db):  # noqa: F811
    _export(client, team["owner"], "executive", "pdf")
    _export(client, team["owner"], "alerts", "csv")
    _preview(client, team["owner"], "alerts")
    details = sorted(a.details.split(" ")[0] for a in db.query(AuditLog).filter_by(action="report.exported"))
    assert details == ["csv:alerts", "pdf:executive"]


def test_inactive_sites_and_handled_alerts(client, team, add):  # noqa: F811
    add.scan(add.asset("gone.example", AssetStatus.INACTIVE), 5)
    alert = add.alert(status=SiemAlertStatus.RESOLVED)
    alert.resolved_at = NOW
    add.save(alert)
    assert _figures(_preview(client, team["owner"], "websites"))["Sites with a score"][0] == 0
    f = _figures(_preview(client, team["owner"], "alerts"))
    assert f["Open now"][0] == 0 and f["Handled"][0] == 1


def test_a_large_report_is_quick(client, team, db):  # noqa: F811
    import time

    db.add_all([SiemAlert(organization_id=_org(db), rule_id="r", title=f"Attack {n} " + "x" * 200, severity="high",
                          dedup_key=str(n), user_name="u" * 250) for n in range(400)])
    db.commit()
    start = time.perf_counter()
    _export(client, team["owner"], "alerts", "pdf")
    assert time.perf_counter() - start < 20
