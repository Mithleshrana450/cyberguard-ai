from app.services.assistant_context import figures


def _text(context):
    return [text for text, _ in figures(context)]


def test_no_scans_is_said_and_a_score_is_shown():
    assert _text({"score": None}) == ["No website scans have been run yet"]
    assert "62/100" in _text({"score": 62, "scanned_sites": 2})[0]


def test_missing_figures_are_left_out_instead_of_shown_as_zero():
    assert figures({}) == []
    assert figures({"open_siem_alerts": 0}) == [("Open SIEM alerts: 0", "siem")]


def test_every_figure_names_the_page_it_belongs_to():
    got = figures({"critical_vulnerabilities": 3, "open_siem_alerts": 2, "malicious_threat_lookups": 1,
                   "risky_phishing_checks": 5, "last_network_scan_hosts_up": 4})
    assert got == [("Open critical vulnerabilities: 3", "vulnerabilities"), ("Open SIEM alerts: 2", "siem"),
                   ("Threat-intel lookups flagged malicious: 1", "threat-intel"),
                   ("Phishing checks flagged high/critical risk: 5", "phishing"),
                   ("Devices found by the latest network scan: 4", "network")]
