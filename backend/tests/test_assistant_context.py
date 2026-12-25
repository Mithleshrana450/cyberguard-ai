from app.services.assistant_context import build_context_summary


def test_summary_handles_no_scans_run():
    summary = build_context_summary({"score": None})
    assert "No website scans have been run yet" in summary


def test_summary_includes_scan_score_when_present():
    summary = build_context_summary({"score": 62, "scanned_sites": 2,
                                     "lowest_site": "https://example.com", "lowest_score": 40})
    assert "62/100" in summary
    assert "https://example.com" in summary


def test_missing_figures_are_left_out_instead_of_shown_as_zero():
    assert build_context_summary({}).count("\n") == 0
    assert "Open SIEM alerts: 0" in build_context_summary({"open_siem_alerts": 0})


def test_summary_reflects_real_counts():
    summary = build_context_summary(
        {
            "critical_vulnerabilities": 3,
            "open_siem_alerts": 2,
            "malicious_threat_lookups": 1,
            "risky_phishing_checks": 5,
        }
    )
    assert "Open critical vulnerabilities: 3" in summary
    assert "Open SIEM alerts: 2" in summary
    assert "Threat-intel lookups flagged malicious: 1" in summary
    assert "Phishing checks flagged high/critical risk: 5" in summary


def test_summary_omits_network_scan_line_when_none_run():
    summary = build_context_summary({})
    assert "network scan" not in summary.lower()


def test_summary_includes_network_scan_when_present():
    summary = build_context_summary(
        {"last_network_scan_hosts_up": 4, "last_network_scan_range": "172.18.0.0/28"}
    )
    assert "4 host(s)" in summary
    assert "172.18.0.0/28" in summary
