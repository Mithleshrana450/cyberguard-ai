"""
Built-in SIEM detection rules (Phase 4.3).

Rules are declarative data, validated at import time, evaluated by
siem_detect.py. Rule types:
  match     - every event matching `where` raises/updates an alert
  threshold - >= `count` matching events per `group_by` within `window` seconds
  distinct  - >= `count` distinct values of `distinct` per group within `window`
  sequence  - >= `count` events matching `first` followed by one matching `then`
              for the same group within `window`
  system    - raised by the platform itself, not by events (e.g. an endpoint that stopped reporting)
  ioc       - event values (IPs, domain, file hash) found in the organization's own
              indicator store: malicious or watchlisted, not expired, not allowlisted (never invented)
`where` maps a normalized field to a value or list of allowed values. The
special key `src_internal` matches whether src_ip is a private/internal address. The
special key `domain_looks_generated` matches DNS names whose longest label is
long, high-entropy AND has a machine-like character mix (very few vowels or
several digits) - typical of malware domain generation algorithms, while
ordinary long names such as "stackoverflowcdn" are not flagged.
Alerts with the same rule and group within `suppress` seconds are merged.
"""

from __future__ import annotations

import ipaddress
import math
from collections import Counter

FAIL_LOGIN = {"category": "authentication", "action": "login", "outcome": "failure"}
OK_LOGIN = {"category": "authentication", "action": "login", "outcome": "success"}

RULES: list[dict] = [
    {
        "id": "brute_force", "type": "threshold", "severity": "high",
        "name": "Brute-force login attempts",
        "description": "10 or more failed logins for the same account from the same IP within 5 minutes.",
        "where": FAIL_LOGIN, "group_by": ["src_ip", "user_name"], "count": 10, "window": 300, "suppress": 3600,
        "mitre": "T1110.001",
    },
    {
        "id": "password_spray", "type": "distinct", "severity": "high",
        "name": "Password spraying",
        "description": "Failed logins for 8 or more different accounts from the same IP within 10 minutes.",
        "where": FAIL_LOGIN, "group_by": ["src_ip"], "distinct": "user_name", "count": 8, "window": 600,
        "suppress": 3600, "mitre": "T1110.003",
    },
    {
        "id": "brute_force_success", "type": "sequence", "severity": "critical",
        "name": "Successful login after repeated failures",
        "description": "5 or more failed logins followed by a successful login for the same account and IP within 15 minutes.",
        "first": FAIL_LOGIN, "then": OK_LOGIN, "group_by": ["src_ip", "user_name"], "count": 5, "window": 900,
        "suppress": 3600, "mitre": "T1110",
    },
    {
        "id": "admin_granted", "type": "match", "severity": "high",
        "name": "Administrator rights granted",
        "description": "An account was added to an administrator group or given an administrator policy.",
        "where": {"category": "iam", "action": "admin_granted", "outcome": ["success", "unknown"]},
        "group_by": ["user_name", "host"], "suppress": 86400, "mitre": "T1098",
    },
    {
        "id": "user_created", "type": "match", "severity": "low",
        "name": "New account created",
        "description": "A new user account was created. Confirm it was expected.",
        "where": {"category": "iam", "action": "user_created", "outcome": ["success", "unknown"]},
        "group_by": ["user_name", "host"], "suppress": 86400, "mitre": "T1136",
    },
    {
        "id": "log_cleared", "type": "match", "severity": "critical",
        "name": "Audit logging cleared or stopped",
        "description": "A security log was cleared or cloud audit logging was stopped/deleted.",
        "where": {"action": "log_cleared", "outcome": ["success", "unknown"]},
        "group_by": ["host", "user_name"], "suppress": 3600, "mitre": "T1070.001",
    },
    {
        "id": "dga_domain", "type": "match", "severity": "medium",
        "name": "Algorithmically generated domain lookup",
        "description": "A DNS query for a long, high-entropy name typical of malware domain generation algorithms.",
        "where": {"category": "dns", "domain_looks_generated": True},
        "group_by": ["src_ip", "domain"], "suppress": 3600, "mitre": "T1568.002",
    },
    {
        "id": "port_scan", "type": "distinct", "severity": "medium",
        "name": "Port scan against your network",
        "description": "Firewall logs show one external address trying 25 or more different destination ports "
                       "within 2 minutes. Internet-facing firewalls see this often; check whether any attempt "
                       "was allowed.",
        "where": {"category": "network", "action": "connection", "src_internal": False}, "group_by": ["src_ip"],
        "distinct": "dst_port", "count": 25, "window": 120, "suppress": 3600, "mitre": "T1046",
    },
    {
        "id": "internal_port_scan", "type": "distinct", "severity": "high",
        "name": "Port scan from an internal host",
        "description": "Firewall logs show a device inside your network trying 25 or more different destination "
                       "ports within 2 minutes. Unless it is an authorised scanner, this can mean a compromised "
                       "machine looking for its next target (lateral movement).",
        "where": {"category": "network", "action": "connection", "src_internal": True}, "group_by": ["src_ip"],
        "distinct": "dst_port", "count": 25, "window": 120, "suppress": 3600, "mitre": "T1046",
    },
    {
        "id": "flow_scan", "type": "match", "severity": "medium", "severity_from_event": True,
        "name": "Scanning seen in network flows",
        "description": "NetFlow/IPFIX from your exporter shows one address sending small probe flows (3 packets "
                       "or fewer) to many ports of one host or to many hosts on one port within 5 minutes. "
                       "High severity when the source is inside your network.",
        "where": {"category": "network", "action": "scan_activity"}, "group_by": ["src_ip"],
        "suppress": 3600, "mitre": "T1046",
    },
    {
        "id": "large_outbound_transfer", "type": "match", "severity": "medium",
        "name": "Large outbound transfer",
        "description": "NetFlow/IPFIX shows an internal device sending more data to the internet within 5 minutes "
                       "than the threshold set for this exporter. It can be a backup or update; it can also be "
                       "data exfiltration.",
        "where": {"category": "network", "action": "large_outbound"}, "group_by": ["src_ip"],
        "suppress": 3600, "mitre": "T1048",
    },
    {
        "id": "ioc_match", "type": "ioc", "severity": "high",
        "name": "Known-malicious indicator seen",
        "description": "An IP, domain (or its subdomain) or file hash in the event is a malicious or "
                       "watchlisted indicator in your organization's Threat Intelligence list. Allowlisted "
                       "(clean) and expired indicators never alert.",
        "group_by": ["indicator"], "suppress": 3600, "mitre": "",
    },
    {
        "id": "endpoint_offline", "type": "system", "severity": "medium",
        "name": "Endpoint stopped reporting",
        "description": "An enrolled endpoint agent has not checked in for longer than its offline threshold "
                       "(5 missed heartbeats, at least 15 minutes). The machine may be off, disconnected, or "
                       "the agent may have been stopped. Checked by the scheduled maintenance tick.",
        "group_by": ["host"], "suppress": 86400, "mitre": "T1562.001",
    },
    {
        "id": "network_monitor_down", "type": "system", "severity": "high",
        "name": "Network target unreachable",
        "description": "A network monitor (ping, TCP port or SNMP) failed its configured number of consecutive "
                       "checks from the organization's collector. The device or service may be down, or the path "
                       "to it broken. Raised when the collector reports the results; one alert per outage.",
        "group_by": ["host"], "suppress": 86400, "mitre": "",
    },
    {
        "id": "network_interface_down", "type": "system", "severity": "medium",
        "name": "Watched network interface went down",
        "description": "An SNMP-polled interface marked 'alert when down' changed to operationally down while "
                       "administratively up (cable unplugged, link or peer failure). One alert per outage.",
        "group_by": ["host"], "suppress": 86400, "mitre": "",
    },
]

RULE_TYPES = {"match", "threshold", "distinct", "sequence", "ioc", "system"}
SEVERITIES = {"info", "low", "medium", "high", "critical"}


def _validate() -> dict[str, dict]:
    by_id = {}
    for r in RULES:
        assert r["id"] not in by_id, f"duplicate rule {r['id']}"
        assert r["type"] in RULE_TYPES and r["severity"] in SEVERITIES
        if r["type"] in ("threshold", "distinct", "sequence"):
            assert r["count"] >= 2 and r["window"] > 0
        if r["type"] == "distinct":
            assert r["distinct"]
        by_id[r["id"]] = r
    return by_id


RULES_BY_ID = _validate()


def label_entropy(domain: str | None) -> float:
    """Shannon entropy (bits/char) of the longest label below the TLD; 0 for short names."""
    if not domain:
        return 0.0
    label = _longest_label(domain)
    if len(label) < 12:
        return 0.0
    counts = Counter(label)
    return -sum((c / len(label)) * math.log2(c / len(label)) for c in counts.values())


def _longest_label(domain: str) -> str:
    labels = [l for l in domain.lower().split(".") if l]
    if len(labels) >= 2:
        labels = labels[:-1]
    return max(labels, key=len, default="")


def looks_generated(domain: str | None) -> bool:
    if not domain or label_entropy(domain) <= 3.5:
        return False
    label = _longest_label(domain)
    letters = [c for c in label if c.isalpha()]
    vowels = sum(c in "aeiou" for c in letters)
    digits = sum(c.isdigit() for c in label)
    return digits >= 3 or (bool(letters) and vowels / len(letters) < 0.2)


# Address ranges used inside organizations. Listed explicitly: Python's `is_private` also
# includes documentation and benchmark ranges (e.g. 198.18.0.0/15), which are not internal.
INTERNAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "fc00::/7", "fe80::/10", "::1/128"))


def is_internal(ip: str | None) -> bool:
    """RFC 1918, carrier-grade NAT, loopback, link-local or IPv6 unique-local: inside an organization's network."""
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return any(addr in net for net in INTERNAL_NETWORKS if net.version == addr.version)


def matches(where: dict, event: dict) -> bool:
    for key, expected in where.items():
        if key == "src_internal":
            if not event.get("src_ip") or is_internal(event.get("src_ip")) != expected:
                return False
            continue
        if key == "domain_looks_generated":
            if looks_generated(event.get("domain")) != expected:
                return False
            continue
        value = event.get(key)
        if isinstance(expected, list):
            if value not in expected:
                return False
        elif value != expected:
            return False
    return True
