"""
DNS security checks (Phase 4.2): SPF, DMARC, CAA, DNSSEC.

Read-only lookups of public records through the system resolver - nothing
is sent to the target's servers except standard DNS queries. The pure
analysis (`analyze_dns`) is separated from the lookups (`collect_records`)
so it can be unit-tested with plain data.
"""

from __future__ import annotations

import dns.exception
import dns.resolver

from app.models.scan import FindingCategory, FindingSeverity
from app.services.scan_analysis import Finding

LOOKUP_TIMEOUT = 4.0


class DnsUnavailable(Exception):
    """The resolver could not answer (timeout/SERVFAIL). The DNS check did not run."""


def _query(name: str, rtype: str) -> list[str]:
    """Return record strings; [] when the name or record type does not exist."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = LOOKUP_TIMEOUT
    try:
        answer = resolver.resolve(name, rtype)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.resolver.NoNameservers, dns.exception.Timeout, dns.resolver.YXDOMAIN) as exc:
        raise DnsUnavailable(type(exc).__name__) from exc
    out = []
    for rdata in answer:
        if rtype == "TXT":
            out.append(b"".join(rdata.strings).decode("utf-8", "replace"))
        else:
            out.append(rdata.to_text())
    return out


def collect_records(domain: str) -> dict[str, list[str]]:
    domain = domain.strip(".").lower()
    return {
        "txt": _query(domain, "TXT"),
        "dmarc": _query(f"_dmarc.{domain}", "TXT"),
        "caa": _query(domain, "CAA"),
        "dnskey": _query(domain, "DNSKEY"),
        "mx": _query(domain, "MX"),
    }


def _f(check: str, severity: FindingSeverity, title: str, description: str, recommendation: str, cwe: str = "") -> Finding:
    return Finding(category=FindingCategory.DNS, severity=severity, title=title, description=description,
                   recommendation=recommendation, check_id=f"dns.{check}", cwe=cwe)


def analyze_dns(domain: str, records: dict[str, list[str]]) -> list[Finding]:
    findings: list[Finding] = []
    has_mx = bool(records.get("mx"))
    spf = [r for r in records.get("txt", []) if r.lower().startswith("v=spf1")]
    if not spf:
        hint = ("This domain has mail servers (MX records)" if has_mx
                else "Even a domain that sends no email")
        findings.append(_f(
            "spf_missing", FindingSeverity.MEDIUM, "No SPF record",
            f"{domain} publishes no SPF record. {hint} can be impersonated in the From address of phishing "
            "email, because receivers cannot tell which servers may send for it.",
            "Publish a TXT record listing your mail senders, e.g. 'v=spf1 include:_spf.example-provider.com -all'. "
            "For a domain that never sends mail: 'v=spf1 -all'.",
            "CWE-290",
        ))
    elif len(spf) > 1:
        findings.append(_f(
            "spf_multiple", FindingSeverity.MEDIUM, "Multiple SPF records",
            f"{domain} publishes {len(spf)} SPF records. RFC 7208 requires exactly one; receivers treat this as "
            "a permanent error, so SPF protection does not apply.",
            "Merge the records into a single 'v=spf1 ...' TXT record.",
            "CWE-290",
        ))
    else:
        terms = spf[0].lower().split()
        if "+all" in terms or "all" in terms:
            findings.append(_f(
                "spf_permissive", FindingSeverity.HIGH, "SPF record allows any sender (+all)",
                f"The SPF record '{spf[0][:200]}' authorizes every server on the internet to send mail as {domain}.",
                "End the record with '-all' (or '~all' while testing) instead of '+all'.",
                "CWE-290",
            ))
        elif "?all" in terms:
            findings.append(_f(
                "spf_neutral", FindingSeverity.LOW, "SPF record is neutral (?all)",
                "'?all' tells receivers to make no decision about unlisted senders, so spoofed mail is not rejected.",
                "Use '-all' (or '~all') once all legitimate senders are listed.",
                "CWE-290",
            ))

    dmarc = [r for r in records.get("dmarc", []) if r.lower().startswith("v=dmarc1")]
    if not dmarc:
        findings.append(_f(
            "dmarc_missing", FindingSeverity.MEDIUM, "No DMARC policy",
            f"_dmarc.{domain} has no DMARC record, so receivers have no instruction to reject mail that fails "
            "SPF/DKIM and you receive no reports about spoofing attempts.",
            "Publish 'v=DMARC1; p=none; rua=mailto:dmarc@your-domain' to start monitoring, then move to "
            "p=quarantine or p=reject.",
            "CWE-290",
        ))
    else:
        tags = {}
        for part in dmarc[0].split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                tags[k.strip().lower()] = v.strip().lower()
        if tags.get("p", "none") == "none":
            findings.append(_f(
                "dmarc_monitor_only", FindingSeverity.LOW, "DMARC policy is monitor-only (p=none)",
                "The DMARC policy asks receivers to deliver mail that fails authentication anyway.",
                "After reviewing DMARC reports, change the policy to p=quarantine and then p=reject.",
                "CWE-290",
            ))

    if not records.get("caa"):
        findings.append(_f(
            "caa_missing", FindingSeverity.LOW, "No CAA record",
            "Without a CAA record any public certificate authority may issue TLS certificates for this domain.",
            "Publish CAA records naming only the CAs you use, e.g. '0 issue \"letsencrypt.org\"'.",
            "CWE-295",
        ))

    if not records.get("dnskey"):
        findings.append(_f(
            "dnssec_missing", FindingSeverity.INFO, "DNSSEC is not enabled",
            "The zone publishes no DNSKEY records, so resolvers cannot validate that answers are authentic.",
            "Enable DNSSEC at your DNS provider and add the DS record at your registrar.",
        ))
    return findings


def check_dns(domain: str) -> list[Finding]:
    """Raises DnsUnavailable when the lookups could not be completed."""
    return analyze_dns(domain, collect_records(domain))
