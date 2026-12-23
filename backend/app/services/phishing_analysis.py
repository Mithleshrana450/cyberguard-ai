"""
Pure phishing heuristic functions - same pattern as scan_analysis.py
(Module 3): take plain data in, return plain data out, no network calls.
This is what makes it possible to unit test "does this correctly flag an
IP-address URL as suspicious" without ever making an HTTP request.
"""

from dataclasses import dataclass
from urllib.parse import parse_qs, urlsplit

from app.services.lookalike import display_host, find_lookalike, is_ip, normalize_host

KNOWN_URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
}

@dataclass
class Finding:
    severity: str  # "critical" | "high" | "medium" | "low"
    title: str
    description: str
    category: str = "link"  # sender | authentication | link | attachment | content | intel


def split_url(url: str):
    """urlsplit that returns None instead of raising on malformed URLs."""
    try:
        parts = urlsplit(url.strip())
        return parts if parts.hostname else None
    except ValueError:
        return None


def url_host(url: str) -> str:
    parts = split_url(url)
    return normalize_host(parts.hostname) if parts else ""


def unwrap_url(url: str) -> tuple[str, str | None]:
    """(real destination, wrapper name) for links rewritten by a mail filter or search redirect."""
    parts = split_url(url)
    if not parts:
        return url, None
    host = parts.hostname.lower()
    key, name = None, None
    if host.endswith(".safelinks.protection.outlook.com"):
        key, name = "url", "Microsoft Safe Links"
    elif host in ("www.google.com", "google.com") and parts.path == "/url":
        key, name = ("q" if "q=" in parts.query else "url"), "Google redirect"
    if key:
        target = parse_qs(parts.query).get(key, [""])[0]
        if target.lower().startswith(("http://", "https://")):
            return target, name
    return url, None


def lookalike_finding(host: str, own_domains=(), subject: str = "Domain", category: str = "link") -> Finding | None:
    match = find_lookalike(host, own_domains)
    if match is None:
        return None
    shown = display_host(host)
    name = f"'{shown}'" + (f" (written {host})" if shown != host else "")
    if match.own:
        severity = "critical" if match.kind in ("characters", "typo") else "high"
        return Finding(severity, f"{subject} imitates your organization's domain",
                       f"{name} is not yours but resembles your verified domain '{match.target}': "
                       f"{match.explanation}.", category)
    severity = "medium" if match.kind == "embedded" else "critical"
    return Finding(severity, f"{subject} closely resembles a well-known brand",
                   f"{name} resembles '{match.target}' but is not that domain: {match.explanation}.", category)


def analyze_url(url: str, own_domains=()) -> list[Finding]:
    """Checks the text of a URL only; nothing is requested."""
    findings: list[Finding] = []
    parts = split_url(url)
    if parts is None:
        return [Finding("low", "Link could not be read",
                        "The address is malformed, so its destination could not be checked.")]
    host = normalize_host(parts.hostname)

    if is_ip(host):
        findings.append(
            Finding(
                "high",
                "URL uses a raw IP address instead of a domain",
                f"The link points directly to an IP address ({host}) rather than a domain name. "
                "Legitimate sites almost never do this - it's a common way to avoid domain-based "
                "reputation blocklists.",
            )
        )

    if "@" in parts.netloc:
        findings.append(
            Finding(
                "critical",
                "URL contains an '@' symbol trick",
                "Everything before the '@' is ignored by the browser, so the link can look like it goes to a "
                f"trusted site. It actually goes to '{host}'.",
            )
        )

    if host in KNOWN_URL_SHORTENERS:
        findings.append(
            Finding(
                "medium",
                "URL uses a link-shortening service",
                f"'{host}' is a URL shortener - the real destination is hidden until the link "
                "is clicked, a common tactic to bypass a quick visual check of where a link leads.",
            )
        )

    if host.startswith("xn--") or ".xn--" in host:
        findings.append(
            Finding(
                "high",
                "URL uses Punycode (possible homograph attack)",
                f"The browser may show this domain as '{display_host(host)}'. Letters from other alphabets can "
                "make a domain look like one you trust.",
            )
        )

    lookalike = lookalike_finding(host, own_domains)
    if lookalike:
        findings.append(lookalike)

    segments = len(host.split("."))
    if segments > 4 and not is_ip(host):
        findings.append(
            Finding(
                "low",
                "URL has an unusually high number of subdomains",
                f"'{host}' has {segments} domain segments - excessive subdomains are "
                "sometimes used to bury the real destination or exploit lazy URL-preview parsing.",
            )
        )

    return findings


def merge_findings(findings: list[Finding]) -> list[Finding]:
    """One entry per title, so ten similar links do not count as ten problems."""
    merged: dict[str, Finding] = {}
    extra: dict[str, int] = {}
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    for f in findings:
        seen = merged.get(f.title)
        if seen is None:
            merged[f.title] = f
        elif seen != f:
            extra[f.title] = extra.get(f.title, 0) + 1
            if order[f.severity] < order[seen.severity]:
                merged[f.title] = f
    out = [Finding(f.severity, f.title, f.description + (f" (+{extra[t]} more like this)" if t in extra else ""),
                   f.category) for t, f in merged.items()]
    return sorted(out, key=lambda f: order[f.severity])


def compute_risk_score(findings: list[Finding]) -> int:
    weights = {"critical": 40, "high": 25, "medium": 12, "low": 5}
    score = sum(weights.get(f.severity, 0) for f in findings)
    return min(100, score)


def risk_level_from_score(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 40:
        return "high"
    if score >= 15:
        return "medium"
    return "low"
