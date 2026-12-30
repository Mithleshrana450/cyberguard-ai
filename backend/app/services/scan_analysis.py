"""
Pure analysis functions for the scanner.

Why these are separated from the network-fetching code (in scanner_service.py):
A function like `analyze_headers(headers: dict) -> list[Finding]` takes
plain data in and returns plain data out - no HTTP calls, no randomness,
no side effects. That makes it trivially unit-testable: we can hand it a
fake headers dict and assert exactly which findings come out, without
needing a real website to scan against. This is the same "thin routes,
fat testable services" principle from Module 1, applied one layer deeper.
"""

from dataclasses import dataclass
from urllib.parse import urlparse

from app.models.scan import FindingCategory, FindingSeverity


@dataclass
class Finding:
    category: FindingCategory
    severity: FindingSeverity
    title: str
    description: str
    recommendation: str
    # Stable id of the check (dedup key for vulnerabilities, scan diff). The
    # group before the first dot must match a group in CHECK_GROUPS.
    check_id: str = ""
    cwe: str = ""


# Check groups a scan can run. A vulnerability is only marked "no longer
# detected" when its group ran successfully in the scan.
CHECK_GROUPS = ("headers", "https", "disclosure", "robots", "tls", "tlsconfig", "dns", "fingerprint")

_HEADER_CWE = {
    "strict-transport-security": "CWE-319",
    "content-security-policy": "CWE-693",
    "x-frame-options": "CWE-1021",
}


# Each entry: (header name, severity if missing, description, recommendation)
SECURITY_HEADERS = [
    (
        "Strict-Transport-Security",
        FindingSeverity.HIGH,
        "HSTS tells browsers to always use HTTPS for this site, even if a user "
        "types 'http://' or clicks an old http link. Without it, the first "
        "request to a site can be silently downgraded to plain HTTP.",
        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' "
        "to your server's response headers.",
    ),
    (
        "Content-Security-Policy",
        FindingSeverity.MEDIUM,
        "CSP restricts which sources of scripts, styles, and other resources "
        "the browser is allowed to load, reducing the impact of injected "
        "malicious scripts (XSS).",
        "Define a Content-Security-Policy header scoped to the domains your "
        "site actually needs (scripts, styles, images, fonts).",
    ),
    (
        "X-Frame-Options",
        FindingSeverity.MEDIUM,
        "Without this header, your site can be loaded inside an invisible "
        "iframe on an attacker's page, tricking users into clicking things "
        "they can't see (clickjacking).",
        "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN', or use a CSP "
        "frame-ancestors directive.",
    ),
    (
        "X-Content-Type-Options",
        FindingSeverity.LOW,
        "Without 'nosniff', some browsers try to guess a file's type instead "
        "of trusting the declared Content-Type, which has historically "
        "enabled certain XSS techniques.",
        "Add 'X-Content-Type-Options: nosniff'.",
    ),
    (
        "Referrer-Policy",
        FindingSeverity.LOW,
        "Without this header, the full URL of the current page (which may "
        "contain sensitive query parameters) can leak to third-party sites "
        "via the Referer header when users click outbound links.",
        "Add 'Referrer-Policy: strict-origin-when-cross-origin' or stricter.",
    ),
    (
        "Permissions-Policy",
        FindingSeverity.INFO,
        "This header lets a site explicitly disable browser features it "
        "doesn't use (camera, microphone, geolocation), reducing what an "
        "attacker could abuse via injected scripts.",
        "Add a Permissions-Policy header disabling features you don't use, "
        "e.g. 'Permissions-Policy: camera=(), microphone=(), geolocation=()'.",
    ),
]


_MIN_HSTS_SECONDS = 180 * 24 * 3600


def _csp_policies(value: str) -> list[dict[str, list[str]]]:
    """A response can carry several policies (joined with commas); the browser enforces all of them."""
    policies = []
    for policy in value.split(","):
        directives: dict[str, list[str]] = {}
        for part in policy.split(";"):
            words = part.lower().split()
            if words:
                directives.setdefault(words[0], words[1:])  # a repeated directive is ignored
        if directives:
            policies.append(directives)
    return policies


def _frames_restricted(csp: str) -> bool:
    return any("frame-ancestors" in p and not {"*", "http:", "https:"} & set(p["frame-ancestors"])
               for p in _csp_policies(csp))


def _script_gap(policy: dict[str, list[str]]) -> str | None:
    """Why this policy does not stop injected scripts, or None if it does."""
    sources = policy.get("script-src", policy.get("default-src"))
    if sources is None:
        return "it has no script-src or default-src, so scripts from anywhere may run"
    trusted = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in sources)
    if "'unsafe-inline'" in sources and not trusted:
        return "it allows 'unsafe-inline' scripts, which is what most injected scripts are"
    if {"*", "http:", "https:", "data:"} & set(sources) and not (trusted and "'strict-dynamic'" in sources):
        return "it allows scripts from any site"
    return None


def _header_weakness(name: str, value: str) -> tuple[FindingSeverity, str] | None:
    """(severity, what is wrong) when a security header is present but does not protect."""
    low = value.strip().lower()
    if name == "strict-transport-security":
        ages = [part.split("=", 1)[1].strip().strip('"') for part in low.split(",")[0].split(";")
                if part.strip().startswith("max-age") and "=" in part]
        if not ages or not ages[0].isdigit():
            return FindingSeverity.HIGH, "it has no valid max-age, so browsers ignore it"
        if int(ages[0]) == 0:
            return FindingSeverity.HIGH, "max-age=0 switches HSTS off"
        if int(ages[0]) < _MIN_HSTS_SECONDS:
            return FindingSeverity.LOW, "max-age is shorter than 180 days, so the protection ends soon after a visit"
    elif name == "content-security-policy":
        gaps = [_script_gap(p) for p in _csp_policies(value)]
        if not gaps:
            return FindingSeverity.MEDIUM, "it is empty"
        if all(gaps):
            return FindingSeverity.LOW, gaps[0]
    elif name == "x-frame-options":
        if not {v.strip() for v in low.split(",")} <= {"deny", "sameorigin"}:
            return FindingSeverity.MEDIUM, "browsers only know DENY and SAMEORIGIN and ignore other values"
    elif name == "x-content-type-options":
        if low.split(",")[0].strip() != "nosniff":
            return FindingSeverity.LOW, "the only valid value is nosniff"
    elif name == "referrer-policy" and low.split(",")[-1].strip() == "unsafe-url":
        return FindingSeverity.LOW, "unsafe-url sends the full address to every site"
    return None


def analyze_headers(headers: dict[str, str], target_url: str) -> list[Finding]:
    # Normalize header names to a case-insensitive lookup, since HTTP
    # headers are case-insensitive but Python dicts are not by default.
    normalized = {k.lower(): v for k, v in headers.items()}
    findings: list[Finding] = []

    parsed = urlparse(target_url)
    is_https = parsed.scheme == "https"

    if not is_https:
        findings.append(
            Finding(
                category=FindingCategory.TLS,
                severity=FindingSeverity.CRITICAL,
                title="Site is not served over HTTPS",
                check_id="https.not_https",
                cwe="CWE-319",
                description="This site was reached over plain HTTP. All traffic, "
                "including any login credentials or form data, is visible to "
                "anyone on the network path between the user and this server.",
                recommendation="Obtain a TLS certificate (e.g. via Let's Encrypt, "
                "free) and redirect all HTTP traffic to HTTPS.",
            )
        )

    for header_name, severity, description, recommendation in SECURITY_HEADERS:
        # HSTS only makes sense to check on HTTPS sites - flagging it on an
        # HTTP-only site would be redundant with the finding above.
        if header_name == "Strict-Transport-Security" and not is_https:
            continue
        name = header_name.lower()
        if name == "x-frame-options" and _frames_restricted(normalized.get("content-security-policy", "")):
            continue  # frame-ancestors replaces this header in every current browser
        if name in normalized:
            weakness = _header_weakness(name, str(normalized[name]))
            if weakness:
                findings.append(
                    Finding(
                        category=FindingCategory.HEADERS,
                        severity=weakness[0],
                        title=f"{header_name} header does not protect fully",
                        check_id=f"headers.weak.{name}",
                        cwe=_HEADER_CWE.get(name, "CWE-693"),
                        description=f"The header is '{str(normalized[name])[:300]}': {weakness[1]}. {description}",
                        recommendation=recommendation,
                    )
                )
        else:
            findings.append(
                Finding(
                    category=FindingCategory.HEADERS,
                    severity=severity,
                    title=f"Missing {header_name} header",
                    check_id=f"headers.missing.{header_name.lower()}",
                    cwe=_HEADER_CWE.get(header_name.lower(), "CWE-693"),
                    description=description,
                    recommendation=recommendation,
                )
            )

    server_header = normalized.get("server", "")
    if any(char.isdigit() for char in server_header):
        findings.append(
            Finding(
                category=FindingCategory.DISCLOSURE,
                severity=FindingSeverity.LOW,
                title="Server header discloses software version",
                check_id="disclosure.server_version",
                cwe="CWE-200",
                description=f"The Server header reveals: '{server_header}'. "
                "Attackers can use this to look up known vulnerabilities for "
                "this exact software version.",
                recommendation="Configure your web server to omit or generalize "
                "the Server header (e.g. 'server_tokens off;' in nginx).",
            )
        )

    if "x-powered-by" in normalized:
        findings.append(
            Finding(
                category=FindingCategory.DISCLOSURE,
                severity=FindingSeverity.INFO,
                title="X-Powered-By header discloses backend technology",
                check_id="disclosure.x_powered_by",
                cwe="CWE-200",
                description=f"The X-Powered-By header reveals: '{normalized['x-powered-by']}'.",
                recommendation="Disable this header at the framework/server level.",
            )
        )

    return findings


def analyze_robots_txt(content: str | None, status_code: int) -> list[Finding]:
    findings: list[Finding] = []

    if status_code != 200 or content is None:
        # Not having a robots.txt is not itself a security issue - it's
        # informational only, so INFO severity, not a real deduction driver.
        return findings

    disallowed_paths = [
        line.split(":", 1)[1].strip()
        for line in content.splitlines()
        if line.lower().startswith("disallow:") and line.split(":", 1)[1].strip()
    ]

    if disallowed_paths:
        sensitive_keywords = ("admin", "login", "backup", "config", "wp-admin", "internal", ".env")
        sensitive_hits = [p for p in disallowed_paths if any(k in p.lower() for k in sensitive_keywords)]
        if sensitive_hits:
            findings.append(
                Finding(
                    category=FindingCategory.ROBOTS,
                    severity=FindingSeverity.INFO,
                    title="robots.txt discloses potentially sensitive paths",
                    check_id="robots.sensitive_paths",
                    cwe="CWE-200",
                    description="robots.txt is meant to guide search engine crawlers, but it "
                    "is publicly readable by anyone - including attackers. It lists paths "
                    f"like: {', '.join(sensitive_hits[:5])}, which may hint at admin panels "
                    "or internal tooling that would otherwise be harder to find.",
                    recommendation="Don't rely on robots.txt to hide sensitive paths - use "
                    "proper authentication instead. Consider removing obviously sensitive "
                    "path names from robots.txt.",
                )
            )

    return findings


def compute_security_score(findings: list[Finding]) -> int:
    """
    Starts at 100, deducts points per finding based on severity. Floors at 0
    rather than going negative - a negative score isn't more meaningful to
    a user than 0, it's just confusing.
    """
    deductions = {
        FindingSeverity.CRITICAL: 30,
        FindingSeverity.HIGH: 15,
        FindingSeverity.MEDIUM: 8,
        FindingSeverity.LOW: 3,
        FindingSeverity.INFO: 0,
    }
    score = 100
    for finding in findings:
        score -= deductions[finding.severity]
    return max(0, score)


# --------------------------------------------------------------------------
# Technology fingerprinting (Phase 4.2) - passive: response headers, cookie
# names and the HTML of the page that was already fetched. Nothing is probed.
# --------------------------------------------------------------------------

import re as _re  # noqa: E402

_HEADER_TECH = [
    # (header, regex on value, technology name)
    ("server", r"nginx(?:/([\d.]+))?", "nginx"),
    ("server", r"apache(?:/([\d.]+))?", "Apache HTTP Server"),
    ("server", r"microsoft-iis(?:/([\d.]+))?", "Microsoft IIS"),
    ("server", r"litespeed", "LiteSpeed"),
    ("server", r"openresty(?:/([\d.]+))?", "OpenResty"),
    ("server", r"caddy", "Caddy"),
    ("server", r"gunicorn(?:/([\d.]+))?", "Gunicorn"),
    ("server", r"uvicorn", "Uvicorn"),
    ("server", r"cloudflare", "Cloudflare"),
    ("server", r"^vercel", "Vercel"),
    ("server", r"netlify", "Netlify"),
    ("server", r"amazons3", "Amazon S3"),
    ("x-powered-by", r"php(?:/([\d.]+))?", "PHP"),
    ("x-powered-by", r"express", "Express"),
    ("x-powered-by", r"asp\.net", "ASP.NET"),
    ("x-powered-by", r"next\.js(?: ([\d.]+))?", "Next.js"),
    ("x-aspnet-version", r"([\d.]+)", "ASP.NET"),
]
_PRESENCE_TECH = [
    ("cf-ray", "Cloudflare"), ("x-vercel-id", "Vercel"), ("x-amz-cf-id", "Amazon CloudFront"),
    ("x-github-request-id", "GitHub Pages"), ("x-shopify-stage", "Shopify"), ("x-wix-request-id", "Wix"),
    ("x-nf-request-id", "Netlify"), ("x-drupal-cache", "Drupal"), ("x-akamai-transformed", "Akamai"),
]
_COOKIE_TECH = [
    ("phpsessid", "PHP"), ("jsessionid", "Java"), ("laravel_session", "Laravel"),
    ("asp.net_sessionid", "ASP.NET"), ("wordpress_", "WordPress"), ("wp-settings", "WordPress"),
    ("csrftoken", "Django"), ("_shopify", "Shopify"),
]
_HTML_TECH = [
    (r"/wp-content/|/wp-includes/", "WordPress"),
    (r"__NEXT_DATA__|/_next/static/", "Next.js"),
    (r"/_nuxt/", "Nuxt"),
    (r"ng-version=\"([\d.]+)\"", "Angular"),
    (r"cdn\.shopify\.com", "Shopify"),
    (r"/sites/default/files/", "Drupal"),
    (r"static\.wixstatic\.com", "Wix"),
    (r"jquery[.-]([\d.]+)(?:\.min)?\.js", "jQuery"),
]
_GENERATOR_RE = _re.compile(
    r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']{1,120})[\"']|"
    r"<meta[^>]+content=[\"']([^\"']{1,120})[\"'][^>]+name=[\"']generator[\"']",
    _re.IGNORECASE,
)


def detect_technologies(headers: dict[str, str], html: str = "") -> list[dict]:
    """Return [{name, version, evidence}] - deduplicated by name, first evidence wins."""
    normalized = {k.lower(): str(v) for k, v in headers.items()}
    found: dict[str, dict] = {}

    def add(name: str, version: str | None, evidence: str) -> None:
        if name not in found:
            found[name] = {"name": name, "version": version or "", "evidence": evidence[:120]}
        elif version and not found[name]["version"]:
            found[name]["version"] = version

    for header, pattern, name in _HEADER_TECH:
        value = normalized.get(header, "")
        m = _re.search(pattern, value, _re.IGNORECASE) if value else None
        if m:
            add(name, m.group(1) if m.groups() else None, f"{header}: {value}")
    for header, name in _PRESENCE_TECH:
        if header in normalized:
            add(name, None, f"{header} header")
    cookies = normalized.get("set-cookie", "").lower()
    for marker, name in _COOKIE_TECH:
        if marker in cookies:
            add(name, None, f"cookie {marker}")
    html = (html or "")[:512 * 1024]
    gen = _GENERATOR_RE.search(html)
    if gen:
        content = (gen.group(1) or gen.group(2)).strip()
        m = _re.match(r"([A-Za-z][\w .-]*?)\s+v?([\d][\w.]*)", content)
        add(m.group(1).strip() if m else content, m.group(2) if m else None, f"meta generator: {content}")
    for pattern, name in _HTML_TECH:
        m = _re.search(pattern, html, _re.IGNORECASE)
        if m:
            add(name, m.group(1) if m.groups() else None, "page HTML")
    return sorted(found.values(), key=lambda t: t["name"].lower())


def analyze_generator(html: str) -> list[Finding]:
    """A meta generator tag with a version number discloses the exact CMS release."""
    gen = _GENERATOR_RE.search((html or "")[:512 * 1024])
    if not gen:
        return []
    content = (gen.group(1) or gen.group(2)).strip()
    if not any(c.isdigit() for c in content):
        return []
    return [Finding(
        category=FindingCategory.DISCLOSURE,
        severity=FindingSeverity.LOW,
        title="Page discloses CMS version (meta generator)",
        description=f"The page's <meta name=\"generator\"> tag reveals '{content}'. Attackers use exact "
        "versions to look up known vulnerabilities.",
        recommendation="Remove the generator meta tag (most CMSs have a setting or a small plugin for this) "
        "and keep the CMS updated.",
        check_id="fingerprint.generator_version",
        cwe="CWE-200",
    )]
