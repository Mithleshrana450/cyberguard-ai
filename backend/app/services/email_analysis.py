"""
Phishing analysis of a raw email (Phase 4.7).

`parse_email` reads headers, body, links and attachment metadata without
opening anything. `check_authentication` evaluates SPF, DKIM and DMARC:

* SPF, DKIM and DMARC results come from the Authentication-Results (or
  Received-SPF) header added by the receiving mail server. SPF cannot be
  re-checked later, because it depends on the live SMTP connection.
* The DKIM signature is also verified here with the key in the signer's DNS.
* The sender domain's current SPF and DMARC records are looked up.

Headers can be forged, so a reported "pass" is never used to lower a score.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field
from email import message_from_bytes
from email.header import decode_header, make_header
from email.utils import parseaddr
from html.parser import HTMLParser

import dkim

from app.core.net_safety import is_public_ip
from app.services import dns_check
from app.services.attachment_analysis import analyze_attachment
from app.services.lookalike import BRAND_DOMAINS, belongs_to, normalize_host, registrable_domain, same_site
from app.services.phishing_analysis import Finding, analyze_url, lookalike_finding, unwrap_url, url_host

logger = logging.getLogger(__name__)
# dkimpy logs parts of the message; results are reported through the return value instead.
_quiet = logging.getLogger("dkimpy.quiet")
_quiet.addHandler(logging.NullHandler())
_quiet.propagate = False

MAX_LINKS = 50
MAX_ATTACHMENTS = 25
MAX_PARTS = 200
MAX_HOPS = 15
MAX_TEXT = 300_000
MAX_SIGNATURES = 2

URGENCY_PHRASES = [
    "verify your account", "account suspended", "act now", "click here immediately",
    "confirm your identity", "unusual activity", "your account will be closed",
    "urgent action required", "limited time", "verify immediately",
]
_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.I)
_DOMAIN_TEXT_RE = re.compile(r"^(?:https?://)?((?:[a-z0-9-]{1,63}\.){1,8}[a-z]{2,24})(?:[/:?#]\S*)?$", re.I)
_RESULT_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)


@dataclass
class Link:
    url: str
    text: str = ""
    kind: str = "text"  # text | html | form
    wrapper: str | None = None


@dataclass
class ParsedEmail:
    raw: bytes
    has_headers: bool = False
    subject: str = ""
    date: str = ""
    message_id: str = ""
    from_name: str = ""
    from_address: str = ""
    from_domain: str = ""
    reply_to: str = ""
    reply_to_domain: str = ""
    return_path: str = ""
    text: str = ""
    links: list[Link] = field(default_factory=list)
    links_total: int = 0
    has_form: bool = False
    has_password_field: bool = False
    data_links: int = 0
    hops: list[dict] = field(default_factory=list)
    attachments: list[dict] = field(default_factory=list)
    attachments_total: int = 0
    attachment_findings: list[Finding] = field(default_factory=list)
    auth_headers: list[str] = field(default_factory=list)
    received_spf: str = ""
    signatures: int = 0


class _Html(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self.text: list[str] = []
        self.form = self.password = False
        self.data_links = 0
        self._open: Link | None = None
        self._skip = 0

    def _add(self, url: str, kind: str) -> Link | None:
        url = (url or "").strip()
        if url.lower().startswith(("http://", "https://")):
            link = Link(url, "", kind)
            self.links.append(link)
            return link
        if url.lower().startswith(("data:", "javascript:")):
            self.data_links += 1
        return None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("a", "area"):
            self._open = self._add(a.get("href"), "html")
        elif tag == "form":
            self.form = True
            self._add(a.get("action"), "form")
        elif tag == "input" and (a.get("type") or "").lower() == "password":
            self.password = True
        elif tag in ("script", "style"):
            self._skip += 1

    def handle_endtag(self, tag):
        if tag == "a":
            self._open = None
        elif tag in ("script", "style") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._open is not None and len(self._open.text) < 300:
            self._open.text += data


def _header(msg, name: str, limit: int = 500) -> str:
    value = msg.get(name)
    if value is None:
        return ""
    try:
        value = str(make_header(decode_header(value)))
    except Exception:  # noqa: BLE001 - malformed encoded words raise several error types
        value = str(value)
    return re.sub(r"\s+", " ", value).strip()[:limit]


def _address(value: str) -> tuple[str, str, str]:
    """(display name, address, domain). Reads `name <addr>` even when the name itself looks like an address."""
    match = re.search(r"<([^<>]*)>\s*$", value)
    if match:
        name, addr = value[:match.start()].strip().strip('"').strip(), match.group(1).strip()
    else:
        name, addr = parseaddr(value)
    domain = normalize_host(addr.rsplit("@", 1)[1]) if "@" in addr else ""
    return name[:200], addr[:320], domain[:253]


def _decode(part) -> str:
    data = part.get_payload(decode=True) or b""
    try:
        return data.decode(part.get_content_charset() or "utf-8", "replace")[:MAX_TEXT]
    except LookupError:
        return data.decode("utf-8", "replace")[:MAX_TEXT]


def _received(msg) -> list[dict]:
    hops = []
    for value in (msg.get_all("Received") or [])[:MAX_HOPS]:
        value = re.sub(r"\s+", " ", str(value))[:1000]
        sender = re.search(r"\bfrom\s+([^\s;()]+)", value)
        by = re.search(r"\bby\s+([^\s;()]+)", value)
        ip = None
        for candidate in re.findall(r"\[(?:IPv6:)?([0-9a-fA-F:.]{3,45})\]", value.split(" by ")[0]):
            try:
                ip = str(ipaddress.ip_address(candidate))
                break
            except ValueError:
                continue
        hops.append({"from": sender.group(1)[:200] if sender else None, "by": by.group(1)[:200] if by else None,
                     "ip": ip, "public": bool(ip and is_public_ip(ip)),
                     "time": value.rsplit(";", 1)[1].strip()[:60] if ";" in value else None})
    return hops


def parse_email(raw: str | bytes) -> ParsedEmail:
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "replace")
    raw = raw.removeprefix(b"\xef\xbb\xbf").lstrip(b"\r\n \t")
    msg = message_from_bytes(raw)
    p = ParsedEmail(raw=raw, has_headers=msg.get("From") is not None)
    p.subject, p.date, p.message_id = _header(msg, "Subject"), _header(msg, "Date", 100), _header(msg, "Message-ID")
    p.from_name, p.from_address, p.from_domain = _address(_header(msg, "From"))
    _, p.reply_to, p.reply_to_domain = _address(_header(msg, "Reply-To"))
    _, p.return_path, _ = _address(_header(msg, "Return-Path"))
    p.hops = _received(msg)
    p.auth_headers = [re.sub(r"\s+", " ", str(v))[:4000] for v in (msg.get_all("Authentication-Results") or [])[:5]]
    p.received_spf = _header(msg, "Received-SPF")
    p.signatures = len(msg.get_all("DKIM-Signature") or [])

    texts, links = [], []
    for index, part in enumerate(msg.walk()):
        if index >= MAX_PARTS:
            break
        if part.is_multipart():
            continue
        name = part.get_filename()
        kind = part.get_content_type()
        if name or part.get_content_disposition() == "attachment" or part.get_content_maintype() not in (
                "text", "image"):
            p.attachments_total += 1
            if len(p.attachments) < MAX_ATTACHMENTS:
                try:
                    name = str(make_header(decode_header(name or "")))
                except Exception:  # noqa: BLE001
                    name = str(name)
                info, found = analyze_attachment(name, kind, part.get_payload(decode=True) or b"")
                p.attachments.append(info)
                p.attachment_findings += found
        elif kind == "text/html":
            html = _Html()
            try:
                html.feed(_decode(part))
                html.close()
            except (AssertionError, ValueError):
                logger.info("HTML body could not be fully parsed")
            links += html.links
            texts.append(" ".join(html.text))
            p.has_form |= html.form
            p.has_password_field |= html.password
            p.data_links += html.data_links
        elif part.get_content_maintype() == "text":
            text = _decode(part)
            texts.append(text)
            links += [Link(u.rstrip(".,;:!?)]}")) for u in _URL_RE.findall(text)]
    p.text = "\n".join(texts)

    unique: dict[str, Link] = {}
    for link in links:
        link.url, link.wrapper = unwrap_url(link.url)
        link.text = re.sub(r"\s+", " ", link.text).strip()[:200]
        known = unique.get(link.url)
        # Prefer the copy with visible text: that is the one that can mislead.
        if known is None or (link.text and not known.text):
            unique[link.url] = link
    p.links_total = len(unique)
    p.links = list(unique.values())[:MAX_LINKS]
    return p


# --------------------------------------------------------------------------
# SPF / DKIM / DMARC
# --------------------------------------------------------------------------

def _strip_comments(value: str) -> str:
    for _ in range(5):
        value, changed = re.subn(r"\([^()]*\)", " ", value)
        if not changed:
            break
    return value


def _domain_of(value: str | None) -> str | None:
    value = (value or "").strip().strip('"<>').rsplit("@", 1)[-1]
    return normalize_host(value) or None


def parse_authentication_results(header: str, from_domain: str) -> dict:
    """{server, spf|dkim|dmarc: {result, domain, aligned} | None} from one Authentication-Results header."""
    segments = [s.strip() for s in _strip_comments(header).split(";")]
    out = {"server": None, "spf": None, "dkim": None, "dmarc": None}
    if segments and "=" not in segments[0]:
        out["server"] = segments[0].split(" ")[0][:200] or None
    for segment in segments:
        match = _RESULT_RE.match(segment)
        if not match:
            continue
        method, result = match.group(1).lower(), match.group(2).lower()
        props = dict(re.findall(r"\b((?:smtp|header|policy)\.[a-z-]+)\s*=\s*(\S+)", segment, re.I))
        domain = _domain_of(props.get({"spf": "smtp.mailfrom", "dkim": "header.d", "dmarc": "header.from"}[method])
                            or (props.get("header.i") if method == "dkim" else None))
        entry = {"result": result, "domain": domain, "aligned": bool(domain and same_site(domain, from_domain))}
        current = out[method]
        # Several DKIM signatures: one aligned pass is enough.
        if current is None or (entry["result"] == "pass", entry["aligned"]) > (
                current["result"] == "pass", current["aligned"]):
            out[method] = entry
    return out


def _dkim_txt(name, timeout=5):  # noqa: ARG001 - signature required by dkimpy
    name = name.decode("ascii", "replace") if isinstance(name, bytes) else name
    records = dns_check._query(name.rstrip("."), "TXT")
    return records[0].encode() if records else None


def verify_dkim(p: ParsedEmail) -> dict:
    """{status: none | pass | fail | unknown, domain, aligned, reason}: verified here, not taken from a header."""
    if not p.signatures:
        return {"status": "none", "domain": None, "aligned": False, "reason": "The message has no DKIM signature."}
    best = None
    raw = re.sub(rb"\r?\n", b"\r\n", p.raw)
    for index in range(min(p.signatures, MAX_SIGNATURES)):
        domain, reason = None, None
        try:
            checker = dkim.DKIM(raw, logger=_quiet)
            valid = checker.verify(idx=index, dnsfunc=_dkim_txt)
            domain = checker.domain
            if not valid and getattr(checker, "pk", None) is None:
                # dkimpy also returns False when it has no key to check with.
                raise dkim.KeyFormatError("no usable key")
            status = "pass" if valid else "fail"
        except dns_check.DnsUnavailable:
            status, reason = "unknown", "The signer's DNS did not answer."
        except dkim.KeyFormatError:
            status, reason = "unknown", "The signing key is no longer published or is not usable."
        except dkim.ValidationError as exc:
            status, reason = "fail", str(exc)[:200]
        except Exception as exc:  # noqa: BLE001 - attacker-controlled input reaches a third-party parser
            logger.info("DKIM check could not run: %s", type(exc).__name__)
            status, reason = "unknown", "The signature could not be read."
        domain = _domain_of(domain.decode("ascii", "replace") if isinstance(domain, bytes) else domain)
        if status == "fail":
            reason = "The signed headers or body do not match the signature."
        entry = {"status": status, "domain": domain, "aligned": bool(domain and same_site(domain, p.from_domain)),
                 "reason": reason}
        rank = {"pass": 2, "fail": 1, "unknown": 0}
        if best is None or (rank[status], entry["aligned"]) > (rank[best["status"]], best["aligned"]):
            best = entry
    return best


def sender_policy(domain: str) -> dict:
    """What the sender's domain publishes today. status: ok | unavailable."""
    out = {"status": "ok", "spf": None, "dmarc": None, "dmarc_policy": None}
    try:
        out["spf"] = next((r[:500] for r in dns_check._query(domain, "TXT") if r.lower().startswith("v=spf1")), None)
        for name in dict.fromkeys((domain, registrable_domain(domain))):
            record = next((r for r in dns_check._query(f"_dmarc.{name}", "TXT")
                           if r.lower().startswith("v=dmarc1")), None)
            if record:
                policy = re.search(r"(?:^|;)\s*p\s*=\s*([a-z]+)", record, re.I)
                out.update(dmarc=record[:500], dmarc_policy=policy.group(1).lower() if policy else None)
                break
    except dns_check.DnsUnavailable:
        out["status"] = "unavailable"
    except Exception:  # noqa: BLE001 - names from the message can be invalid for DNS
        logger.info("Sender policy lookup failed for a malformed domain")
        out["status"] = "unavailable"
    return out


def check_authentication(p: ParsedEmail, exact_copy: bool, own_domains=()) -> tuple[dict, list[Finding]]:
    """exact_copy: the original file was uploaded. Pasted text is often altered, which breaks DKIM on its own."""
    findings: list[Finding] = []
    details = {"source": None, "server": None, "spf": None, "dkim": None, "dmarc": None}
    if p.auth_headers:
        # The receiving server adds its header on top; lower ones may come from the sender.
        details.update(parse_authentication_results(p.auth_headers[0], p.from_domain),
                       source="Authentication-Results")
    elif p.received_spf:
        details["source"] = "Received-SPF"
        details["spf"] = {"result": p.received_spf.split(" ")[0].lower()[:20], "domain": None, "aligned": False}
    details["dkim_check"] = own = verify_dkim(p)
    details["policy"] = policy = sender_policy(p.from_domain) if p.from_domain else None
    if not p.from_domain:
        return details, findings

    def add(severity: str, title: str, description: str) -> None:
        findings.append(Finding(severity, title, description, "authentication"))

    result = {k: (details[k] or {}).get("result") for k in ("spf", "dkim", "dmarc")}
    passed = (own["status"] == "pass" and own["aligned"]) or any(
        result[k] == "pass" and details[k]["aligned"] for k in ("spf", "dkim"))
    server = details["server"] or "the receiving server"

    if result["dmarc"] == "fail" or (any(result.values()) and result["dmarc"] is None and not passed):
        what = "failed DMARC" if result["dmarc"] == "fail" else "had no SPF or DKIM pass for the sender's domain"
        if belongs_to(p.from_domain, own_domains):
            add("critical", "Message pretends to come from your own domain",
                f"The sender is '{p.from_domain}', which is yours, but according to {server} the message {what}.")
        elif result["dmarc"] == "fail":
            add("high", "Sender failed DMARC",
                f"{server} reported that the message is not authorized by '{p.from_domain}'. The sender address is "
                "probably forged.")
        else:
            add("medium", "Sender could not be authenticated",
                f"According to {server}, the message {what} ('{p.from_domain}').")
    elif result["spf"] in ("fail", "softfail") and not passed:
        add("medium", "Sending server is not authorized (SPF)",
            f"{server} reported SPF {result['spf']} for this message.")

    if own["status"] == "fail" and exact_copy:
        add("medium", "DKIM signature is not valid",
            "We checked the signature ourselves: the message was changed after signing, or the signature is forged. "
            "Some mailing lists and mail filters also cause this.")
    if policy and policy["status"] == "ok" and not policy["dmarc"]:
        add("low", "Sender's domain has no DMARC policy",
            f"'{p.from_domain}' does not tell mail servers to reject forged messages, so its address is easy to fake.")
    return details, findings


# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------

def _is_trusted_name(host: str, own_domains) -> bool:
    return belongs_to(host, own_domains) or belongs_to(host, BRAND_DOMAINS)


def email_findings(p: ParsedEmail, own_domains=()) -> list[Finding]:
    """Findings about the sender, content, links and attachments. No network."""
    findings: list[Finding] = []

    def add(severity: str, title: str, description: str, category: str) -> None:
        findings.append(Finding(severity, title, description, category))

    if p.reply_to_domain and p.from_domain and not same_site(p.reply_to_domain, p.from_domain):
        add("high", "Reply-To domain does not match From domain",
            f"The visible sender domain ('{p.from_domain}') differs from where replies actually "
            f"go ('{p.reply_to_domain}') - a common technique to receive responses to a "
            "spoofed sender identity.", "sender")
    lookalike = lookalike_finding(p.from_domain, own_domains, "Sender domain", "sender")
    if lookalike:
        findings.append(lookalike)
    named = re.search(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", p.from_name)
    if named and p.from_domain and not same_site(named.group(1), p.from_domain):
        add("high", "Sender name shows a different email address",
            f"The name reads '{p.from_name}', but the message was sent from '{p.from_address}'.", "sender")
    elif p.from_domain and not lookalike:
        words = set(re.findall(r"[a-z0-9]+", p.from_name.lower()))
        for domain in (*sorted(own_domains), *BRAND_DOMAINS):
            name = registrable_domain(domain).split(".")[0]
            if len(name) >= 4 and name in words and registrable_domain(p.from_domain).split(".")[0] != name:
                add("medium", "Sender name uses a company it does not belong to",
                    f"The name '{p.from_name}' mentions {name}, but the address is at '{p.from_domain}'.", "sender")
                break

    body = p.text.lower()
    phrases = [phrase for phrase in URGENCY_PHRASES if phrase in body]
    if phrases:
        add("medium", "Body contains urgency/pressure language",
            "Phrases designed to provoke quick, unconsidered action were found: "
            + ", ".join(f"'{phrase}'" for phrase in phrases[:3])
            + ". Legitimate organizations rarely demand immediate action via email.", "content")
    if p.has_password_field:
        add("critical", "Email asks for a password",
            "The message body contains a password field. Never type a password into an email.", "content")
    elif p.has_form:
        add("medium", "Email contains a form", "The message body contains a form that sends what you type to its "
            "author.", "content")
    if p.data_links:
        add("high", "Email contains a hidden page or script link",
            "A link in the message carries its own page or script instead of pointing to a website.", "link")

    for link in p.links:
        host = url_host(link.url)
        findings += analyze_url(link.url, own_domains)
        shown = _DOMAIN_TEXT_RE.match(link.text)
        if shown and host and not same_site(shown.group(1), host):
            add("high" if _is_trusted_name(shown.group(1), own_domains) else "medium",
                "Link text shows a different address",
                f"The link reads '{link.text[:100]}' but goes to '{host}'.", "link")
    return findings + p.attachment_findings
