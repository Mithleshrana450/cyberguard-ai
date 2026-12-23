"""
Lookalike-domain checks (Phase 4.7). Pure functions, no network.

Compares a hostname with the organization's verified domains and a short list
of often-impersonated brands: look-alike characters (including IDN homographs),
one or two changed letters, the same name under another ending, and the name
embedded in an unrelated domain.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass

BRAND_DOMAINS = (
    "paypal.com", "google.com", "microsoft.com", "apple.com", "amazon.com",
    "facebook.com", "bankofamerica.com", "chase.com", "netflix.com", "dropbox.com",
)

# Not the full Public Suffix List: common two-label country endings, and hosting
# platforms where every customer has a subdomain (so siblings are strangers).
_TWO_LABEL_SUFFIXES = {
    f"{second}.{tld}"
    for tld, seconds in {
        "uk": "co org ac gov ltd plc net", "au": "com net org gov edu", "nz": "co net org govt ac",
        "in": "co net org gov ac firm gen", "za": "co org gov net", "jp": "co ne or ac go", "kr": "co or go",
        "br": "com net org gov", "mx": "com org gob", "ar": "com org gob", "tr": "com org gov net",
        "cn": "com net org gov", "hk": "com org gov", "tw": "com org gov", "sg": "com org gov edu",
        "my": "com org gov", "id": "co or go ac", "th": "co or go ac", "ph": "com org gov", "pk": "com org gov",
        "bd": "com org gov", "lk": "com org gov", "np": "com org gov", "ae": "co gov", "sa": "com gov",
        "il": "co org gov", "ng": "com gov org", "ke": "co go or", "eg": "com gov", "ua": "com gov",
    }.items()
    for second in seconds.split()
}
_SHARED_HOSTING = {
    "vercel.app", "netlify.app", "onrender.com", "herokuapp.com", "github.io", "gitlab.io", "pages.dev",
    "workers.dev", "web.app", "firebaseapp.com", "azurewebsites.net", "cloudfront.net", "blogspot.com",
    "wordpress.com", "weebly.com", "wixsite.com", "myshopify.com", "glitch.me", "replit.app", "surge.sh",
    "ngrok.io", "ngrok-free.app", "fly.dev", "railway.app", "r2.dev",
}

# Characters commonly swapped for a Latin letter. i, l and 1 are treated as one.
_CONFUSABLE = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "ѕ": "s", "і": "l", "ј": "j", "ԁ": "d",
    "һ": "h", "ӏ": "l", "ո": "n", "ν": "v", "ο": "o", "α": "a", "ρ": "p", "τ": "t", "κ": "k", "ι": "l", "в": "b",
    "м": "m", "н": "h", "т": "t", "к": "k", "ɡ": "g", "ı": "l", "ł": "l", "ø": "o", "đ": "d",
    "0": "o", "1": "l", "i": "l", "3": "e", "5": "s", "|": "l",
})


@dataclass(frozen=True)
class Match:
    target: str
    own: bool  # the organization's verified domain (False = well-known brand)
    kind: str  # characters | typo | ending | embedded
    explanation: str


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address((host or "").strip("[]"))
        return True
    except ValueError:
        return False


def normalize_host(host: str) -> str:
    """Lowercase, no trailing dot, IDN in ASCII (xn--) form where it can be encoded."""
    host = (host or "").strip().strip(".").lower()
    if host and not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass
    return host


def display_host(host: str) -> str:
    """Unicode form of an xn-- hostname, for showing what the reader would see."""
    out = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError):
                pass
        out.append(label)
    return ".".join(out)


def _split(host: str) -> tuple[str, str]:
    """(everything before the public suffix, suffix)"""
    labels = host.split(".")
    n = 2 if ".".join(labels[-2:]) in _TWO_LABEL_SUFFIXES | _SHARED_HOSTING and len(labels) > 2 else 1
    return ".".join(labels[:-n]), ".".join(labels[-n:])


def registrable_domain(host: str) -> str:
    host = normalize_host(host)
    if is_ip(host) or "." not in host:
        return host
    prefix, suffix = _split(host)
    return f"{prefix.rsplit('.', 1)[-1]}.{suffix}"


def same_site(a: str, b: str) -> bool:
    return bool(a) and registrable_domain(a) == registrable_domain(b)


def belongs_to(host: str, domains) -> bool:
    host = normalize_host(host)
    return any(host == d or host.endswith("." + d) for d in domains)


def _skeleton(text: str) -> str:
    text = unicodedata.normalize("NFKD", display_host(text)).lower()
    text = "".join(c for c in text if not unicodedata.combining(c)).translate(_CONFUSABLE)
    return text.replace("rn", "m").replace("vv", "w")


def _distance(a: str, b: str, limit: int = 2) -> int:
    """Edit distance where swapping two neighbours counts as one change."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    before, prev = [], list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cost = min(prev[j] + 1, cur[-1] + 1, prev[j - 1] + (ca != cb))
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cost = min(cost, before[j - 2] + 1)
            cur.append(cost)
        before, prev = prev, cur
    return prev[-1]


def _compare(host: str, target: str, own: bool) -> Match | None:
    prefix, suffix = _split(host)
    label = prefix.rsplit(".", 1)[-1]
    t_prefix, t_suffix = _split(registrable_domain(target))
    name = t_prefix.rsplit(".", 1)[-1]
    if len(name) < 3:
        return None  # too short to compare without constant false matches
    if label == name:
        if own and suffix != t_suffix:
            return Match(target, own, "ending", f"it uses the same name with a different ending (.{suffix})")
        return None  # brands legitimately own many endings
    s_label, s_name = _skeleton(label), _skeleton(name)
    if s_label == s_name:
        return Match(target, own, "characters", "it swaps in characters that look the same")
    distance = _distance(label, name)
    if (distance == 1 and len(name) >= 6) or (distance == 2 and len(name) >= 10):
        return Match(target, own, "typo", f"only {distance} character{'s' if distance > 1 else ''} different")
    if len(name) >= 4 and re.search(rf"(?:^|[-.]){re.escape(s_name)}(?:$|[-.])", _skeleton(prefix)):
        return Match(target, own, "embedded", f"it contains '{name}' but belongs to '{registrable_domain(host)}'")
    return None


def find_lookalike(host: str, own_domains=()) -> Match | None:
    """The first match against the organization's domains, then well-known brands."""
    host = normalize_host(host)
    if not host or "." not in host or is_ip(host):
        return None
    if belongs_to(host, own_domains) or belongs_to(host, BRAND_DOMAINS):
        return None
    own_sites = {registrable_domain(d) for d in own_domains}
    if registrable_domain(host) in own_sites:
        return None
    for targets, own in ((sorted(own_domains), True), (BRAND_DOMAINS, False)):
        for target in targets:
            match = _compare(host, target, own)
            if match:
                return match
    return None
