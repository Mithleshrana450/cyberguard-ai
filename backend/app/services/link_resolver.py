"""
Follows a suspicious link's redirects without opening the page (Phase 4.7).

Only run when a user asks for it: requesting a link tells its owner that someone
followed it, and can use up a one-time link. For each hop the address is checked
with net_safety, and the connection goes to that exact checked IP, so a changed
DNS answer cannot steer it to an internal host. Only the status, the Location
header and the TLS certificate are read; the body, cookies and scripts are not.
"""

from __future__ import annotations

import http.client
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone
from urllib.parse import quote, urljoin, urlsplit

from app.core.net_safety import UnsafeDestinationError, assert_public_host, validate_outbound_url
from app.services.lookalike import normalize_host

MAX_HOPS = 6
MAX_LINKS = 5
HOP_TIMEOUT = 5.0
TOTAL_TIMEOUT = 20.0
_HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; LinkCheck/1.0)", "Accept": "*/*", "Connection": "close"}


def _certificate(sock) -> dict | None:
    cert = sock.getpeercert() if isinstance(sock, ssl.SSLSocket) else None
    if not cert:
        return None
    issuer = {k: v for rdn in cert.get("issuer", ()) for k, v in rdn}

    def when(key):
        return datetime.fromtimestamp(ssl.cert_time_to_seconds(cert[key]), timezone.utc).isoformat()

    return {"issuer": issuer.get("organizationName") or issuer.get("commonName") or "unknown",
            "valid_from": when("notBefore"), "valid_to": when("notAfter")}


def fetch_hop(url: str) -> tuple[int, str | None, dict | None]:
    """(status, Location, certificate) of one request. Never follows a redirect."""
    validate_outbound_url(url)
    parts = urlsplit(url)
    host = normalize_host(parts.hostname or "")
    ip = assert_public_host(host)[0]
    secure = parts.scheme == "https"
    port = parts.port or (443 if secure else 80)
    if secure:
        conn = http.client.HTTPSConnection(host, port, timeout=HOP_TIMEOUT, context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(host, port, timeout=HOP_TIMEOUT)
    # Connect to the address that was just validated; TLS still verifies `host`.
    conn._create_connection = lambda _addr, timeout, _src=None: socket.create_connection((ip, port), timeout)
    try:
        conn.connect()
        cert = _certificate(conn.sock)
        path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=~-._")
        if parts.query:
            path += "?" + quote(parts.query, safe="/%:@!$&'()*+,;=~-._?")
        conn.request("GET", path, headers=_HEADERS)
        response = conn.getresponse()
        return response.status, response.getheader("Location"), cert
    finally:
        conn.close()


def resolve(url: str, deadline: float | None = None) -> dict:
    """{status, hops: [{url, status}], final_url, error, certificate}

    status: ok | blocked (not allowed for server requests) | bad_certificate | error
    """
    deadline = deadline or time.monotonic() + TOTAL_TIMEOUT
    result = {"status": "ok", "hops": [], "final_url": url, "error": None, "certificate": None}
    current = url
    for _ in range(MAX_HOPS):
        result["final_url"] = current
        if time.monotonic() > deadline:
            return {**result, "status": "error", "error": "The link took too long to answer."}
        try:
            code, location, cert = fetch_hop(current)
        except UnsafeDestinationError as exc:
            return {**result, "status": "blocked", "error": str(exc)}
        except ssl.SSLCertVerificationError as exc:
            return {**result, "status": "bad_certificate", "error": getattr(exc, "verify_message", "") or
                    "The certificate is not valid."}
        except (OSError, http.client.HTTPException, ValueError):
            return {**result, "status": "error", "error": "The site did not answer."}
        result["hops"].append({"url": current, "status": code})
        result["certificate"] = cert
        if not (300 <= code < 400 and location):
            return result
        # http.client decodes headers as Latin-1; most servers send UTF-8.
        try:
            location = location.encode("latin-1").decode("utf-8")
        except UnicodeError:
            pass
        current = urljoin(current, re.sub(r"[\x00-\x20]", "", location))
    return {**result, "final_url": current, "status": "error", "error": f"More than {MAX_HOPS} redirects."}


def resolve_many(urls: list[str]) -> dict[str, dict]:
    urls = list(dict.fromkeys(urls))[:MAX_LINKS]
    if not urls:
        return {}
    deadline = time.monotonic() + TOTAL_TIMEOUT
    pool = ThreadPoolExecutor(max_workers=len(urls), thread_name_prefix="linkcheck")
    futures = {pool.submit(resolve, u, deadline): u for u in urls}
    wait(futures, timeout=TOTAL_TIMEOUT + HOP_TIMEOUT)
    pool.shutdown(wait=False, cancel_futures=True)
    return {
        u: f.result() if f.done() and not f.cancelled() and f.exception() is None else
        {"status": "error", "hops": [], "final_url": u, "error": "The link took too long to answer.",
         "certificate": None}
        for f, u in futures.items()
    }
