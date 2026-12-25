"""
Outbound-request safety (SSRF protection).

Any feature that makes the SERVER connect to a user-supplied destination
(website scanner, TLS check, redirect analysis) must go through this
module. It enforces:

  * scheme allowlist (http/https only)
  * port allowlist
  * DNS resolution with EVERY resolved address checked against
    non-public ranges (loopback, RFC1918, link-local incl. cloud metadata
    169.254.169.254, CGNAT, multicast, reserved, IPv6 ULA/site-local,
    IPv4-mapped IPv6)
  * manual redirect following with re-validation of every hop

The connection itself goes to an address checked at that moment (see `fetch`),
so a DNS answer that changes after the check cannot lead to an internal host.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
from urllib.parse import urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443, 8080, 8443}
MAX_REDIRECTS = 5

_EXTRA_BLOCKED_NETWORKS = [
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT
    ipaddress.ip_network("192.0.0.0/24"),  # IETF protocol assignments
    ipaddress.ip_network("198.18.0.0/15"),  # benchmarking
    ipaddress.ip_network("fc00::/7"),  # IPv6 unique local
    ipaddress.ip_network("fec0::/10"),  # IPv6 site-local (deprecated)
]


class UnsafeDestinationError(ValueError):
    """Raised when a destination is not allowed for server-side requests."""


def is_public_ip(ip: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    addr = ipaddress.ip_address(ip) if isinstance(ip, str) else ip
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    ):
        return False
    return not any(addr in net for net in _EXTRA_BLOCKED_NETWORKS)


def _resolve(hostname: str) -> list[str]:
    """Resolve a hostname to all of its IP addresses (A + AAAA)."""
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise UnsafeDestinationError(f"Could not resolve host '{hostname}'.") from exc
    # IPv4 first: callers connect to the first address, and many hosts have no IPv6 route.
    return sorted({info[4][0] for info in infos}, key=lambda ip: (":" in ip, ip))


def assert_public_host(hostname: str) -> list[str]:
    """Raise UnsafeDestinationError unless EVERY address of hostname is public."""
    if not hostname:
        raise UnsafeDestinationError("URL must include a host.")
    host = hostname.strip("[]").rstrip(".").lower()
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".localhost") or host.endswith(".internal"):
        raise UnsafeDestinationError("Internal hostnames are not allowed.")
    try:
        literal = ipaddress.ip_address(host)
        addresses = [str(literal)]
    except ValueError:
        addresses = _resolve(host)
    if not addresses:
        raise UnsafeDestinationError(f"Host '{hostname}' did not resolve.")
    for addr in addresses:
        if not is_public_ip(addr):
            raise UnsafeDestinationError(
                "Destination resolves to a private, loopback, link-local or reserved address. "
                "Server-side requests to internal networks are not allowed."
            )
    return addresses


def validate_outbound_url(url: str) -> str:
    """Validate scheme, port and host of a URL for a server-side request."""
    parsed = urlparse(url)
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise UnsafeDestinationError("URL must start with http:// or https://")
    if not parsed.hostname:
        raise UnsafeDestinationError("URL must include a valid host, e.g. https://example.com")
    if parsed.username or parsed.password:
        raise UnsafeDestinationError("URLs with embedded credentials are not allowed.")
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise UnsafeDestinationError("Invalid port in URL.") from exc
    if port not in ALLOWED_PORTS:
        raise UnsafeDestinationError(f"Port {port} is not allowed. Allowed ports: {sorted(ALLOWED_PORTS)}.")
    assert_public_host(parsed.hostname)
    return url


_limit = threading.local()


def _hang_up(sock, too_slow: threading.Event) -> None:
    too_slow.set()
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass  # already closed


class _CheckedAddress:
    """Resolve, check and connect in one step. TLS still verifies the host name."""

    def _new_conn(self):
        name = self._dns_host  # urllib3 also takes the name for TLS from here, so it is put back
        self._dns_host = assert_public_host(self.host)[0]
        try:
            sock = super()._new_conn()
        finally:
            self._dns_host = name
        if getattr(_limit, "seconds", None):
            # Timeouts count from the last byte, so a server that answers one byte at a time could hold a
            # request for hours. The copy still works after TLS has taken over the original.
            _limit.sock = sock.dup()
            _limit.timer = threading.Timer(_limit.seconds, _hang_up, (_limit.sock, _limit.too_slow))
            _limit.timer.daemon = True
            _limit.timer.start()
        return sock


class _CheckedHTTP(_CheckedAddress, HTTPConnection):
    pass


class _CheckedHTTPS(_CheckedAddress, HTTPSConnection):
    pass


class _HTTPPool(HTTPConnectionPool):
    ConnectionCls = _CheckedHTTP


class _HTTPSPool(HTTPSConnectionPool):
    ConnectionCls = _CheckedHTTPS


class _CheckedAdapter(HTTPAdapter):
    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {"http": _HTTPPool, "https": _HTTPSPool}


class _Session(requests.Session):
    def get_redirect_target(self, resp):
        # Otherwise requests downloads the whole body of a redirect, of any size, even when it does not follow it.
        return None


def _session() -> requests.Session:
    session = _Session()
    session.trust_env = False  # no proxy (it would do its own DNS lookup) and no .netrc passwords
    session.mount("http://", _CheckedAdapter())
    session.mount("https://", _CheckedAdapter())
    return session


def post(url: str, *, body: bytes, headers: dict, timeout: float, total: float) -> tuple[int, str]:
    """One POST without following redirects, over within about `total` seconds. Returns the status code and
    the start of the answer."""
    validate_outbound_url(url)
    _limit.seconds, _limit.sock, _limit.timer, _limit.too_slow = total, None, None, threading.Event()
    try:
        with _session() as session, session.post(
                url, data=body, headers={**headers, "Accept-Encoding": "identity"}, timeout=timeout,
                allow_redirects=False, stream=True) as response:
            if _limit.too_slow.is_set():
                # On Linux the cut connection looks like the end of a complete answer.
                raise requests.Timeout("The answer took too long.")
            try:
                answer = response.raw.read(200, decode_content=False)
            except Exception:  # noqa: BLE001 - the status code already arrived; the text is only a hint
                answer = b""
            return response.status_code, answer.decode("utf-8", "replace")
    finally:
        _limit.seconds = None
        if _limit.timer:
            _limit.timer.cancel()
            _limit.sock.close()


def fetch(url: str, *, timeout: float, headers: dict):
    """One GET without following redirects. The body is only read when asked for."""
    session = _session()
    return session.get(url, timeout=timeout, headers=headers, allow_redirects=False, stream=True)


def safe_get(
    url: str,
    *,
    timeout: float = 8,
    headers: dict | None = None,
    max_redirects: int = MAX_REDIRECTS,
    host_allowed=None,
):
    """GET a URL, validating the destination and every redirect hop.

    host_allowed: optional callable(hostname) -> bool, checked BEFORE each
    request (including redirect hops), e.g. to keep an authorized scan on the
    verified asset's hosts.

    Returns (final_response, redirect_chain). The response is opened with
    stream=True so callers that only need headers never download the body.
    """
    chain: list[str] = []
    current = url
    for _ in range(max_redirects + 1):
        validate_outbound_url(current)
        if host_allowed is not None:
            hop_host = (urlparse(current).hostname or "").lower()
            if not host_allowed(hop_host):
                raise UnsafeDestinationError(
                    f"Redirect to '{hop_host}' was not followed: it is outside the authorized asset."
                )
        response = fetch(current, timeout=timeout, headers=headers or {})
        status_code = getattr(response, "status_code", 200)
        location = None
        try:
            location = response.headers.get("Location") or response.headers.get("location")
        except AttributeError:
            location = None
        if isinstance(status_code, int) and 300 <= status_code < 400 and location:
            chain.append(current)
            current = urljoin(current, location)
            try:
                response.close()
            except Exception:  # noqa: BLE001
                pass
            continue
        return response, chain
    raise UnsafeDestinationError(f"Too many redirects (>{max_redirects}).")


def read_text_capped(response, max_bytes: int = 512 * 1024) -> str:
    """Return response text, refusing bodies that declare a size over max_bytes."""
    declared = None
    try:
        declared = int(response.headers.get("Content-Length", "0") or 0)
    except (AttributeError, TypeError, ValueError):
        declared = None
    if declared and declared > max_bytes:
        return ""
    text = response.text or ""
    return text[:max_bytes]
