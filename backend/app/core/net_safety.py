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
import time
import zlib
from urllib.parse import urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import HTTPError

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443, 8080, 8443}
MAX_REDIRECTS = 5
TOTAL_TIME = 20  # seconds for one GET with all its redirects and the body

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


class Deadline:
    """Ends a connection when its total time is up.

    Socket timeouts count from the last byte, so a server that answers one byte at a time could hold a request
    for hours. A connection that was cut can look like the end of a complete answer: check `expired`."""

    def __init__(self, seconds: float):
        self._end = time.monotonic() + seconds
        self._lock = threading.Lock()
        self._sock = None
        self._timer = None
        self.expired = threading.Event()

    def __enter__(self):
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def remaining(self) -> float:
        return max(0.0, self._end - time.monotonic())

    def watch(self, sock) -> None:
        self.close()  # the connection of the previous redirect hop
        with self._lock:
            self._sock = sock.dup()  # still works after TLS has taken over the original
        self._timer = threading.Timer(self.remaining(), self._hang_up)
        self._timer.daemon = True
        self._timer.start()

    def _hang_up(self) -> None:
        self.expired.set()
        with self._lock:
            if self._sock is None:
                return
            try:
                self._sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass  # already closed
            self._sock.close()
            self._sock = None

    def close(self) -> None:
        if self._timer:
            self._timer.cancel()
        with self._lock:
            if self._sock is not None:
                self._sock.close()
                self._sock = None


_limit = threading.local()  # .deadline: applies to connections this thread opens
_TOO_SLOW = "The answer took too long."


class _CheckedAddress:
    """Resolve, check and connect in one step. TLS still verifies the host name."""

    def _new_conn(self):
        name = self._dns_host  # urllib3 also takes the name for TLS from here, so it is put back
        self._dns_host = assert_public_host(self.host)[0]
        try:
            sock = super()._new_conn()
        finally:
            self._dns_host = name
        if getattr(_limit, "deadline", None):
            _limit.deadline.watch(sock)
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
    _limit.deadline = Deadline(total)
    try:
        with _limit.deadline as deadline, _session() as session, session.post(
                url, data=body, headers={**headers, "Accept-Encoding": "identity"}, timeout=timeout,
                allow_redirects=False, stream=True) as response:
            if deadline.expired.is_set():
                raise requests.Timeout(_TOO_SLOW)
            try:
                answer = response.raw.read(200, decode_content=False)
            except Exception:  # noqa: BLE001 - the status code already arrived; the text is only a hint
                answer = b""
            return response.status_code, answer.decode("utf-8", "replace")
    finally:
        _limit.deadline = None


def fetch(url: str, *, timeout: float, headers: dict, deadline: Deadline | None = None):
    """One GET without following redirects. The body is only read when asked for."""
    session = _session()
    if deadline:
        timeout = max(0.1, min(timeout, deadline.remaining()))
    _limit.deadline = deadline
    try:
        response = session.get(url, timeout=timeout, headers=headers, allow_redirects=False, stream=True)
    except requests.RequestException as exc:
        if deadline and deadline.expired.is_set():
            raise requests.Timeout(_TOO_SLOW) from exc
        raise
    finally:
        _limit.deadline = None
    if deadline and deadline.expired.is_set():
        response.close()
        raise requests.Timeout(_TOO_SLOW)
    response.deadline = deadline
    return response


def safe_get(
    url: str,
    *,
    timeout: float = 8,
    headers: dict | None = None,
    max_redirects: int = MAX_REDIRECTS,
    host_allowed=None,
    total: float = TOTAL_TIME,
):
    """GET a URL, validating the destination and every redirect hop.

    host_allowed: optional callable(hostname) -> bool, checked BEFORE each
    request (including redirect hops), e.g. to keep an authorized scan on the
    verified asset's hosts.

    total: seconds for everything together, redirects and body included.

    Returns (final_response, redirect_chain). The response is opened with
    stream=True so callers that only need headers never download the body.
    Read the body with `read_text_capped`, or call `close_response`.
    """
    deadline = Deadline(total)
    try:
        return _follow(url, deadline, timeout, headers, max_redirects, host_allowed)
    except BaseException:
        deadline.close()
        raise


def _follow(url: str, deadline: Deadline, timeout: float, headers: dict | None, max_redirects: int, host_allowed):
    # Only encodings that read_text_capped can unpack with a limit.
    headers = {"Accept-Encoding": "gzip, deflate", **(headers or {})}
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
        if not deadline.remaining():
            raise requests.Timeout(_TOO_SLOW)
        response = fetch(current, timeout=timeout, headers=headers, deadline=deadline)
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


def close_response(response) -> None:
    """Hang up without reading the rest of the body."""
    try:
        response.close()
    finally:
        if getattr(response, "deadline", None):
            response.deadline.close()


def _unpacker(encoding: str):
    if encoding in ("", "identity"):
        return None
    if encoding in ("gzip", "x-gzip", "deflate"):
        return zlib.decompressobj(47)  # gzip or zlib, whichever the data starts with
    raise requests.exceptions.ContentDecodingError(f"Unsupported content encoding '{encoding[:40]}'.")


def read_text_capped(response, max_bytes: int = 512 * 1024) -> str:
    """The start of the body as text: at most max_bytes after unpacking, and never downloads much more than that.
    Bodies that declare a larger size give "". Closes the response. Raises requests.RequestException."""
    try:
        try:
            if int(response.headers.get("Content-Length") or 0) > max_bytes:
                return ""
        except ValueError:
            pass
        unpack = _unpacker((response.headers.get("Content-Encoding") or "").strip().lower())
        body = bytearray()
        while len(body) < max_bytes:
            chunk = response.raw.read(16384, decode_content=False)
            if not chunk:
                break
            body += unpack.decompress(chunk, max_bytes - len(body)) if unpack else chunk
            if unpack and unpack.eof:
                break
        if response.deadline and response.deadline.expired.is_set():
            raise requests.Timeout(_TOO_SLOW)
    except (HTTPError, OSError, ValueError, zlib.error) as exc:
        if isinstance(exc, requests.RequestException):
            raise
        if response.deadline and response.deadline.expired.is_set():
            raise requests.Timeout(_TOO_SLOW) from exc
        raise requests.ConnectionError(f"The body could not be read ({type(exc).__name__}).") from exc
    finally:
        close_response(response)
    try:
        return bytes(body[:max_bytes]).decode(response.encoding or "utf-8", "replace")
    except LookupError:  # the site names a character set that does not exist
        return bytes(body[:max_bytes]).decode("utf-8", "replace")
