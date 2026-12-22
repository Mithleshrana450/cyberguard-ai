"""Network listeners for collector mode: firewall syslog (UDP + TCP) and NetFlow/IPFIX (UDP).

Senders are matched against the sources registered in CyberGuard (IP or
private CIDR). Packets and connections from anyone else are dropped before
anything is parsed. Syslog has no authentication of its own, so this sender
check (plus the per-sender rate limit) is the access control: keep the
listener ports reachable only from your network devices.

Listening on all interfaces is required to receive from routers and
firewalls; the ports must be 1024 or higher because the agent does not run as
root.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import socket
import threading
import time
from collections import deque

from . import flows

log = logging.getLogger("cyberguard_agent")

MAX_LINE = 8192
SYSLOG_QUEUE = 20000
RATE_PER_SECOND = 1000
RATE_BURST = 5000
MAX_TCP_CLIENTS = 32
TCP_IDLE_SECONDS = 300
FORMATS = ("auto", "netfilter", "pfsense", "fortigate", "cisco_asa")


class Allowlist:
    """Maps a sender IP to the registered source whose address covers it."""

    def __init__(self, sources: list[dict]):
        self.items = []
        for s in sources:
            self.items.append((ipaddress.ip_network(s["address"], strict=False), s))

    def match(self, ip: str) -> dict | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if addr.version == 6 and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        best = None
        for net, src in self.items:
            if addr.version == net.version and addr in net and (best is None or net.prefixlen > best[0].prefixlen):
                best = (net, src)
        return best[1] if best else None


def _normal_ip(ip: str) -> str:
    addr = ipaddress.ip_address(ip.split("%")[0])
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return str(addr)


class _Bucket:
    """Token bucket per sender."""

    def __init__(self):
        self.tokens = float(RATE_BURST)
        self.last = time.monotonic()

    def take(self) -> bool:
        now = time.monotonic()
        self.tokens = min(RATE_BURST, self.tokens + (now - self.last) * RATE_PER_SECOND)
        self.last = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


def _bind(family: int, kind: int, port: int) -> socket.socket:
    sock = socket.socket(family, kind)
    try:
        if os.name == "nt":
            # Never share the port with another program (SO_REUSEADDR would allow taking it over on Windows).
            sock.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_EXCLUSIVEADDRUSE", socket.SO_REUSEADDR), 1)
        elif kind == socket.SOCK_STREAM:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # quick restart after TIME_WAIT
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind(("::", port))
        else:
            # All interfaces, to receive from network devices; unregistered senders are dropped (allowlist).
            sock.bind(("0.0.0.0", port))  # nosec B104
        if kind == socket.SOCK_STREAM:
            sock.listen(16)
        sock.settimeout(1.0)
        return sock
    except OSError:
        sock.close()
        raise


def _sockets(kind: int, port: int) -> list[socket.socket]:
    """IPv4 is required (an error if the port is taken); IPv6 is added when the system supports it."""
    socks = [_bind(socket.AF_INET, kind, port)]
    if socket.has_ipv6:
        try:
            socks.append(_bind(socket.AF_INET6, kind, port))
        except OSError:
            pass
    return socks


class _Base:
    def __init__(self, port: int, sources: list[dict]):
        self.port = port
        self.allow = Allowlist(sources)
        self.stop_event = threading.Event()
        self.threads: list[threading.Thread] = []
        self.error: str | None = None
        self.rejected = 0

    def set_sources(self, sources: list[dict]) -> None:
        self.allow = Allowlist(sources)

    def _spawn(self, target, name: str, *args) -> None:
        t = threading.Thread(target=target, args=args, name=name, daemon=True)
        t.start()
        self.threads.append(t)

    def stop(self) -> None:
        self.stop_event.set()
        for t in self.threads:
            t.join(timeout=3)


class SyslogListener(_Base):
    def __init__(self, port: int, sources: list[dict]):
        super().__init__(port, sources)
        self.queue: deque = deque()
        self.dropped: dict[str, int] = {}
        self.rates: dict[str, _Bucket] = {}
        self.lock = threading.Lock()
        self.clients = 0

    def start(self) -> None:
        try:
            udp = _sockets(socket.SOCK_DGRAM, self.port)
            try:
                tcp = _sockets(socket.SOCK_STREAM, self.port)
            except OSError:
                for sk in udp:
                    sk.close()
                raise
        except OSError as exc:
            self.error = f"cannot listen for syslog on port {self.port}: {exc}"
            log.warning(self.error)
            return
        for sk in udp:
            self._spawn(self._udp_loop, "cg-syslog-udp", sk)
        for sk in tcp:
            self._spawn(self._tcp_loop, "cg-syslog-tcp", sk)
        log.info("listening for syslog on UDP and TCP port %d", self.port)

    def accept_line(self, sender: str, data: bytes) -> bool:
        src = self.allow.match(sender)
        if src is None:
            self.rejected += 1
            return False
        line = data[:MAX_LINE].decode("utf-8", errors="replace").strip("\r\n\x00 ")
        if not line:
            return False
        sid = src["id"]
        with self.lock:
            bucket = self.rates.setdefault(sender, _Bucket())
            if not bucket.take() or len(self.queue) >= SYSLOG_QUEUE:
                self.dropped[sid] = self.dropped.get(sid, 0) + 1
                return False
            self.queue.append({"source_id": sid, "sender": sender, "line": line})
        return True

    def _udp_loop(self, sock: socket.socket) -> None:
        with sock:
            while not self.stop_event.is_set():
                try:
                    data, addr = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    sender = _normal_ip(addr[0])
                except ValueError:
                    continue
                # A datagram normally holds one message; some devices batch several lines.
                for part in data.split(b"\n"):
                    self.accept_line(sender, part)

    def _tcp_loop(self, sock: socket.socket) -> None:
        with sock:
            while not self.stop_event.is_set():
                try:
                    conn, addr = sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    sender = _normal_ip(addr[0])
                except ValueError:
                    conn.close()
                    continue
                with self.lock:
                    refuse = self.allow.match(sender) is None or self.clients >= MAX_TCP_CLIENTS
                    if not refuse:
                        self.clients += 1
                if refuse:
                    self.rejected += 1
                    conn.close()
                    continue
                self._spawn(self._tcp_client, f"cg-syslog-{sender}", conn, sender)

    def _tcp_client(self, conn: socket.socket, sender: str) -> None:
        conn.settimeout(TCP_IDLE_SECONDS)
        buf = b""
        try:
            with conn:
                while not self.stop_event.is_set():
                    try:
                        chunk = conn.recv(65536)
                    except (socket.timeout, OSError):
                        break
                    if not chunk:
                        break
                    buf += chunk
                    buf = self._frames(sender, buf)
                    if len(buf) > 4 * MAX_LINE:  # no frame boundary: drop the oversized data
                        self.accept_line(sender, buf[:MAX_LINE])
                        buf = b""
                if buf:
                    self.accept_line(sender, buf)
        finally:
            with self.lock:
                self.clients -= 1

    def _frames(self, sender: str, buf: bytes) -> bytes:
        """RFC 6587: octet counting ("123 <34>...") or newline / NUL separated messages."""
        while buf:
            head = buf[:6]
            space = head.find(b" ")
            if space > 0 and head[:space].isdigit() and buf[space + 1:space + 2] == b"<":
                size = int(head[:space])
                if len(buf) < space + 1 + size:
                    return buf
                self.accept_line(sender, buf[space + 1:space + 1 + size])
                buf = buf[space + 1 + size:]
                continue
            cut = min((i for i in (buf.find(b"\n"), buf.find(b"\x00")) if i >= 0), default=-1)
            if cut < 0:
                return buf
            self.accept_line(sender, buf[:cut])
            buf = buf[cut + 1:]
        return buf

    def take(self, limit: int = 500, max_bytes: int = 900_000) -> tuple[list[dict], dict[str, int]]:
        out, size = [], 0
        with self.lock:
            while self.queue and len(out) < limit:
                item = self.queue[0]
                size += len(item["line"]) + 120
                if out and size > max_bytes:
                    break
                out.append(self.queue.popleft())
            dropped, self.dropped = self.dropped, {}
        return out, dropped

    def put_back(self, items: list[dict], dropped: dict[str, int]) -> None:
        with self.lock:
            self.queue.extendleft(reversed(items))
            while len(self.queue) > SYSLOG_QUEUE:
                old = self.queue.pop()
                self.dropped[old["source_id"]] = self.dropped.get(old["source_id"], 0) + 1
            for sid, n in dropped.items():
                self.dropped[sid] = self.dropped.get(sid, 0) + n


class FlowListener(_Base):
    def __init__(self, port: int, exporters: list[dict], aggregator: flows.Aggregator):
        super().__init__(port, exporters)
        self.aggregator = aggregator
        self.templates = flows.Templates()
        self.errors = 0

    def start(self) -> None:
        try:
            socks = _sockets(socket.SOCK_DGRAM, self.port)
        except OSError as exc:
            self.error = f"cannot listen for NetFlow/IPFIX on UDP port {self.port}: {exc}"
            log.warning(self.error)
            return
        for sk in socks:
            self._spawn(self._loop, "cg-flow-udp", sk)
        log.info("listening for NetFlow/IPFIX on UDP port %d", self.port)

    def handle(self, sender: str, data: bytes) -> int:
        src = self.allow.match(sender)
        if src is None:
            self.rejected += 1
            return 0
        try:
            records, sampling = flows.decode(data, sender, self.templates)
        except (flows.FlowError, ValueError, OSError) as exc:  # OSError: inet_ntoa on bad bytes
            self.errors += 1
            if self.errors <= 5 or self.errors % 1000 == 0:
                log.warning("skipping malformed flow packet from %s: %s", sender, exc)
            return 0
        self.aggregator.add(src["id"], records, sampling)
        return len(records)

    def _loop(self, sock: socket.socket) -> None:
        with sock:
            while not self.stop_event.is_set():
                try:
                    data, addr = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    self.handle(_normal_ip(addr[0]), data)
                except ValueError:
                    continue
