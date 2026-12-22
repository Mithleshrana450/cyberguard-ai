"""Network checks run by a collector: ICMP ping, TCP connect and host discovery.

* ping uses the operating system's `ping` (no raw sockets, no extra privileges)
  with a fixed argument list and a validated target that can never be read as
  an option.
* TCP checks only open and close a connection; nothing is sent.
* Discovery is a TCP connect sweep of a short list of common ports, limited to
  private IPv4 ranges of at most 254 hosts, with bounded concurrency.
"""

from __future__ import annotations

import ipaddress
import math
import re
import shutil
import socket
# Fixed argument lists only, never a shell.
import subprocess  # nosec B404
import sys
import time
from concurrent.futures import ThreadPoolExecutor

_HOSTNAME = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$")
_REPLY_TIME = re.compile(r"[=<]\s*(\d+(?:[.,]\d+)?)\s*ms", re.IGNORECASE)
PING_COUNT = 3
DISCOVERY_MAX_PREFIX = 24
DISCOVERY_WORKERS = 48
DISCOVERY_CONNECT_TIMEOUT = 0.5
MAX_DISCOVERY_PORTS = 32


class CheckError(Exception):
    pass


def valid_target(target: str) -> str:
    """An IP literal or hostname. Anything else (including '-x' options) is refused."""
    target = (target or "").strip()
    if target.startswith("[") and target.endswith("]"):
        target = target[1:-1]
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        pass
    if not _HOSTNAME.match(target):
        raise CheckError(f"invalid target {target!r}")
    return target


def _ping_command(target: str, count: int, timeout_ms: int) -> list[str]:
    exe = shutil.which("ping")
    if not exe:
        raise CheckError("ping command not found on this collector")
    if sys.platform.startswith("win"):
        return [exe, "-n", str(count), "-w", str(timeout_ms), target]
    wait = str(max(1, math.ceil(timeout_ms / 1000)))
    if sys.platform == "darwin":
        return [exe, "-n", "-c", str(count), "-t", str(count + int(wait)), target]
    return [exe, "-n", "-c", str(count), "-W", wait, target]


def parse_ping(output: str, count: int) -> tuple[int, list[float]]:
    """Locale-independent: a reply line carries 'TTL=' in every language ping prints."""
    replies, times = 0, []
    for line in output.splitlines():
        if "ttl=" not in line.lower():
            continue
        replies += 1
        m = _REPLY_TIME.search(line)
        if m:
            times.append(float(m.group(1).replace(",", ".")))
    return min(replies, count), times


def ping(target: str, timeout_ms: int = 2000, count: int = PING_COUNT) -> dict:
    cmd = _ping_command(valid_target(target), count, timeout_ms)
    started = time.perf_counter()
    try:
        # Absolute path from shutil.which; fixed arguments; validated target; no shell.
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace",  # nosec B603
                              timeout=count * (timeout_ms / 1000 + 1) + 5)
    except subprocess.TimeoutExpired:
        return {"ok": False, "loss_pct": 100.0, "latency_ms": None, "error": "ping timed out"}
    replies, times = parse_ping(proc.stdout, count)
    loss = round(100.0 * (count - replies) / count, 1)
    if replies:
        latency = round(sum(times) / len(times), 2) if times else round((time.perf_counter() - started) * 1000 / count, 2)
        return {"ok": True, "loss_pct": loss, "latency_ms": latency, "error": None}
    text = (proc.stderr or proc.stdout or "").strip()
    if "not permitted" in text.lower() or "permission denied" in text.lower():
        error = "ping is not permitted for the agent's account on this collector"
    else:
        last = [ln.strip() for ln in text.splitlines() if ln.strip()]
        error = f"no reply ({last[-1][:150]})" if last and proc.returncode not in (0, 1) else "no reply (100% loss)"
    return {"ok": False, "loss_pct": 100.0, "latency_ms": None, "error": error}


def tcp(target: str, port: int, timeout_ms: int = 2000) -> dict:
    target = valid_target(target)
    if not 1 <= int(port) <= 65535:
        raise CheckError("invalid port")
    started = time.perf_counter()
    try:
        with socket.create_connection((target, int(port)), timeout=timeout_ms / 1000):
            pass
    except ConnectionRefusedError:
        return {"ok": False, "latency_ms": None, "error": f"connection refused on port {port}"}
    except socket.timeout:
        return {"ok": False, "latency_ms": None, "error": f"timed out after {timeout_ms} ms"}
    except socket.gaierror:
        return {"ok": False, "latency_ms": None, "error": f"cannot resolve {target}"}
    except OSError as exc:
        return {"ok": False, "latency_ms": None, "error": (exc.strerror or str(exc))[:150]}
    return {"ok": True, "latency_ms": round((time.perf_counter() - started) * 1000, 2), "error": None}


# ---------------------------------------------------------------- discovery

def discovery_network(target_range: str) -> ipaddress.IPv4Network:
    """Same rules as the server: private IPv4, not loopback/link-local, at most /24."""
    try:
        net = ipaddress.ip_network(target_range, strict=False)
    except ValueError:
        raise CheckError(f"invalid range {target_range!r}") from None
    if net.version != 4 or not net.is_private or net.is_loopback or net.is_link_local or net.is_multicast:
        raise CheckError("discovery is limited to private IPv4 ranges")
    if net.prefixlen < DISCOVERY_MAX_PREFIX:
        raise CheckError("discovery ranges are limited to /24 (254 hosts)")
    return net


def _port_open(ip: str, port: int) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=DISCOVERY_CONNECT_TIMEOUT):
            return True
    except OSError:
        return False


def _reverse(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0][:255]
    except (OSError, UnicodeError):
        return None


def discover(target_range: str, ports: list[int], stop=None) -> list[dict]:
    net = discovery_network(target_range)
    ports = sorted({int(p) for p in ports if 1 <= int(p) <= 65535})[:MAX_DISCOVERY_PORTS]
    if not ports:
        raise CheckError("no ports to check")
    hosts = [str(h) for h in net.hosts()] or [str(net.network_address)]
    found: dict[str, list[int]] = {}
    with ThreadPoolExecutor(max_workers=DISCOVERY_WORKERS) as pool:
        futures = {}
        for ip in hosts:
            for port in ports:
                if stop is not None and stop.is_set():
                    break
                futures[pool.submit(_port_open, ip, port)] = (ip, port)
        for fut, (ip, port) in futures.items():
            if fut.result():
                found.setdefault(ip, []).append(port)
        names = dict(zip(found, pool.map(_reverse, list(found))))
    return [{"ip": ip, "open_ports": sorted(found[ip]), "hostname": names.get(ip)}
            for ip in sorted(found, key=lambda a: ipaddress.IPv4Address(a))]
