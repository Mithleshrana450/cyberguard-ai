"""Collector mode: run the network checks the server assigns to this device.

The server sends check *definitions* (type, target, port, interval). Each one
is validated again here before it runs; nothing from the server is executed
as a command. SNMP community strings come from the local snmp.json profiles.

Results are batched and sent every few seconds. If the server cannot be
reached, results are kept in memory (up to MAX_QUEUE) and sent later.
"""

from __future__ import annotations

import logging
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from . import VERSION, netcheck, snmp
from .client import AgentError, AuthError, Client, RateLimited, TransientError
from .config import State

log = logging.getLogger("cyberguard_agent")

CONFIG_INTERVAL = 60
FLUSH_INTERVAL = 5
MAX_QUEUE = 2000
BATCH = 500
WORKERS = 16
MIN_INTERVAL = {"icmp": 30, "tcp": 30, "snmp": 60}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Collector:
    def __init__(self, client: Client, state: State, stop: threading.Event | None = None):
        self.client = client
        self.state = state
        self.stop = stop or threading.Event()
        self.enabled = False
        self.monitors: dict[str, dict] = {}
        self.next_run: dict[str, float] = {}
        self.running: set[str] = set()
        self.snmp_prev: dict[str, tuple[float, dict]] = {}
        self.queue: list[dict] = []
        self.lock = threading.Lock()
        self.jobs_running: set[str] = set()
        self.pool = ThreadPoolExecutor(max_workers=WORKERS, thread_name_prefix="cg-check")
        self.auth_failed = False

    # ------------------------------------------------------------------ config
    def refresh(self) -> list[dict]:
        cfg = self.client.post("collector/config", {"agent_version": VERSION})
        self.enabled = bool(cfg.get("enabled"))
        fresh = {}
        for m in cfg.get("monitors") or []:
            try:
                fresh[str(m["id"])] = self._validate(m)
            except (KeyError, TypeError, ValueError, netcheck.CheckError) as exc:
                log.warning("ignoring invalid monitor definition %s: %s", m.get("id") if isinstance(m, dict) else "?", exc)
        now = time.monotonic()
        for mid, m in fresh.items():
            old = self.monitors.get(mid)
            if old is None or old != m:
                self.next_run[mid] = now + random.uniform(0, min(10, m["interval"]))  # scheduling jitter, not crypto: nosec B311
                if old is not None and old["target"] != m["target"]:
                    self.snmp_prev.pop(mid, None)
        for mid in set(self.monitors) - set(fresh):
            self.next_run.pop(mid, None)
            self.snmp_prev.pop(mid, None)
        self.monitors = fresh
        return [j for j in cfg.get("discovery") or [] if isinstance(j, dict)]

    @staticmethod
    def _validate(m: dict) -> dict:
        kind = m["type"]
        if kind not in MIN_INTERVAL:
            raise ValueError(f"unknown check type {kind!r}")
        port = m.get("port")
        if kind == "tcp" and not (isinstance(port, int) and 1 <= port <= 65535):
            raise ValueError("tcp check without a valid port")
        if kind == "snmp":
            port = port if isinstance(port, int) and 1 <= port <= 65535 else 161
        return {
            "type": kind, "target": netcheck.valid_target(m["target"]), "port": port if kind != "icmp" else None,
            "interval": max(MIN_INTERVAL[kind], min(3600, int(m.get("interval") or 60))),
            "timeout_ms": max(200, min(10000, int(m.get("timeout_ms") or 2000))),
            "snmp_profile": str(m.get("snmp_profile") or "default")[:40],
        }

    # ------------------------------------------------------------------ checks
    def run_check(self, mid: str, m: dict) -> dict:
        checked_at = _now_iso()
        try:
            if m["type"] == "icmp":
                res = netcheck.ping(m["target"], m["timeout_ms"])
            elif m["type"] == "tcp":
                res = netcheck.tcp(m["target"], m["port"], m["timeout_ms"])
            else:
                res = self._snmp(mid, m)
        except (netcheck.CheckError, snmp.SnmpError, OSError, ValueError) as exc:
            res = {"ok": False, "error": str(exc)[:300]}
        return {"monitor_id": mid, "checked_at": checked_at,
                **{k: v for k, v in res.items() if k in ("ok", "latency_ms", "loss_pct", "error", "snmp")}}

    def _snmp(self, mid: str, m: dict) -> dict:
        profile = self.state.snmp_profiles().get(m["snmp_profile"])
        if not profile or not profile.get("community"):
            return {"ok": False, "error": f"SNMP profile '{m['snmp_profile']}' is not configured on this collector "
                                          f"(run: python -m cyberguard_agent snmp-profile set {m['snmp_profile']})"}
        started = time.perf_counter()
        client = snmp.SnmpClient(m["target"], profile["community"], m["port"], timeout=m["timeout_ms"] / 1000)
        data = snmp.poll_interfaces(client)
        now = time.monotonic()
        prev = self.snmp_prev.get(mid)
        interfaces = snmp.compute_rates(data, prev[1] if prev else None, now - prev[0] if prev else 0)
        self.snmp_prev[mid] = (now, data)
        return {"ok": True, "latency_ms": round((time.perf_counter() - started) * 1000 / max(1, client.requests), 2),
                "snmp": {"sys_name": data["sys_name"], "sys_descr": data["sys_descr"],
                         "sys_uptime_seconds": data["sys_uptime_seconds"], "interfaces": interfaces}}

    def _done(self, mid: str, fut) -> None:
        try:
            result = fut.result()
        except Exception as exc:  # noqa: BLE001 - a bug in one check must not stop the collector
            log.exception("check %s crashed", mid)
            result = {"monitor_id": mid, "checked_at": _now_iso(), "ok": False, "error": f"agent error: {exc}"[:300]}
        with self.lock:
            self.running.discard(mid)
            self.queue.append(result)
            if len(self.queue) > MAX_QUEUE:
                del self.queue[: len(self.queue) - MAX_QUEUE]

    def schedule_due(self) -> int:
        now = time.monotonic()
        started = 0
        for mid, m in list(self.monitors.items()):
            with self.lock:
                if mid in self.running or self.next_run.get(mid, 0) > now:
                    continue
                self.running.add(mid)
            self.next_run[mid] = now + m["interval"]
            fut = self.pool.submit(self.run_check, mid, m)
            fut.add_done_callback(lambda f, mid=mid: self._done(mid, f))
            started += 1
        return started

    def flush(self) -> int:
        sent = 0
        while True:
            with self.lock:
                batch = self.queue[:BATCH]
            if not batch:
                return sent
            try:
                resp = self.client.post("collector/results", {"results": batch})
            except AgentError as exc:
                if isinstance(exc, (AuthError, RateLimited, TransientError)):
                    raise
                if getattr(exc, "status", None) == 409:  # collector mode turned off
                    self.enabled = False
                    self.monitors.clear()
                log.warning("server rejected %d results (%s); dropping them", len(batch), exc)
            else:
                sent += int(resp.get("accepted", 0))
            with self.lock:
                del self.queue[: len(batch)]

    # ------------------------------------------------------------------ discovery
    def run_discovery(self, job: dict) -> None:
        job_id = str(job.get("id"))
        try:
            hosts = netcheck.discover(str(job.get("target_range")), list(job.get("ports") or []), self.stop)
            payload = {"job_id": job_id, "hosts": hosts[:256]}
            log.info("discovery %s: %d hosts with open ports in %s", job_id, len(hosts), job.get("target_range"))
        except (netcheck.CheckError, OSError, ValueError, TypeError) as exc:
            payload = {"job_id": job_id, "hosts": [], "error": str(exc)[:300]}
        for attempt in range(5):
            try:
                self.client.post("collector/discovery", payload)
                break
            except (TransientError, RateLimited):
                self.stop.wait(15 * (attempt + 1))
            except AgentError as exc:
                log.warning("discovery %s result refused: %s", job_id, exc)
                break
        with self.lock:
            self.jobs_running.discard(job_id)

    def start_jobs(self, jobs: list[dict], wait: bool = False) -> None:
        threads = []
        for job in jobs:
            job_id = str(job.get("id"))
            with self.lock:
                if job_id in self.jobs_running:
                    continue
                self.jobs_running.add(job_id)
            t = threading.Thread(target=self.run_discovery, args=(job,), name=f"cg-discovery-{job_id[:8]}", daemon=True)
            t.start()
            threads.append(t)
        if wait:
            for t in threads:
                t.join()

    # ------------------------------------------------------------------ modes
    def once(self) -> dict:
        """Refresh, run every monitor once, run discovery jobs to completion, send everything."""
        jobs = self.refresh()
        if not self.enabled:
            return {"enabled": False, "checks": 0, "sent": 0}
        for mid in self.monitors:
            self.next_run[mid] = 0
        started = self.schedule_due()
        self.start_jobs(jobs, wait=True)
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            with self.lock:
                if not self.running:
                    break
            time.sleep(0.2)
        return {"enabled": True, "checks": started, "sent": self.flush(), "discovery": len(jobs)}

    def run(self) -> None:
        log.info("collector mode active")
        next_config = next_flush = 0.0
        backoff = 0
        while not self.stop.is_set():
            now = time.monotonic()
            try:
                if now >= next_config:
                    self.start_jobs(self.refresh())
                    next_config = now + CONFIG_INTERVAL
                    if not self.enabled:
                        break
                self.schedule_due()
                if now >= next_flush:
                    self.flush()
                    next_flush = now + FLUSH_INTERVAL
                backoff = 0
            except AuthError:
                self.auth_failed = True
                break
            except RateLimited as exc:
                self.stop.wait(exc.retry_after)
                continue
            except (TransientError, AgentError) as exc:
                backoff = min(300, max(15, backoff * 2))
                log.warning("collector: %s; retrying in %ss", exc, backoff)
                self.stop.wait(backoff)
                continue
            self.stop.wait(1.0)
        try:
            self.flush()
        except AgentError:
            pass
        self.pool.shutdown(wait=False)
        log.info("collector mode stopped")
