"""Enrolment and the agent's main loop.

The loop sends a heartbeat every `heartbeat_interval` seconds (set by the
server, clamped to 30-3600), uploads the software inventory when the server
says it is due, and forwards new security log lines every 15 seconds. A log
cursor only moves forward after the server accepted the batch.

When the server marks the device as a collector (heartbeat `collector: true`),
a second thread runs the assigned network checks (see collector.py).
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone

from . import VERSION, software, system
from .client import AgentError, AuthError, Client, RateLimited, TransientError
from .collector import Collector
from .config import State, normalize_server
from .logsources import sources_for_platform

log = logging.getLogger("cyberguard_agent")

LOG_INTERVAL = 15
BATCH = 500
MAX_BATCHES_PER_CYCLE = 10
MAX_BACKOFF = 300


def clamp_interval(value) -> int:
    try:
        return max(30, min(3600, int(value)))
    except (TypeError, ValueError):
        return 60


def enroll(state: State, server: str, token: str, force: bool = False) -> dict:
    server = normalize_server(server)
    if state.enrolled() and not force:
        raise AgentError("This machine is already enrolled. Use --force to enrol again (the old credential stops working).")
    facts = system.facts()
    payload = {"token": token.strip(), "machine_key": system.machine_key(state.dir), "agent_version": VERSION,
               **{k: facts[k] for k in ("hostname", "platform", "os_name", "os_version", "arch")}}
    try:
        result = Client(server).post("enroll", payload, auth=False)
    except AuthError as exc:
        raise AgentError(f"Enrolment refused: {exc}. Create a new token in CyberGuard (Endpoints > Enrol devices).") from None
    data = {"server": server, "device_id": result["device_id"], "credential": result["credential"],
            "heartbeat_interval": clamp_interval(result.get("heartbeat_interval")),
            "enrolled_at": datetime.now(timezone.utc).isoformat(), "process_events": False}
    old = state.load()
    if old.get("process_events"):
        data["process_events"] = True
    state.save(data)
    if force:
        state.save_cursors({})
    return {"device_id": result["device_id"], "re_enrolled": bool(result.get("re_enrolled"))}


class Agent:
    def __init__(self, state: State, sources=None, stop: threading.Event | None = None):
        self.state = state
        cfg = state.load()
        if not cfg.get("credential") or not cfg.get("server"):
            raise AgentError("Not enrolled yet. Run: python -m cyberguard_agent enroll --server URL --token TOKEN")
        self.client = Client(normalize_server(cfg["server"]), cfg["credential"])
        self.interval = clamp_interval(cfg.get("heartbeat_interval"))
        self.sources = sources if sources is not None else sources_for_platform(bool(cfg.get("process_events")))
        self.stop = stop or threading.Event()
        self.inventory_due = True
        self.source_status: list[dict] = []
        self.collector_wanted = False
        self._collector: Collector | None = None
        self._collector_thread: threading.Thread | None = None

    # one step each ---------------------------------------------------------
    def check_sources(self) -> None:
        self.source_status = [s.check() for s in self.sources]

    def heartbeat(self) -> None:
        payload = {"agent_version": VERSION, "log_sources": self.source_status, **system.health()}
        resp = self.client.post("heartbeat", {k: v for k, v in payload.items() if v is not None})
        new_interval = clamp_interval(resp.get("heartbeat_interval", self.interval))
        if new_interval != self.interval:
            log.info("heartbeat interval changed to %ss", new_interval)
            self.interval = new_interval
            self.state.save({**self.state.load(), "heartbeat_interval": new_interval})
        self.inventory_due = bool(resp.get("inventory_due"))
        wanted = bool(resp.get("collector"))
        if wanted != self.collector_wanted:
            log.info("collector mode %s by the server", "enabled" if wanted else "disabled")
        self.collector_wanted = wanted

    def inventory(self) -> None:
        items, note = software.inventory()
        facts = system.facts()
        payload = {k: facts[k] for k in ("hostname", "os_name", "os_version", "arch", "cpu_count", "memory_total_mb")
                   if facts.get(k) is not None}
        resp = self.client.post("inventory", {**payload, "software": items})
        log.info("inventory sent: %s (%s stored)", note, resp.get("software_stored"))
        self.inventory_due = False

    def forward_logs(self) -> int:
        """Send new events from every active source. Returns how many were accepted."""
        sent = 0
        for source in self.sources:
            for _ in range(MAX_BATCHES_PER_CYCLE):
                cursors = self.state.cursors()
                try:
                    events, new_cursor = source.read(cursors, BATCH)
                except (OSError, ValueError) as exc:
                    log.warning("%s: cannot read: %s", source.name, exc)
                    break
                if events:
                    try:
                        resp = self.client.post("events", {"format": source.fmt, "events": events})
                    except AgentError as exc:
                        if isinstance(exc, (AuthError, RateLimited)):
                            raise
                        # The server refused this batch as invalid: skip it so the agent does not stall.
                        log.warning("%s: server rejected %d events (%s); skipping them", source.name, len(events), exc)
                    else:
                        sent += int(resp.get("accepted", 0))
                        if resp.get("rejected"):
                            log.info("%s: %s events not understood by the server", source.name, resp["rejected"])
                if new_cursor:
                    self.state.save_cursors({**cursors, **new_cursor})
                if len(events) < BATCH:
                    break
        return sent

    # loop --------------------------------------------------------------------
    def once(self) -> dict:
        self.check_sources()
        self.heartbeat()
        self.inventory()
        sent = self.forward_logs()
        # Sources start at the end of their log on first run; a second read picks up anything new since.
        result = {"events_sent": sent, "sources": self.source_status, "collector": None}
        if self.collector_wanted:
            result["collector"] = Collector(self.client, self.state, self.stop).once()
        return result

    def _sync_collector(self) -> None:
        """Start or stop the collector thread to match what the server asked for."""
        alive = self._collector_thread is not None and self._collector_thread.is_alive()
        if self._collector is not None and self._collector.auth_failed:
            raise AuthError("credential rejected (collector)")
        if self.collector_wanted and not alive:
            self._collector = Collector(self.client, self.state, threading.Event())
            self._collector_thread = threading.Thread(target=self._collector.run, name="cg-collector", daemon=True)
            self._collector_thread.start()
        elif not self.collector_wanted and alive:
            self._collector.stop.set()

    def run(self) -> None:
        log.info("CyberGuard agent %s started; server %s", VERSION, self.client.server)
        next_beat = next_logs = next_check = 0.0
        backoff = 0
        while not self.stop.is_set():
            now = time.monotonic()
            try:
                if now >= next_check:
                    self.check_sources()
                    next_check = now + 600
                if now >= next_beat:
                    self.heartbeat()
                    next_beat = now + self.interval
                    self._sync_collector()
                if self.inventory_due:
                    self.inventory()
                if now >= next_logs:
                    sent = self.forward_logs()
                    if sent:
                        log.info("forwarded %d security events", sent)
                    next_logs = now + LOG_INTERVAL
                backoff = 0
            except AuthError:
                raise
            except RateLimited as exc:
                log.warning("rate limited by the server; waiting %ss", exc.retry_after)
                self.stop.wait(exc.retry_after)
                continue
            except (TransientError, AgentError) as exc:
                backoff = min(MAX_BACKOFF, max(15, backoff * 2))
                log.warning("%s; retrying in %ss", exc, backoff)
                self.stop.wait(backoff)
                continue
            self.stop.wait(max(1.0, min(next_beat, next_logs) - time.monotonic()))
        if self._collector is not None:
            self._collector.stop.set()
        log.info("agent stopped")
