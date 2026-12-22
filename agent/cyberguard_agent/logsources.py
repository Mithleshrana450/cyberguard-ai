"""OS security log readers.

Each source returns a batch of events plus the cursor state to save once the
server has accepted that batch, so nothing is lost while a machine is offline
and nothing is sent twice. On first start every source begins at the current
end of its log (no history is uploaded).

Linux:   /var/log/auth.log or /var/log/secure, or the systemd journal (auth and
         authpriv facilities) when those files are missing or not readable.
         Only authentication / account-management lines are sent.
Windows: the Security event log via wevtutil: sign-ins (interactive, network,
         RDP), failed sign-ins, account creation, lockouts, privileged-group
         membership changes and log clearing. Only the fields the CyberGuard
         detection rules use are sent. Process-creation events (4688) only if
         enabled in the agent config, because command lines can contain
         sensitive data.
"""

from __future__ import annotations

import json
import os
import re
import shutil
# Fixed argument lists only, never a shell.
import subprocess  # nosec B404
import sys
# Local OS output, DTDs rejected before parsing.
import xml.etree.ElementTree as ET  # nosec B405
from datetime import datetime, timedelta, timezone
from pathlib import Path

MAX_READ_BYTES = 256 * 1024
AUTH_FILES = ("/var/log/auth.log", "/var/log/secure")
RELEVANT_PROCS = re.compile(
    r"^\S+\s+\S+\s+(?:sshd|sudo|su|useradd|userdel|usermod|groupadd|groupmod|gpasswd|passwd|chpasswd|"
    r"login|systemd-logind)(?:\[\d+\])?:\s")
CLASSIC_TS = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d\d:\d\d:\d\d)\s")


def status(name: str, state: str, detail: str = "") -> dict:
    return {"name": name, "status": state, "detail": detail[:300]}


# ------------------------------------------------------------------ Linux

def relevant(line: str) -> bool:
    if "authentication failure" in line:
        return True
    # Classic "Mon DD HH:MM:SS host proc:" has 3 time tokens; ISO has 1. Normalise for the check.
    probe = CLASSIC_TS.sub("TS ", line, count=1)
    return bool(RELEVANT_PROCS.match(probe))


def localize(line: str, now: datetime | None = None) -> str:
    """Rewrite a classic syslog timestamp (no year, no zone) as ISO 8601 with this machine's offset."""
    m = CLASSIC_TS.match(line)
    if not m:
        return line
    now = now or datetime.now().astimezone()
    try:
        naive = datetime.strptime(f"{now.year} {' '.join(m.group('ts').split())}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return line
    if naive > now.replace(tzinfo=None) + timedelta(days=1):  # December lines read in January
        naive = naive.replace(year=naive.year - 1)
    return naive.astimezone().isoformat(timespec="seconds") + line[m.end() - 1:]


class AuthLogFile:
    name, fmt = "linux_auth_file", "linux_auth"

    def __init__(self, candidates=AUTH_FILES):
        self.candidates = candidates

    def path(self) -> str | None:
        return next((p for p in self.candidates if os.path.exists(p)), None)

    def check(self) -> dict:
        path = self.path()
        if not path:
            return status(self.name, "unavailable", "no /var/log/auth.log or /var/log/secure")
        try:
            with open(path, "rb"):
                pass
        except PermissionError:
            return status(self.name, "denied", f"{path}: permission denied (agent user needs the adm group)")
        except OSError as exc:
            return status(self.name, "error", f"{path}: {exc}")
        return status(self.name, "ok", f"reading {path}")

    def read(self, cursors: dict, limit: int) -> tuple[list, dict]:
        path = self.path()
        if not path:
            return [], {}
        st = os.stat(path)
        cur = cursors.get("auth_log") or {}
        offset = cur.get("offset", 0)
        if not cur:
            offset = st.st_size  # first start: begin at the end, no history
        elif cur.get("path") != path or cur.get("inode") != st.st_ino or st.st_size < offset:
            offset = 0  # rotated or truncated: read the new file from the start
        events, consumed = [], 0
        with open(path, "rb") as fh:
            fh.seek(offset)
            data = fh.read(MAX_READ_BYTES)
        for raw in data.splitlines(keepends=True):
            if not raw.endswith(b"\n"):
                break  # incomplete last line: read it next time
            consumed += len(raw)
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if line and relevant(line):
                events.append(localize(line))
                if len(events) >= limit:
                    break
        return events, {"auth_log": {"path": path, "inode": st.st_ino, "offset": offset + consumed}}


class Journal:
    name, fmt = "linux_journal", "linux_auth"
    FILTER = ["SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"]  # auth, authpriv

    def __init__(self):
        self.exe = shutil.which("journalctl")

    def _run(self, args: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run([self.exe, "--no-pager", *args], capture_output=True, text=True,  # nosec B603
                              timeout=60)

    def check(self) -> dict:
        if not self.exe:
            return status(self.name, "unavailable", "journalctl not found")
        try:
            res = self._run(["-n", "0", "--show-cursor", *self.FILTER])
        except (OSError, subprocess.SubprocessError) as exc:
            return status(self.name, "error", str(exc))
        if "insufficient permissions" in (res.stderr or "").lower() or res.returncode != 0:
            return status(self.name, "denied", "journal not readable (agent user needs the systemd-journal group)")
        return status(self.name, "ok", "reading the systemd journal (auth, authpriv)")

    def read(self, cursors: dict, limit: int) -> tuple[list, dict]:
        cursor = cursors.get("journal_cursor")
        if not cursor:
            res = self._run(["-n", "0", "--show-cursor", *self.FILTER])
            m = re.search(r"^-- cursor: (.+)$", res.stdout or "", re.M)
            return [], ({"journal_cursor": m.group(1).strip()} if m else {})
        proc = subprocess.Popen([self.exe, "--no-pager", "-o", "json", f"--after-cursor={cursor}",  # nosec B603
                                 *self.FILTER], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        events, last = [], cursor
        try:
            for raw in proc.stdout:
                try:
                    entry = json.loads(raw)
                except ValueError:
                    continue
                last = entry.get("__CURSOR", last)
                line = self._line(entry)
                if line and relevant(line):
                    events.append(line)
                    if len(events) >= limit:
                        break
        finally:
            proc.kill()
            proc.wait(timeout=10)
        return events, {"journal_cursor": last}

    @staticmethod
    def _line(entry: dict) -> str | None:
        msg = entry.get("MESSAGE")
        if isinstance(msg, list):  # non-UTF-8 messages come as byte arrays
            msg = bytes(x for x in msg if isinstance(x, int) and 0 <= x < 256).decode("utf-8", "replace")
        if not isinstance(msg, str) or not msg:
            return None
        try:
            ts = datetime.fromtimestamp(int(entry["__REALTIME_TIMESTAMP"]) / 1e6, tz=timezone.utc)
        except (KeyError, ValueError, TypeError, OverflowError, OSError):
            return None
        ident = entry.get("SYSLOG_IDENTIFIER") or entry.get("_COMM") or "unknown"
        pid = entry.get("SYSLOG_PID") or entry.get("_PID")
        host = entry.get("_HOSTNAME") or "localhost"
        return f"{ts.isoformat(timespec='seconds')} {host} {ident}{f'[{pid}]' if pid else ''}: {msg}"


class LinuxAuth:
    """auth.log/secure if readable, otherwise the journal."""

    name, fmt = "linux_auth", "linux_auth"

    def __init__(self, file_source=None, journal=None):
        self.file = file_source or AuthLogFile()
        self.journal = journal or Journal()
        self.active = None
        self._status = status(self.name, "unavailable", "not checked yet")

    def check(self) -> dict:
        f = self.file.check()
        if f["status"] == "ok":
            self.active, self._status = self.file, status(self.name, "ok", f["detail"])
            return self._status
        j = self.journal.check()
        if j["status"] == "ok":
            self.active = self.journal
            self._status = status(self.name, "ok", j["detail"] + (f" ({f['detail']})" if f["status"] == "denied" else ""))
            return self._status
        self.active = None
        worst = "denied" if "denied" in (f["status"], j["status"]) else "unavailable"
        self._status = status(self.name, worst, f"{f['detail']}; {j['detail']}")
        return self._status

    def read(self, cursors: dict, limit: int) -> tuple[list, dict]:
        if self.active is None:
            return [], {}
        return self.active.read(cursors, limit)


# ------------------------------------------------------------------ Windows

EVENT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
BASE_EVENT_IDS = (4624, 4625, 4720, 4728, 4732, 4756, 4740, 1102)
KEEP_FIELDS = ("TargetUserName", "TargetDomainName", "SubjectUserName", "IpAddress", "LogonType", "MemberName",
               "MemberSid", "WorkstationName", "Status", "SubStatus")
PROCESS_FIELDS = ("NewProcessName", "CommandLine", "ParentProcessName")
INTERACTIVE_LOGON_TYPES = {"2", "3", "7", "10", "11"}
SERVICE_DOMAINS = {"window manager", "font driver host", "nt authority"}


class WindowsSecurity:
    name, fmt = "windows_security", "windows_security"

    def __init__(self, process_events: bool = False, runner=None):
        root = os.environ.get("SystemRoot", r"C:\Windows")
        self.exe = str(Path(root) / "System32" / "wevtutil.exe")
        self.event_ids = BASE_EVENT_IDS + ((4688,) if process_events else ())
        self.process_events = process_events
        self._runner = runner or self._run

    def _run(self, args: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run([self.exe, *args], capture_output=True, text=True, timeout=60)  # nosec B603

    def check(self) -> dict:
        if not sys.platform.startswith("win") and self._runner == self._run:
            return status(self.name, "unavailable", "not Windows")
        try:
            res = self._runner(["qe", "Security", "/c:1", "/rd:true", "/f:xml"])
        except (OSError, subprocess.SubprocessError) as exc:
            return status(self.name, "error", str(exc))
        if res.returncode != 0:
            text = (res.stderr or res.stdout or "").strip()
            if res.returncode == 5 or "denied" in text.lower():
                return status(self.name, "denied", "Security log needs Administrator/SYSTEM (run as the installed service)")
            return status(self.name, "error", text[:200] or f"wevtutil exit {res.returncode}")
        return status(self.name, "ok", "reading the Security event log"
                      + (" (including process creation)" if self.process_events else ""))

    @staticmethod
    def parse(xml_text: str) -> list[dict]:
        text = (xml_text or "").strip()
        if not text:
            return []
        if "<!DOCTYPE" in text or "<!ENTITY" in text:
            raise ValueError("unexpected DTD in event log output")
        # Wevtutil output, DTDs rejected above.
        root = ET.fromstring(f"<Events>{text}</Events>")  # nosec B314
        events = []
        for ev in root.findall(f"{EVENT_NS}Event"):
            system = ev.find(f"{EVENT_NS}System")
            if system is None:
                continue
            try:
                record = {
                    "EventID": int(system.findtext(f"{EVENT_NS}EventID") or ""),
                    "EventRecordID": int(system.findtext(f"{EVENT_NS}EventRecordID") or ""),
                }
            except ValueError:
                continue
            created = system.find(f"{EVENT_NS}TimeCreated")
            record["TimeCreated"] = created.get("SystemTime") if created is not None else None
            record["Computer"] = system.findtext(f"{EVENT_NS}Computer") or ""
            data = {}
            for container in (ev.find(f"{EVENT_NS}EventData"), ev.find(f"{EVENT_NS}UserData")):
                if container is None:
                    continue
                for node in container.iter():
                    if node.tag == f"{EVENT_NS}Data" and node.get("Name"):
                        data[node.get("Name")] = (node.text or "").strip()
                    elif node is not container and len(node) == 0 and node.text:
                        data.setdefault(node.tag.split("}")[-1], node.text.strip())
            record["data"] = data
            events.append(record)
        return events

    def keep(self, record: dict) -> dict | None:
        """Drop noisy service sign-ins; keep only the fields the detection rules use."""
        eid, data = record["EventID"], record["data"]
        if eid == 4624:
            user = data.get("TargetUserName", "")
            if (data.get("LogonType") not in INTERACTIVE_LOGON_TYPES or user.endswith("$")
                    or user.upper() in ("SYSTEM", "ANONYMOUS LOGON", "LOCAL SERVICE", "NETWORK SERVICE")
                    or data.get("TargetDomainName", "").lower() in SERVICE_DOMAINS):
                return None
        out = {"EventID": eid, "EventRecordID": record["EventRecordID"], "TimeCreated": record["TimeCreated"],
               "Computer": record["Computer"]}
        fields = KEEP_FIELDS + (PROCESS_FIELDS if eid == 4688 else ())
        for f in fields:
            if data.get(f) not in (None, "", "-"):
                out[f] = data[f][:1000]
        return out

    def read(self, cursors: dict, limit: int) -> tuple[list, dict]:
        last = cursors.get("windows_record_id")
        if last is None:
            res = self._runner(["qe", "Security", "/c:1", "/rd:true", "/f:xml"])
            latest = self.parse(res.stdout) if res.returncode == 0 else []
            return [], ({"windows_record_id": latest[0]["EventRecordID"]} if latest else {})
        ids = " or ".join(f"EventID={i}" for i in self.event_ids)
        query = f"*[System[(EventRecordID>{int(last)}) and ({ids})]]"
        res = self._runner(["qe", "Security", f"/q:{query}", "/f:xml", f"/c:{int(limit)}"])
        if res.returncode != 0:
            raise OSError((res.stderr or "wevtutil failed").strip()[:200])
        records = self.parse(res.stdout)
        if not records:
            return [], {}
        events = [e for e in (self.keep(r) for r in records) if e]
        return events, {"windows_record_id": max(r["EventRecordID"] for r in records)}


def sources_for_platform(process_events: bool = False) -> list:
    if sys.platform.startswith("win"):
        return [WindowsSecurity(process_events=process_events)]
    if sys.platform.startswith("linux"):
        return [LinuxAuth()]
    return []
