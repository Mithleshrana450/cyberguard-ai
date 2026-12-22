"""Agent tests: run with `python -m pytest agent/tests` (standard library + pytest only)."""

from __future__ import annotations

import json
import os
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from subprocess import CompletedProcess

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cyberguard_agent import logsources, runner  # noqa: E402
from cyberguard_agent.client import AgentError, AuthError, Client, RateLimited, TransientError  # noqa: E402
from cyberguard_agent.config import ConfigError, State, normalize_server  # noqa: E402
from cyberguard_agent.logsources import AuthLogFile, Journal, WindowsSecurity, localize, relevant  # noqa: E402


# ---------------------------------------------------------------- config

def test_server_url_rules():
    assert normalize_server("https://cg.example.com/") == "https://cg.example.com"
    assert normalize_server("http://127.0.0.1:8077") == "http://127.0.0.1:8077"
    assert normalize_server("http://localhost:5173") == "http://localhost:5173"
    for bad in ("http://cg.example.com", "ftp://x", "https://user:pw@cg.example.com", "https://x/?a=1", "cg.example.com"):
        with pytest.raises(ConfigError):
            normalize_server(bad)


def test_state_roundtrip(tmp_path):
    st = State(tmp_path / "state")
    assert not st.enrolled()
    st.save({"server": "https://x", "credential": "cgd_a_b"})
    st.save_cursors({"auth_log": {"offset": 5}})
    assert st.enrolled() and st.cursors()["auth_log"]["offset"] == 5
    assert not list((tmp_path / "state").glob(".tmp-*"))
    if os.name == "posix":
        assert oct((tmp_path / "state" / "state.json").stat().st_mode & 0o777) == "0o600"


# ---------------------------------------------------------------- linux logs

def test_relevant_and_localize():
    assert relevant("Dec 22 10:00:01 web1 sshd[12]: Failed password for root from 203.0.113.9 port 22 ssh2")
    assert relevant("2026-12-22T10:00:01+01:00 web1 sudo: alice : TTY=pts/0 ; COMMAND=/bin/ls")
    assert relevant("Dec 22 10:00:01 web1 useradd[5]: new user: name=bob, UID=1001")
    assert relevant("Dec 22 10:00:01 web1 polkitd[5]: pam_unix(polkit-1:auth): authentication failure; user=bob")
    assert not relevant("Dec 22 10:00:01 web1 CRON[99]: pam_unix(cron:session): session opened for user root")
    assert not relevant("Dec 22 10:00:01 web1 kernel: something sshd: happened")

    now = datetime(2026, 12, 22, 12, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    out = localize("Dec 22 10:00:01 web1 sshd[1]: Accepted password for a from 10.0.0.1 port 1 ssh2", now)
    assert out.startswith("2026-12-22T10:00:01") and " web1 sshd[1]: Accepted" in out
    assert out[19] in "+-"  # carries this machine's UTC offset
    jan = datetime(2027, 1, 1, 0, 30).astimezone()
    assert localize("Dec 31 23:59:00 h sshd[1]: x", jan).startswith("2026-12-31")
    iso = "2026-12-22T10:00:01+00:00 web1 sshd[1]: x"
    assert localize(iso) == iso


def _ssh(i, host="web1"):
    return f"Dec 22 10:00:{i % 60:02d} {host} sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2\n"


def test_auth_log_tailing(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("".join(_ssh(i) for i in range(5)), encoding="utf-8")
    src = AuthLogFile(candidates=(str(log),))
    assert src.check()["status"] == "ok"
    events, cur = src.read({}, 500)
    assert events == [] and cur["auth_log"]["offset"] == log.stat().st_size  # first start: no history

    with open(log, "a", encoding="utf-8") as fh:
        fh.write(_ssh(10) + "Dec 22 10:00:11 web1 CRON[1]: noise\n" + _ssh(12) + "Dec 22 10:00:13 web1 sshd[1]: partial")
    events, cur2 = src.read(cur, 500)
    assert len(events) == 2 and all(e.startswith("20") for e in events)  # localized timestamps
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(" line\n")
    events, cur3 = src.read(cur2, 500)
    assert len(events) == 1 and events[0].endswith("partial line")

    # limit: the cursor stops right after the last returned line
    with open(log, "a", encoding="utf-8") as fh:
        fh.write("".join(_ssh(i) for i in range(20, 30)))
    first, cur4 = src.read(cur3, 4)
    rest, _ = src.read(cur4, 500)
    assert len(first) == 4 and len(rest) == 6

    # rotation: new (smaller) file is read from the start
    log.unlink()
    log.write_text(_ssh(40), encoding="utf-8")
    events, _ = src.read(cur4, 500)
    assert len(events) == 1


def test_journal_entry_to_line():
    entry = {"__REALTIME_TIMESTAMP": "1766397600000000", "_HOSTNAME": "web1", "SYSLOG_IDENTIFIER": "sshd",
             "_PID": "42", "MESSAGE": "Failed password for root from 203.0.113.9 port 22 ssh2"}
    line = Journal._line(entry)
    assert line.endswith("web1 sshd[42]: Failed password for root from 203.0.113.9 port 22 ssh2") and relevant(line)
    entry["MESSAGE"] = list(b"Accepted password for a from 1.2.3.4 port 1 ssh2")
    assert "Accepted password" in Journal._line(entry)
    assert Journal._line({"MESSAGE": "x"}) is None


# ---------------------------------------------------------------- windows logs

def _event(rid, eid, data: dict, computer="PC-1"):
    fields = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in data.items())
    return (f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
            f'<EventID>{eid}</EventID><TimeCreated SystemTime="2026-12-22T10:00:0{rid % 10}.1234567Z"/>'
            f'<EventRecordID>{rid}</EventRecordID><Computer>{computer}</Computer></System>'
            f'<EventData>{fields}</EventData></Event>')


SAMPLE = "".join([
    _event(101, 4624, {"TargetUserName": "alice", "TargetDomainName": "PC-1", "LogonType": "10", "IpAddress": "203.0.113.5",
                       "LogonGuid": "{secret-guid}", "ProcessName": "C:\\x.exe"}),
    _event(102, 4624, {"TargetUserName": "SYSTEM", "TargetDomainName": "NT AUTHORITY", "LogonType": "5"}),
    _event(103, 4624, {"TargetUserName": "PC-1$", "TargetDomainName": "CORP", "LogonType": "3"}),
    _event(104, 4624, {"TargetUserName": "DWM-1", "TargetDomainName": "Window Manager", "LogonType": "2"}),
    _event(105, 4625, {"TargetUserName": "admin", "IpAddress": "198.51.100.7", "LogonType": "3", "SubStatus": "0xc000006a"}),
    _event(106, 4732, {"TargetUserName": "Administrators", "MemberSid": "S-1-5-21-1", "SubjectUserName": "alice"}),
])


def test_windows_parse_and_filter():
    ws = WindowsSecurity(runner=lambda args: None)
    records = ws.parse(SAMPLE)
    assert [r["EventRecordID"] for r in records] == [101, 102, 103, 104, 105, 106]
    kept = [k for k in (ws.keep(r) for r in records) if k]
    assert [k["EventRecordID"] for k in kept] == [101, 105, 106]
    rdp = kept[0]
    assert rdp["TargetUserName"] == "alice" and rdp["IpAddress"] == "203.0.113.5" and rdp["Computer"] == "PC-1"
    assert "LogonGuid" not in rdp and "ProcessName" not in rdp  # only fields the rules use
    with pytest.raises(ValueError):
        ws.parse('<!DOCTYPE x [<!ENTITY a "b">]>' + SAMPLE)


def test_windows_read_cursor_and_denied():
    calls = []

    def fake(args):
        calls.append(args)
        if "/rd:true" in args:
            return CompletedProcess(args, 0, _event(100, 4624, {}), "")
        return CompletedProcess(args, 0, SAMPLE, "")

    ws = WindowsSecurity(runner=fake)
    assert ws.check()["status"] == "ok"
    events, cur = ws.read({}, 200)
    assert events == [] and cur == {"windows_record_id": 100}
    events, cur = ws.read(cur, 200)
    assert len(events) == 3 and cur == {"windows_record_id": 106}
    query = calls[-1][2]
    assert "EventRecordID>100" in query and "EventID=4688" not in query and calls[-1][-1] == "/c:200"
    WindowsSecurity(process_events=True, runner=fake).read(cur, 10)
    assert "EventID=4688" in calls[-1][2] and calls[-1][-1] == "/c:10"

    denied = WindowsSecurity(runner=lambda a: CompletedProcess(a, 5, "", "Access is denied."))
    assert denied.check()["status"] == "denied"


# ---------------------------------------------------------------- client + agent against a fake server

class FakeServer:
    def __init__(self):
        self.requests: list[tuple[str, dict, str]] = []
        self.responses: dict[str, list[tuple[int, dict]]] = {}
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                name = self.path.rsplit("/", 1)[-1]
                outer.requests.append((name, body, self.headers.get("Authorization", "")))
                queue = outer.responses.get(name) or []
                code, payload = queue.pop(0) if queue else (200, outer.default(name, body))
                data = json.dumps(payload).encode()
                self.send_response(code)
                if code == 429:
                    self.send_header("Retry-After", "7")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    @staticmethod
    def default(name, body):
        if name == "enroll":
            return {"device_id": "d-1", "credential": "cgd_abcd_secret", "heartbeat_interval": 60, "re_enrolled": False}
        if name == "heartbeat":
            return {"heartbeat_interval": 120, "inventory_due": True, "server_time": "now"}
        if name == "inventory":
            return {"software_stored": len(body.get("software", []))}
        return {"accepted": len(body.get("events", [])), "rejected": 0, "errors": [], "alerts_created": 0}

    def close(self):
        self.httpd.shutdown()


@pytest.fixture
def server():
    s = FakeServer()
    yield s
    s.close()


def test_client_error_mapping(server):
    c = Client(server.url, "cgd_x_y")
    for code, exc in ((401, AuthError), (429, RateLimited), (500, TransientError), (422, AgentError)):
        server.responses["heartbeat"] = [(code, {"detail": f"boom {code}"})]
        with pytest.raises(exc) as info:
            c.post("heartbeat", {})
        assert code == 500 or f"boom {code}" in str(info.value)
        if code == 429:
            assert info.value.retry_after == 7
    with pytest.raises(TransientError):
        Client("http://127.0.0.1:1", "x", timeout=2).post("heartbeat", {})


class ListSource:
    name, fmt = "test_source", "linux_auth"

    def __init__(self, batches):
        self.batches = batches

    def check(self):
        return logsources.status(self.name, "ok", "test")

    def read(self, cursors, limit):
        pos = cursors.get("test", 0)
        if pos >= len(self.batches):
            return [], {}
        return self.batches[pos], {"test": pos + 1}


def test_enroll_and_once(server, tmp_path, monkeypatch):
    monkeypatch.setattr(runner.system, "health", lambda: {"cpu_percent": 5.0, "disks": [], "ip_addresses": ["10.0.0.2"]})
    monkeypatch.setattr(runner.software, "inventory", lambda: ([{"name": "curl", "version": "8", "publisher": ""}], "1 packages"))
    st = State(tmp_path)
    result = runner.enroll(st, server.url, "cge_tok_x")
    assert result["device_id"] == "d-1" and st.load()["credential"] == "cgd_abcd_secret"
    name, body, auth = server.requests[0]
    assert name == "enroll" and auth == "" and len(body["machine_key"]) == 64 and body["token"] == "cge_tok_x"
    with pytest.raises(AgentError):
        runner.enroll(st, server.url, "cge_tok_x")  # already enrolled
    server.responses["enroll"] = [(401, {"detail": "Invalid, expired, revoked or used-up enrolment token."})]
    with pytest.raises(AgentError) as info:
        runner.enroll(st, server.url, "cge_bad", force=True)
    assert not isinstance(info.value, AuthError) and "Enrolment refused" in str(info.value)

    agent = runner.Agent(st, sources=[ListSource([["l1", "l2"], ["l3"]])])
    start = len(server.requests)
    out = agent.once()
    sent = server.requests[start:]
    assert [r[0] for r in sent] == ["heartbeat", "inventory", "events"]
    assert all(r[2] == "Bearer cgd_abcd_secret" for r in sent)
    assert sent[0][1]["log_sources"][0]["status"] == "ok" and sent[0][1]["agent_version"]
    assert sent[2][1] == {"format": "linux_auth", "events": ["l1", "l2"]}
    # A batch smaller than the maximum means "caught up": the rest goes in the next cycle.
    assert out["events_sent"] == 2 and st.cursors() == {"test": 1}
    assert agent.forward_logs() == 1 and st.cursors() == {"test": 2}
    assert agent.interval == 120 and st.load()["heartbeat_interval"] == 120  # server-set interval persisted


def test_forward_logs_skips_rejected_and_keeps_rate_limited(server, tmp_path):
    st = State(tmp_path)
    st.save({"server": server.url, "credential": "cgd_abcd_secret", "heartbeat_interval": 60})
    agent = runner.Agent(st, sources=[ListSource([["bad"], ["good"]])])
    server.responses["events"] = [(422, {"detail": "Invalid body"})]
    assert agent.forward_logs() == 0 and st.cursors() == {"test": 1}  # rejected batch skipped, cursor moved on
    assert agent.forward_logs() == 1 and st.cursors() == {"test": 2}

    st.save_cursors({})
    server.responses["events"] = [(429, {"detail": "slow down"})]
    with pytest.raises(RateLimited):
        agent.forward_logs()
    assert st.cursors() == {}  # nothing lost: retried later

    server.responses["heartbeat"] = [(401, {"detail": "Invalid or revoked device credential."})]
    with pytest.raises(AuthError):
        agent.heartbeat()


def test_cli_status_and_exit_codes(server, tmp_path, capsys):
    from cyberguard_agent.__main__ import main

    assert main(["--state-dir", str(tmp_path), "status"]) == 1
    State(tmp_path).save({"server": server.url, "credential": "cgd_abcd_secret_value", "device_id": "d-1"})
    assert main(["--state-dir", str(tmp_path), "status"]) == 0
    out = capsys.readouterr().out
    assert "cgd_abcd_sec..." in out and "secret_value" not in out
    server.responses["heartbeat"] = [(401, {"detail": "revoked"})]
    assert main(["--state-dir", str(tmp_path), "run", "--once"]) == 3
