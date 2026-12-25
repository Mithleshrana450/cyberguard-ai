"""Phase 5.2: alerts to Slack, Microsoft Teams and webhooks."""

import base64
import hashlib
import hmac
import json
import socket
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest
import requests

from app.core import net_safety
from app.models.admin import AuditLog
from app.models.alert_channel import AlertChannel, AlertDelivery
from app.models.endpoint import Device
from app.models.incident import Incident
from app.services import alert_channels, endpoint_service, incident_service, job_runner
from tests.test_incident_response import CLOSE, INC, _new, _set
from tests.test_network_monitoring import API, _signup
from tests.test_notifications import _alert, _org, _schedule, _titles, db, team  # noqa: F401 - fixtures

URL = f"{API}/alert-channels"
SLACK = "https://hooks.slack.com/services/T0/B0/SecretPart"
TEAMS = ("https://default1.2.environment.api.powerplatform.com:443/powerautomate/automations/direct/workflows/"
         "ab/triggers/manual/paths/invoke?api-version=1&sig=SecretPart")
HOOK = "https://siem.example.com/in?key=SecretPart"
LINKS = {"slack": SLACK, "teams": TEAMS, "webhook": HOOK}


@pytest.fixture
def wire(monkeypatch):
    """Requests land in this list; `wire.answer` is what the other side says."""
    class Wire(list):
        answer = (200, "ok")

    sent = Wire()

    def post(url, *, body, headers, timeout, total):
        sent.append((url, json.loads(body), headers, body))
        if isinstance(sent.answer, Exception):
            raise sent.answer
        return sent.answer

    monkeypatch.setattr(net_safety, "post", post)
    return sent


def _add(client, who, kind="slack", kinds=("siem_alert",), **extra):
    r = client.post(URL, json={"type": kind, "name": "SOC room", "url": LINKS[kind], "kinds": list(kinds), **extra},
                    headers=who[0])
    assert r.status_code == 201, r.text
    return r.json()


def _get(client, who):
    return client.get(URL, headers=who[0]).json()["items"]


def _due_now(db):
    db.query(AlertDelivery).filter(AlertDelivery.status == "pending").update(
        {"next_at": datetime.now(timezone.utc) - timedelta(seconds=1)})
    db.commit()


def test_only_owners_and_admins_manage_channels(client, team, wire):
    channel = _add(client, team["owner"])
    assert [c["name"] for c in _get(client, team["adm"])] == ["SOC room"]
    for name in ("mgr", "ana", "aud", "vic"):
        head = team[name][0]
        one = f"{URL}/{channel['id']}"
        answers = [client.get(URL, headers=head), client.patch(one, json={"enabled": False}, headers=head),
                   client.delete(one, headers=head), client.post(f"{one}/test", headers=head),
                   client.post(f"{one}/secret", headers=head),
                   client.post(URL, json={"type": "slack", "name": "x", "url": SLACK, "kinds": ["siem_alert"]}, headers=head)]
        assert [a.status_code for a in answers] == [403] * 6
    assert client.get(URL).status_code == 401
    assert wire == []


def test_other_organizations_see_and_change_nothing(client, team, db, wire):
    channel = _add(client, team["owner"])
    other = (_signup(client, "ac-other@example.com"),)
    one = f"{URL}/{channel['id']}"
    assert _get(client, other) == []
    assert [client.patch(one, json={"name": "x"}, headers=other[0]).status_code,
            client.delete(one, headers=other[0]).status_code, client.post(f"{one}/test", headers=other[0]).status_code,
            client.post(f"{one}/secret", headers=other[0]).status_code] == [404] * 4
    _add(client, other)
    _alert(db, _org(db))
    db.commit()
    assert {d.channel_id for d in db.query(AlertDelivery)} == {db.query(AlertChannel).filter_by(
        organization_id=_org(db)).one().id}


@pytest.mark.parametrize("kind,url", [
    ("slack", "http://hooks.slack.com/services/T/B/x"), ("slack", "https://hooks.slack.com.evil.com/services/T/B/x"),
    ("slack", "https://evil.com/hooks.slack.com/services/"), ("slack", "https://hooks.slack.com@evil.com/services/x"),
    ("slack", "https://hooks.slack.com/other"), ("slack", "https://evil.com\\@hooks.slack.com/services/x"),
    ("teams", "https://api.powerplatform.com.evil.com/x"), ("teams", "https://evilapi.powerplatform.com/x"),
    ("teams", "https://acme.webhook.office.com/webhookb2/x"), ("webhook", "http://siem.example.com/"),
    ("webhook", "https://127.0.0.1/"), ("webhook", "https://169.254.169.254/latest"), ("webhook", "https://[::1]/"),
    ("webhook", "https://localhost/"), ("webhook", "https://user:pw@siem.example.com/"),
    ("webhook", "https://siem.example.com:22/"), ("webhook", "https://siem.example.com/a b"), ("webhook", "nonsense"),
])
def test_unsuitable_addresses_are_refused(client, team, wire, kind, url):
    body = {"type": kind, "name": "x", "url": url, "kinds": ["siem_alert"]}
    assert client.post(URL, json=body, headers=team["owner"][0]).status_code == 422
    channel = _add(client, team["owner"], kind)
    assert client.patch(f"{URL}/{channel['id']}", json={"url": url}, headers=team["owner"][0]).status_code == 422
    assert wire == []


def test_a_name_that_leads_to_a_private_address_is_refused(client, team, monkeypatch):
    monkeypatch.setattr(net_safety, "_resolve", lambda host: ["93.184.215.14", "10.0.0.5"])
    r = client.post(URL, json={"type": "webhook", "name": "x", "url": HOOK, "kinds": ["siem_alert"]},
                    headers=team["owner"][0])
    assert r.status_code == 422


def test_links_and_secrets_are_encrypted_and_not_shown_again(client, team, db, wire):
    made = _add(client, team["owner"], "webhook")
    assert made["secret"].startswith("whsec_") and "SecretPart" not in json.dumps(made)
    row = db.query(AlertChannel).one()
    assert "SecretPart" not in row.url_encrypted and made["secret"] not in row.secret_encrypted
    listed = client.get(URL, headers=team["owner"][0]).text
    assert "SecretPart" not in listed and "whsec_" not in listed and "siem.example.com" in listed
    head = team["owner"][0]
    renewed = client.post(f"{URL}/{made['id']}/secret", headers=head).json()["secret"]
    assert renewed != made["secret"]
    assert client.post(f"{URL}/{_add(client, team['owner'])['id']}/secret", headers=head).status_code == 422
    client.delete(f"{URL}/{made['id']}", headers=head)
    log = db.query(AuditLog).filter(AuditLog.action.like("alert_channel%")).all()
    assert {a.action for a in log} == {"alert_channel_created", "alert_channel_changed", "alert_channel_deleted"}
    assert "SecretPart" not in " ".join(a.details for a in log)


def test_kinds_and_the_limit(client, team, monkeypatch):
    head, body = team["owner"][0], {"type": "slack", "name": "x", "url": SLACK}
    for kinds in ([], ["incident_assigned"], ["nonsense"]):
        assert client.post(URL, json={**body, "kinds": kinds}, headers=head).status_code == 422
    monkeypatch.setattr(alert_channels, "MAX_CHANNELS", 1)
    _add(client, team["owner"])
    assert client.post(URL, json={**body, "kinds": ["siem_alert"]}, headers=head).status_code == 409


def test_slack_gets_one_message_without_details(client, team, db, wire):
    _add(client, team["owner"])
    client.patch(f"{API}/organizations/current", json={"name": "A <!channel> & B"}, headers=team["owner"][0])
    org = _org(db)
    for label in ("10.1.1.1", "10.1.1.2"):
        _alert(db, org, label=label)
        db.commit()
    _alert(db, org, "critical", rule="x", name="Malware")
    _alert(db, org, demo=True, rule="demo", name="Demo")
    _alert(db, org, "low", rule="low", name="Quiet")
    db.commit()
    assert alert_channels.deliver_due(db) == {"sent": 1}
    (url, message, _, raw), = wire
    assert url == SLACK
    assert "High SIEM alert: Brute force (2 times)" in message["text"] and "Critical SIEM alert: Malware" in message["text"]
    for hidden in (b"10.1.1", b"Demo", b"Quiet"):
        assert hidden not in raw
    assert "<!channel>" not in message["text"] and "&lt;!channel&gt; &amp; B" in message["text"]
    assert message["blocks"][0]["text"]["type"] == "plain_text"
    assert f"org={org}" in message["blocks"][1]["text"]["text"].replace("&amp;", "&")
    assert alert_channels.deliver_due(db) == {} and len(wire) == 1
    shown = _get(client, team["owner"])[0]
    assert shown["last_sent_at"] and shown["last_error"] is None and {d["status"] for d in shown["recent"]} == {"sent"}


def test_teams_gets_a_card(client, team, db, wire):
    _add(client, team["owner"], "teams")
    client.patch(f"{API}/organizations/current", json={"name": "[Click](https://evil.example)"}, headers=team["owner"][0])
    _alert(db, _org(db))
    db.commit()
    wire.answer = (202, "")
    assert alert_channels.deliver_due(db) == {"sent": 1}
    card = wire[0][1]["attachments"][0]
    assert wire[0][1]["type"] == "message" and card["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert card["content"]["body"][1]["text"] == "High SIEM alert: Brute force"
    assert "](" not in card["content"]["body"][0]["text"]
    assert "open=siem:" in card["content"]["actions"][0]["url"]


def test_webhooks_are_signed_and_keep_their_id_when_repeated(client, team, db, wire):
    secret = _add(client, team["owner"], "webhook")["secret"]
    _alert(db, _org(db))
    _alert(db, _org(db), "critical", rule="x", name="Malware")
    db.commit()
    wire.answer = (500, "")
    assert alert_channels.deliver_due(db) == {"failed": 1}
    assert len(wire) == 1  # the second one waits too instead of failing the same way
    wire.answer = (204, "")
    _due_now(db)
    assert alert_channels.deliver_due(db) == {"sent": 2}
    by_id = {}
    for _, message, headers, raw in wire:
        signed = f"{headers['webhook-id']}.{headers['webhook-timestamp']}.".encode() + raw
        key = base64.b64decode(secret[len("whsec_"):])
        assert headers["webhook-signature"] == "v1," + base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode()
        by_id.setdefault(headers["webhook-id"], []).append(raw)
        assert message["type"] == "cyberguard.siem_alert" and message["data"]["count"] == 1
    assert sorted(len(v) for v in by_id.values()) == [1, 2] and all(len(set(v)) == 1 for v in by_id.values())


def test_failures_are_retried_then_admins_are_told_once(client, team, db, wire):
    _add(client, team["owner"], "webhook")
    _alert(db, _org(db))
    db.commit()
    wire.answer = requests.ConnectionError(f"failed: {HOOK}")
    for _ in range(5):
        _due_now(db)
        assert alert_channels.deliver_due(db) == {"failed": 1}
    _due_now(db)
    assert alert_channels.deliver_due(db) == {}
    assert db.query(AlertDelivery).one().status == "failed"
    channel = _get(client, team["owner"])[0]
    assert channel["enabled"] and "did not answer" in channel["last_error"] and "SecretPart" not in channel["last_error"]
    for who in ("owner", "adm"):
        assert sum("SOC room" in t for t in _titles(client, team[who])) == 1
    assert not any("SOC room" in t for t in _titles(client, team["mgr"]))


@pytest.mark.parametrize("kind,answer", [("slack", (404, "no_service")), ("webhook", (410, "")), ("teams", (410, ""))])
def test_a_removed_address_turns_the_channel_off(client, team, db, wire, kind, answer):
    channel = _add(client, team["owner"], kind)
    _alert(db, _org(db))
    db.commit()
    wire.answer = answer
    assert alert_channels.deliver_due(db) == {"failed": 1}
    assert _get(client, team["owner"])[0]["enabled"] is False
    assert any("was turned off" in t for t in _titles(client, team["owner"]))
    _alert(db, _org(db), rule="later")
    db.commit()
    assert alert_channels.deliver_due(db) == {}
    r = client.patch(f"{URL}/{channel['id']}", json={"enabled": True}, headers=team["owner"][0]).json()
    assert r["enabled"] and r["last_error"] is None


@pytest.mark.parametrize("answer", [(302, ""), (429, ""), (400, "invalid_payload"), (404, "")])
def test_other_errors_do_not_turn_it_off(client, team, db, wire, answer):
    _add(client, team["owner"])
    _alert(db, _org(db))
    db.commit()
    wire.answer = answer
    assert alert_channels.deliver_due(db) == {"failed": 1}
    channel = _get(client, team["owner"])[0]
    assert channel["enabled"] and str(answer[0]) in channel["last_error"] and "invalid_payload" not in channel["last_error"]


def test_turned_off_and_deleted_channels_send_nothing(client, team, db, wire):
    one = f"{URL}/{_add(client, team['owner'])['id']}"
    _alert(db, _org(db))
    db.commit()
    client.patch(one, json={"enabled": False}, headers=team["owner"][0])
    client.patch(one, json={"enabled": True}, headers=team["owner"][0])
    assert alert_channels.deliver_due(db) == {}
    _alert(db, _org(db), rule="b")
    db.commit()
    assert client.delete(one, headers=team["owner"][0]).status_code == 204
    assert alert_channels.deliver_due(db) == {} and db.query(AlertDelivery).count() == 0 and wire == []


def test_deleting_the_channel_while_a_message_is_on_its_way(client, team, db, monkeypatch):
    channel = _add(client, team["owner"])
    _alert(db, _org(db))
    db.commit()

    def post(*args, **kwargs):
        client.delete(f"{URL}/{channel['id']}", headers=team["owner"][0])
        return 200, "ok"

    monkeypatch.setattr(net_safety, "post", post)
    assert alert_channels.deliver_due(db) == {"skipped": 1}


def test_hourly_limit_delays_but_does_not_drop(client, team, db, wire, monkeypatch):
    monkeypatch.setitem(alert_channels.MAX_PER_HOUR, "webhook", 2)
    _add(client, team["owner"], "webhook")
    for n in range(3):
        _alert(db, _org(db), rule=f"r{n}")
    db.commit()
    assert alert_channels.deliver_due(db) == {"sent": 2, "limited": 1}
    assert alert_channels.deliver_due(db) == {} and len(wire) == 2
    db.query(AlertDelivery).filter(AlertDelivery.status == "sent").update(
        {"sent_at": datetime.now(timezone.utc) - timedelta(hours=2)})
    db.commit()
    _due_now(db)
    assert alert_channels.deliver_due(db) == {"sent": 1}


def test_every_kind_reaches_the_channel(client, team, db, wire):
    _add(client, team["owner"], "webhook", list(alert_channels.KINDS))
    ana = team["ana"][0]
    incident = _new(client, ana, severity="critical")
    db.query(Incident).update({"due_at": datetime.now(timezone.utc) - timedelta(days=1)})
    db.commit()
    incident_service.notify_overdue(db)
    incident_service.notify_overdue(db)
    _set(client, ana, incident, status="investigating")
    _set(client, ana, incident, status="resolved")
    assert client.post(f"{INC}/{incident['id']}/close", json=CLOSE, headers=ana).status_code == 200
    org = _org(db)
    schedule = _schedule(db, client, team, "ana")
    job_runner.notify_schedule_failed(db, schedule)
    db.add(Device(organization_id=org, hostname="PC-SECRET", platform="linux", machine_key="m" * 64, credential_prefix="cgd_x", credential_hash="d" * 64,
                  last_seen_at=datetime.now(timezone.utc) - timedelta(hours=2)))
    db.commit()
    endpoint_service.check_offline(db)
    alert_channels.deliver_due(db)
    assert sorted(m["type"] for _, m, _, _ in wire) == sorted(f"cyberguard.{k}" for k in alert_channels.KINDS if k != "siem_alert")
    everything = b"".join(raw for *_, raw in wire)
    for hidden in (incident["title"], "PC-SECRET", schedule.target_url):
        assert hidden.encode() not in everything


def test_test_message(client, team, db, wire):
    channel = _add(client, team["owner"])
    test = lambda: client.post(f"{URL}/{channel['id']}/test", headers=team["owner"][0]).json()  # noqa: E731
    assert test() == {"sent": True, "detail": "Slack accepted the test message."}
    wire.answer = (403, "action_prohibited")
    assert test()["sent"] is False and "403" in _get(client, team["owner"])[0]["last_error"]


def test_a_changed_server_key_is_explained(client, team, db, wire, monkeypatch):
    _add(client, team["owner"])
    _alert(db, _org(db))
    db.commit()
    monkeypatch.setattr(alert_channels.settings, "SECRET_KEY", "another-key-0123456789-0123456789-0123456789")
    assert alert_channels.deliver_due(db) == {"failed": 1}
    row = db.query(AlertChannel).one()
    assert row.enabled is False and "add it again" in row.last_error and wire == []


def test_old_messages_are_purged(client, team, db, wire):
    _add(client, team["owner"])
    _alert(db, _org(db))
    db.commit()
    assert alert_channels.purge(db) == 0
    db.query(AlertDelivery).update({"created_at": datetime.now(timezone.utc) - timedelta(days=31)})
    assert alert_channels.purge(db) == 1


# --- the real request, against a server on this computer ---------------------------------------------

@pytest.fixture
def server(monkeypatch):
    """Starts `handler(connection)` on a local port and returns its address; that one address is allowed."""
    listeners = []

    def start(handler):
        listener = socket.create_server(("127.0.0.1", 0))
        listeners.append(listener)

        def run():
            try:
                connection, _ = listener.accept()
                with connection:
                    handler(connection)
            except OSError:
                pass

        threading.Thread(target=run, daemon=True).start()
        port = listener.getsockname()[1]
        monkeypatch.setattr(net_safety, "ALLOWED_PORTS", {port})
        monkeypatch.setattr(net_safety, "assert_public_host", lambda host: ["127.0.0.1"])
        return f"http://hook.test:{port}/in"

    yield start
    for listener in listeners:
        listener.close()


def test_post_sends_the_body_and_does_not_follow_redirects(server):
    seen = []

    def handler(connection):
        seen.append(connection.recv(65536))
        connection.sendall(b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\nContent-Length: 2\r\n\r\nhi")

    url = server(handler)
    assert net_safety.post(url, body=b'{"a":1}', headers={"X-T": "1"}, timeout=3, total=5) == (302, "hi")
    assert seen[0].startswith(b"POST /in HTTP/1.1") and b"X-T: 1" in seen[0]


def test_an_answer_one_byte_at_a_time_is_cut_off(server):
    def handler(connection):
        connection.recv(65536)
        connection.sendall(b"HTTP/1.1 200 OK\r\nX-Slow: ")
        for _ in range(100):
            time.sleep(0.1)
            connection.sendall(b"a")

    url, started = server(handler), time.monotonic()
    with pytest.raises((requests.RequestException, OSError)):
        net_safety.post(url, body=b"{}", headers={}, timeout=3, total=1)
    assert time.monotonic() - started < 4


def test_private_addresses_are_refused_when_connecting(monkeypatch):
    answers = iter([["93.184.215.14"], ["10.0.0.5"]])  # changes between the check and the connection
    monkeypatch.setattr(net_safety, "_resolve", lambda host: next(answers))
    with pytest.raises(net_safety.UnsafeDestinationError):
        net_safety.post("https://siem.example.com/", body=b"{}", headers={}, timeout=2, total=2)
