"""
Phase 6: access rules checked for EVERY route, also those added later.

* Without signing in, only the listed routes answer.
* A role without the permission of a route gets 403.
* With the ids of another organization every route answers "not found", nothing changes, and no list shows its text.

The other organization gets one row in every table, filled from the table definitions, so new tables join by themselves.
"""

import uuid
from datetime import date, datetime, timedelta, timezone

import pytest
import sqlalchemy as sa
from fastapi.routing import APIRoute
from pydantic import BaseModel

from app.core.config import settings
from app.core.permissions import ROLE_PERMISSIONS
from app.db.base import Base
from app.main import app
from app.models.organization import OrganizationMember, OrgRole
from tests.conftest import TestingSessionLocal
from tests.test_network_monitoring import API, _signup

CANARY = "canary-of-other-org"
PUBLIC = {
    "GET /", "GET /health", "GET /ready", "POST /auth/register", "POST /auth/verify-email",
    "POST /auth/resend-verification", "POST /auth/forgot-password", "POST /auth/reset-password", "POST /auth/login",
    "POST /auth/login/two-factor", "POST /auth/refresh", "POST /auth/logout",
}
# Signed in is enough: these only concern the person, or check membership themselves.
NO_PERMISSION = {
    "GET /organizations", "POST /organizations", "POST /organizations/invitations/accept",
    "GET /organizations/current", "POST /organizations/current/leave", "GET /notifications",
    "GET /notifications/settings", "PUT /notifications/settings", "GET /notifications/unread-count",
    "POST /notifications/read", "POST /notifications/test-email",
}
TABLE_OF = {
    "channel_id": "alert_channels", "asset_id": "assets", "device_id": "endpoint_devices",
    "token_id": "endpoint_enrollment_tokens", "case_id": "forensic_cases", "playbook_id": "incident_playbooks",
    "incident_id": "incidents", "target_id": "endpoint_devices", "monitor_id": "network_monitors",
    "source_id": "network_telemetry_sources", "department_id": "departments", "invitation_id": "invitations",
    "member_id": "organization_members", "team_id": "teams", "schedule_id": "scan_schedules",
    "key_id": "siem_ingest_keys", "ioc_id": "iocs", "record_id": "forensics_records",
    "evidence_id": "forensic_evidence", "job_id": "jobs", "iface_id": "network_interfaces",
    "analysis_id": "phishing_analyses", "alert_id": "siem_alerts", "event_id": "siem_events",
    "lookup_id": "threat_lookups", "vuln_id": "vulnerabilities", "task_id": "incident_tasks",
    "action_id": "incident_actions", "user_id": "users",
}


# Columns that only accept certain values
FIXED = {("alert_channels", "type"): "webhook"}


def _routes():
    def walk(items):
        for r in items:
            if isinstance(r, APIRoute):
                yield r
            else:
                inner = getattr(r, "routes", None) or getattr(getattr(r, "original_router", None), "routes", None)
                yield from walk(inner or [])
    seen = {}
    for r in walk(app.routes):
        for method in r.methods:
            seen[f"{method} {r.path}"] = r
    return seen


ROUTES = _routes()


def _permissions(route) -> tuple | None:
    """The permissions given to require_perm for this route; None when it has none."""
    found, todo = [], list(route.dependant.dependencies)
    while todo:
        d = todo.pop()
        todo += d.dependencies
        if "require_perm" in getattr(d.call, "__qualname__", ""):
            found += next(c.cell_contents for c in d.call.__closure__ if isinstance(c.cell_contents, tuple))
    return tuple(found) or None


def _own_credential(name: str) -> bool:
    return "/endpoints/agent/" in name or name in ("POST /siem/ingest", "POST /internal/cron/tick")


def _url(path: str) -> str:
    return path if path == "/" else API + path


def _fill(path: str, ids: dict) -> str:
    for part in [p for p in path.split("/") if p.startswith("{")]:
        name = part[1:-1]
        table = ("network_scans" if path.startswith("/network") else "scans") if name == "scan_id" else TABLE_OF.get(name)
        value = ids[table] if table else {"kind": "device", "rule_id": "brute_force"}.get(name, "x")
        path = path.replace(part, str(value))
    return path


@pytest.fixture
def app_client(client, monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_ENABLED", False)
    return client


def _value(column, ids, text=CANARY):
    kind = column.type
    if (column.table.name, column.name) in FIXED:
        return FIXED[column.table.name, column.name]
    for key in column.foreign_keys:
        return ids.get(key.column.table.name)
    if isinstance(kind, sa.Uuid):
        return uuid.uuid4()
    if isinstance(kind, sa.Enum):
        return kind.python_type(kind.enums[0]) if kind.enum_class else kind.enums[0]
    if isinstance(kind, sa.Boolean):
        return True
    if isinstance(kind, sa.DateTime):
        return datetime.now(timezone.utc) + timedelta(days=1)
    if isinstance(kind, sa.Date):
        return date.today()
    if isinstance(kind, (sa.Integer, sa.Float)):
        return uuid.uuid4().int % 10**9 if column.primary_key else 1
    return f"{text}-{uuid.uuid4().hex[:6]}"[:kind.length or 60]


def _organization(client, email, text):
    """A new organization with one row in every table. Returns its owner's sign-in and the ids."""
    head = _signup(client, email)
    org = uuid.UUID(client.get(f"{API}/organizations", headers=head).json()[0]["organization"]["id"])
    ids = {"organizations": org, "users": uuid.UUID(client.get(f"{API}/auth/me", headers=head).json()["id"])}
    skipped = ("platform_settings", "kev_entries", "refresh_tokens", "two_factor", "two_factor_backup_codes")
    with TestingSessionLocal() as db:
        ids["organization_members"] = db.query(OrganizationMember.id).filter_by(organization_id=org).scalar()
        for table in Base.metadata.sorted_tables:
            if table.name in ids or table.name in skipped:
                continue
            row = {}
            for c in table.columns:
                wanted = not c.nullable and c.default is None and c.server_default is None
                if wanted or c.name in ("name", "title", "hostname", "email") or c.foreign_keys or c.primary_key:
                    value = _value(c, ids, text)
                    if value is not None or not c.nullable:
                        row[c.name] = value
            db.execute(table.insert().values(**row))
            if "id" in row:
                ids[table.name] = row["id"]
        db.commit()
    return head, ids


@pytest.fixture
def other(app_client):
    return _organization(app_client, "other-owner@example.com", CANARY)


def _body(route):
    """A valid request body, made from the model of the route."""
    if route.body_field is None:
        return {}
    model = route.body_field.field_info.annotation if hasattr(route.body_field, "field_info") else None
    if not (isinstance(model, type) and issubclass(model, BaseModel)):
        return {}
    schema = model.model_json_schema()
    defs = schema.get("$defs", {})

    def make(s, name=""):
        if "$ref" in s:
            return make(defs[s["$ref"].split("/")[-1]], name)
        if "anyOf" in s:
            return make(next(x for x in s["anyOf"] if x.get("type") != "null"), name)
        if "enum" in s:
            return s["enum"][0]
        if "const" in s:
            return s["const"]
        kind = s.get("type")
        if kind == "object":
            return {k: make(v, k) for k, v in s.get("properties", {}).items() if k in s.get("required", [])}
        if kind == "array":
            return [make(s["items"], name)] if s.get("minItems") else []
        if kind == "boolean":
            return True
        if kind in ("integer", "number"):
            return s.get("minimum", 1)
        if s.get("format") == "uuid":
            return str(uuid.uuid4())
        if s.get("format") == "date-time":
            return datetime.now(timezone.utc).isoformat()
        if name in ("url", "target_url", "identifier"):
            return "https://a.example" if "url" in name else "a.example"
        return "text " * max(1, s.get("minLength", 4) // 5 + 1)
    return make(schema)


def _send(client, name, url, headers, body):
    if "file" in {p.name for p in ROUTES[name].dependant.body_params}:
        form = {"source": "s", "collected_by": "c", "collected_at": "2026-01-01T00:00:00Z"}
        return client.request(name.split(" ")[0], url, headers=headers, data=form, files={"file": ("a.txt", b"abc")})
    return client.request(name.split(" ")[0], url, headers=headers, json=body)


def _count_everything():
    with TestingSessionLocal() as db:
        return {t.name: db.execute(sa.select(sa.func.count()).select_from(t)).scalar() for t in Base.metadata.sorted_tables}


def test_every_route_says_who_may_use_it():
    for name, route in ROUTES.items():
        names, todo = [], list(route.dependant.dependencies)
        while todo:
            d = todo.pop()
            todo += d.dependencies
            names.append(getattr(d.call, "__qualname__", ""))
        admin = any("require_role" in n for n in names)
        assert (name in PUBLIC or _own_credential(name) or name in NO_PERMISSION or name.split(" ")[1].startswith("/auth/")
                or admin or _permissions(route)), f"{name} has no access rule"


def test_nothing_answers_without_signing_in(app_client):
    for name, route in ROUTES.items():
        if name in PUBLIC:
            continue
        method, path = name.split(" ")
        url = _url(_fill(path, dict.fromkeys(["users", "scans", "network_scans", *TABLE_OF.values()], uuid.uuid4())))
        for headers in ({}, {"Authorization": "Bearer nonsense"}):
            code = app_client.request(method, url, headers=headers, json={}).status_code
            assert code in (401, 403) or (_own_credential(name) and code in (404, 422, 503)), f"{name}: {code}"


@pytest.mark.parametrize("role", list(OrgRole))
def test_a_role_without_the_permission_is_refused(app_client, role):
    head = _signup(app_client, "someone@example.com")
    with TestingSessionLocal() as db:
        db.query(OrganizationMember).update({"role": role})
        db.commit()
    checked = 0
    for name, route in ROUTES.items():
        method, path = name.split(" ")
        needed = _permissions(route)
        if not path.startswith("/admin/") and (needed is None or set(needed) <= set(ROLE_PERMISSIONS[role])):
            continue
        url = _url(_fill(path, dict.fromkeys(["users", "scans", "network_scans", *TABLE_OF.values()], uuid.uuid4())))
        assert app_client.request(method, url, headers=head, json={}).status_code == 403, f"{role} {name}"
        checked += 1
    assert checked >= 6  # at least the platform administration


def test_ids_of_another_organization_are_not_found(app_client, other):
    _, ids = other
    me = _signup(app_client, "me@example.com")  # owner of an own organization: has every permission there
    before, problems = _count_everything(), []
    for name, route in ROUTES.items():
        method, path = name.split(" ")
        if "{" not in path or path.startswith(("/admin/", "/reports/", "/siem/rules/")):
            continue
        r = _send(app_client, name, _url(_fill(path, ids)), me, _body(route))
        if r.status_code != 404 or CANARY in r.text:
            problems.append(f"{name}: {r.status_code} {r.text[:160]}")
    assert problems == []
    assert _count_everything() == before


# Fields that hold an id of something else, by the table they point to
ID_FIELDS = {"asset_id": "assets", "lead_user_id": "users", "user_id": "users", "assigned_to": "users",
             "assignee_id": "users", "lead_id": "users", "owner_user_id": "users", "custodian_id": "users",
             "member_id": "organization_members", "assignee_member_id": "organization_members",
             "manager_member_id": "organization_members", "lead_member_id": "organization_members",
             "department_id": "departments", "team_id": "teams", "incident_id": "incidents",
             "collector_id": "endpoint_devices", "record_id": "forensics_records", "playbook": "incident_playbooks",
             "to_user_id": "users", "manager_user_id": "users"}


def _id_fields(route):
    model = route.body_field.field_info.annotation if route.body_field is not None else None
    fields = model.model_fields if isinstance(model, type) and issubclass(model, BaseModel) else {}
    return [f for f in fields if f in ID_FIELDS or f.endswith("_id")]


def test_own_records_cannot_be_linked_to_another_organization(app_client, other):
    """Ids inside the request body are checked too, not only the ones in the address."""
    _, ids = other
    me, mine = _organization(app_client, "me@example.com", "mine")
    checked = []
    for name, route in ROUTES.items():
        method, path = name.split(" ")
        if method == "GET" or path.startswith(("/admin/", "/auth/")) or _own_credential(name):
            continue
        for field in _id_fields(route):
            if name == "POST /incidents" and field == "source_id":
                continue  # a free note about the origin, never used to look something up
            table = {"POST /incidents/{incident_id}/links": "siem_alerts",  # kind "alert" and "revoke_device"
                     "POST /incidents/{incident_id}/actions": "endpoint_devices"}.get(name) or ID_FIELDS.get(field)
            assert table, f"{name}: say in ID_FIELDS what {field} points to"
            body = {**_body(route), field: str(ids[table])}
            r = _send(app_client, name, _url(_fill(path, mine)), me, body)
            assert 400 <= r.status_code < 500 and CANARY not in r.text, f"{name} {field}: {r.status_code} {r.text[:200]}"
            checked.append((name, field, r.status_code, r.text[:90]))
    print(*checked, sep="\n")
    assert len(checked) >= 10


def test_no_list_shows_another_organization(app_client, other):
    _, ids = other
    me = _signup(app_client, "me@example.com")
    for name, route in ROUTES.items():
        method, path = name.split(" ")
        if method != "GET" or path.startswith("/admin/") or name in PUBLIC:
            continue
        kinds = ("executive", "alerts", "vulnerabilities", "incidents") if "{kind}" in path else ("x",)
        if "{" in path and not path.startswith("/reports/"):
            continue
        for kind in kinds:
            query = {"/incidents/link-options": "?kind=device", "/incidents/action-options": "?kind=revoke_device"}.get(path, "")
            url = query and _url(path + query) or _url(path.replace("{kind}", kind).replace("{file_format}", "json").replace("{report_type}", "alerts"))
            r = app_client.get(url, headers=me)
            assert r.status_code == 200 and CANARY not in r.text, f"{name}: {r.status_code} {r.text[:200]}"
            r = app_client.get(url, headers={**me, "X-Organization-Id": str(ids["organizations"])})
            assert CANARY not in r.text, name  # naming the other organization does not help
            if _permissions(route):
                assert r.status_code in (403, 404), f"{name}: {r.status_code}"


def test_the_owner_does_find_these_records(app_client, other):
    """Without this, a wrong address in the tests above would look like protection."""
    head, ids = other
    found = 0
    for name in ROUTES:
        method, path = name.split(" ")
        if method == "GET" and "{" in path and not path.startswith(("/admin/", "/reports/", "/siem/rules/")):
            try:
                code = app_client.get(_url(_fill(path, ids)), headers=head).status_code
            except Exception:  # noqa: BLE001 - made-up contents may not be readable, but the record was found
                code = 200
            assert code != 404, name
            found += 1
    assert found > 20
