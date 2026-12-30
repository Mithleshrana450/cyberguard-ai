"""Row rules that keep organizations apart inside the database

Revision ID: c7e2a4f9d1b6
Revises: b4d9f6c2e8a3

PostgreSQL only. Creates the role `cyberguard_tenant` (it cannot sign in) and the row rules for it. The app switches to
this role once it knows the organization of a request (app/core/tenant_barrier.py). The role that owns the tables, which
the app signs in with, is not limited by the rules. No data changes.

A new table needs a rule, or a decision that it is shared: tests/test_tenant_barrier.py checks that.
"""

from alembic import op

revision = "c7e2a4f9d1b6"
down_revision = "b4d9f6c2e8a3"
branch_labels = None
depends_on = None

ROLE = "cyberguard_tenant"
ORG = "NULLIF(current_setting('cyberguard.organization_id', true), '')::uuid"
PERSON = "NULLIF(current_setting('cyberguard.user_id', true), '')::uuid"
PLATFORM_ADMIN = "current_setting('cyberguard.platform_admin', true) = 'on'"

# Everything in these belongs to one organization.
OWNED = (
    "ai_usage", "alert_channels", "alert_deliveries", "asset_history", "asset_verifications", "assets", "chat_messages",
    "departments", "endpoint_devices", "endpoint_enrollment_tokens", "endpoint_software", "forensic_case_members",
    "forensic_cases", "forensic_custody_log", "forensic_evidence", "forensic_notes", "forensics_records",
    "incident_actions", "incident_events", "incident_links", "incident_playbooks", "incident_tasks", "incidents",
    "invitations", "iocs", "jobs", "network_flow_buckets", "network_flow_records", "network_interface_samples",
    "network_interfaces", "network_monitor_results", "network_monitors", "network_scans", "network_telemetry_sources",
    "notification_settings", "notifications", "organization_members", "phishing_analyses", "scan_schedules", "scans",
    "siem_alerts", "siem_events", "siem_ingest_keys", "siem_rule_settings", "teams", "threat_lookups",
    "vulnerabilities", "vulnerability_events",
)
# These belong to the organization of another row. The rule of that table decides.
PARTS = {
    "incident_notes": ("incidents", "incident_id"),
    "network_hosts": ("network_scans", "scan_id"),
    "scan_findings": ("scans", "scan_id"),
    "team_members": ("teams", "team_id"),
}
# Read only, with a rule of their own. The tables inside these conditions are limited by their own rules in turn.
READ = {
    "audit_logs": f"organization_id = {ORG}",
    "login_events": "EXISTS (SELECT 1 FROM organization_members m WHERE m.user_id = login_events.user_id) "
                    f"OR (login_events.user_id IS NULL AND {PLATFORM_ADMIN})",
    "security_alerts": f"organization_id = {ORG} OR (organization_id IS NULL AND {PLATFORM_ADMIN})",
    # Members, the person who asks, and people who once did something here, so that old records keep their names.
    "users": f"id = {PERSON} OR EXISTS (SELECT 1 FROM organization_members m WHERE m.user_id = users.id) "
             "OR EXISTS (SELECT 1 FROM audit_logs a WHERE a.actor_id = users.id) "
             "OR EXISTS (SELECT 1 FROM audit_logs a WHERE a.target_user_id = users.id)",
}
# The same for everybody, and not personal.
SHARED = ("kev_entries", "platform_settings")


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    # The running app uses these tables. If one is busy for long, give up and leave everything as it was.
    op.execute("SET LOCAL lock_timeout = '15s'")
    # A role belongs to the whole server, so another database on it may have made it already.
    op.execute(f"""
        DO $$ BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{ROLE}') THEN
                BEGIN
                    CREATE ROLE {ROLE} NOLOGIN;
                EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
                END;
            END IF;
            IF NOT (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) THEN
                GRANT {ROLE} TO CURRENT_USER;
            END IF;
        END $$
    """)
    op.execute(f"GRANT USAGE ON SCHEMA public TO {ROLE}")
    op.execute(f"GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {ROLE}")
    for table in OWNED:
        _protect(table, "ALL", f"organization_id = {ORG}", "SELECT, INSERT, UPDATE, DELETE")
    for table, (parent, column) in PARTS.items():
        _protect(table, "ALL", f"EXISTS (SELECT 1 FROM {parent} p WHERE p.id = {table}.{column})",
                 "SELECT, INSERT, UPDATE, DELETE")
    for table, rule in READ.items():
        _protect(table, "SELECT", rule, "SELECT")
    _protect("organizations", "ALL", f"id = {ORG}", "SELECT, UPDATE")
    op.execute(f"GRANT INSERT ON audit_logs TO {ROLE}")
    op.execute(f"CREATE POLICY tenant_add ON audit_logs FOR INSERT TO {ROLE} WITH CHECK (organization_id = {ORG})")
    for table in SHARED:
        op.execute(f"GRANT SELECT ON {table} TO {ROLE}")


def _protect(table: str, action: str, rule: str, grants: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY tenant ON {table} FOR {action} TO {ROLE} USING ({rule})")
    op.execute(f"GRANT {grants} ON {table} TO {ROLE}")


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute("DROP POLICY tenant_add ON audit_logs")
    for table in (*OWNED, *PARTS, *READ, "organizations"):
        op.execute(f"DROP POLICY tenant ON {table}")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {ROLE}")
    op.execute(f"REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {ROLE}")
    op.execute(f"REVOKE USAGE ON SCHEMA public FROM {ROLE}")
    # Another database on the same server may still use the role; then it stays.
    op.execute(f"""
        DO $$ BEGIN
            DROP ROLE {ROLE};
        EXCEPTION WHEN dependent_objects_still_exist THEN NULL;
        END $$
    """)
