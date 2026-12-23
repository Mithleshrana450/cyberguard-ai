"""
Role -> permission mapping (single source of truth for organization RBAC).

Routes declare the permission they need (`require_perm("scans:run")`), never
a role list, so adding a role or adjusting what a role can do is a one-line
change here, covered by tests/test_tenancy.py::test_permission_matrix.
"""

from app.models.organization import OrgRole

# --- permission catalogue ---------------------------------------------------
ORG_READ = "org:read"
ORG_MANAGE = "org:manage"
MEMBERS_READ = "members:read"
MEMBERS_MANAGE = "members:manage"
BILLING_MANAGE = "billing:manage"
AUDIT_READ = "audit:read"
DASHBOARD_READ = "dashboard:read"
ANALYTICS_READ = "analytics:read"
SCANS_READ = "scans:read"
SCANS_RUN = "scans:run"
SIEM_READ = "siem:read"
SIEM_TRIAGE = "siem:triage"  # change alert status, escalate to an incident
SIEM_MANAGE = "siem:manage"  # ingest keys, rule settings, demo data
INTEL_READ = "intel:read"
INTEL_QUERY = "intel:query"
INTEL_MANAGE = "intel:manage"  # add/edit/import indicators, watchlist, allowlist
FORENSICS_READ = "forensics:read"
FORENSICS_WRITE = "forensics:write"
FORENSICS_MANAGE = "forensics:manage"  # open every case, close it, change its members (Phase 4.8)
PHISHING_READ = "phishing:read"
PHISHING_ANALYZE = "phishing:analyze"
NETWORK_READ = "network:read"
NETWORK_SCAN = "network:scan"
NETWORK_MANAGE = "network:manage"  # monitors, collectors, interface alerting (Phase 4.6)
INCIDENTS_READ = "incidents:read"
INCIDENTS_CREATE = "incidents:create"
INCIDENTS_MANAGE = "incidents:manage"
INCIDENTS_COMMENT = "incidents:comment"
INCIDENTS_APPROVE = "incidents:approve"  # approve closing, edit playbooks (Phase 4.9)
REPORTS_READ = "reports:read"
REPORTS_EXPORT = "reports:export"
AI_USE = "ai:use"
ASSETS_READ = "assets:read"
ASSETS_MANAGE = "assets:manage"
VULNS_READ = "vulns:read"
VULNS_MANAGE = "vulns:manage"
ENDPOINTS_READ = "endpoints:read"
ENDPOINTS_MANAGE = "endpoints:manage"  # enrolment tokens, revoke/remove devices

ALL_PERMISSIONS = frozenset(v for k, v in dict(globals()).items() if k.isupper() and isinstance(v, str) and ":" in v)

_READ_ALL = {
    ASSETS_READ, ORG_READ, MEMBERS_READ, DASHBOARD_READ, ANALYTICS_READ, SCANS_READ, SIEM_READ, INTEL_READ,
    FORENSICS_READ, PHISHING_READ, NETWORK_READ, INCIDENTS_READ, REPORTS_READ, VULNS_READ, ENDPOINTS_READ,
}

ROLE_PERMISSIONS: dict[OrgRole, frozenset[str]] = {
    OrgRole.OWNER: ALL_PERMISSIONS,
    OrgRole.ADMIN: ALL_PERMISSIONS - {BILLING_MANAGE},
    OrgRole.SOC_MANAGER: frozenset(
        _READ_ALL
        | {AUDIT_READ, ASSETS_MANAGE, SCANS_RUN, VULNS_MANAGE, SIEM_TRIAGE, SIEM_MANAGE, ENDPOINTS_MANAGE, INTEL_QUERY, INTEL_MANAGE, FORENSICS_WRITE, FORENSICS_MANAGE, PHISHING_ANALYZE, NETWORK_SCAN,
           NETWORK_MANAGE,
           INCIDENTS_CREATE, INCIDENTS_MANAGE, INCIDENTS_COMMENT, INCIDENTS_APPROVE, REPORTS_EXPORT, AI_USE}
    ),
    OrgRole.SECURITY_ANALYST: frozenset(
        _READ_ALL
        | {ASSETS_MANAGE, SCANS_RUN, VULNS_MANAGE, SIEM_TRIAGE, INTEL_QUERY, INTEL_MANAGE, FORENSICS_WRITE, PHISHING_ANALYZE,
           INCIDENTS_CREATE,
           INCIDENTS_MANAGE, INCIDENTS_COMMENT,
           REPORTS_EXPORT, AI_USE}
    ),
    OrgRole.INCIDENT_RESPONDER: frozenset(
        {ASSETS_READ, ORG_READ, MEMBERS_READ, DASHBOARD_READ, SCANS_READ, VULNS_READ, SIEM_READ, SIEM_TRIAGE, INTEL_READ,
         ENDPOINTS_READ,
         INTEL_QUERY, INTEL_MANAGE, FORENSICS_READ, FORENSICS_WRITE, PHISHING_READ, PHISHING_ANALYZE, INCIDENTS_READ,
         INCIDENTS_CREATE, INCIDENTS_MANAGE, INCIDENTS_COMMENT, REPORTS_READ, REPORTS_EXPORT, AI_USE}
    ),
    OrgRole.VULNERABILITY_MANAGER: frozenset(
        {ASSETS_READ, ASSETS_MANAGE, ORG_READ, MEMBERS_READ, DASHBOARD_READ, ANALYTICS_READ, SCANS_READ,
         SCANS_RUN, VULNS_READ, VULNS_MANAGE, NETWORK_READ,
         NETWORK_SCAN, INTEL_READ, INTEL_QUERY, INCIDENTS_READ, INCIDENTS_CREATE, INCIDENTS_COMMENT, REPORTS_READ,
         REPORTS_EXPORT, AI_USE}
    ),
    OrgRole.AUDITOR: frozenset(_READ_ALL | {AUDIT_READ, REPORTS_EXPORT}),
    # Viewers can still REPORT an incident (pre-tenancy behaviour preserved).
    OrgRole.VIEWER: frozenset({ASSETS_READ, ORG_READ, DASHBOARD_READ, SCANS_READ, VULNS_READ, INCIDENTS_READ, INCIDENTS_CREATE, REPORTS_READ}),
}

# Roles a member may assign, by their own role. Only owners create owners.
_ASSIGNABLE_BY_ADMIN = frozenset(r for r in OrgRole if r != OrgRole.OWNER)


def permissions_for(role: OrgRole) -> frozenset[str]:
    return ROLE_PERMISSIONS.get(role, frozenset())


def can_assign_role(actor_role: OrgRole, target_role: OrgRole) -> bool:
    if actor_role == OrgRole.OWNER:
        return True
    if actor_role == OrgRole.ADMIN:
        return target_role in _ASSIGNABLE_BY_ADMIN
    return False
