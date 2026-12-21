// Organization roles, mirrored from backend app/core/permissions.py.
// The backend is the authority; this only drives labels and which controls
// are shown. Hiding a control never replaces the server-side check.
export const ORG_ROLES = [
    { id: 'owner', label: 'Owner', hint: 'Full control, including billing and owners' },
    { id: 'admin', label: 'Administrator', hint: 'Manage members, settings and all modules' },
    { id: 'soc_manager', label: 'SOC Manager', hint: 'Run the SOC: all modules, audit log' },
    { id: 'security_analyst', label: 'Security Analyst', hint: 'Investigate, scan, analyze, work incidents' },
    { id: 'incident_responder', label: 'Incident Responder', hint: 'Incidents, forensics, intel, phishing' },
    { id: 'vulnerability_manager', label: 'Vulnerability Manager', hint: 'Scanning and network discovery' },
    { id: 'auditor', label: 'Auditor', hint: 'Read-only everything plus audit log' },
    { id: 'viewer', label: 'Viewer', hint: 'Dashboard, scans, incidents (read) and reporting incidents' },
];

export const roleLabel = (id) => ORG_ROLES.find((r) => r.id === id)?.label || id;

// Which roles the actor may grant (owner role only by owners).
export const assignableRoles = (actorRole) =>
    actorRole === 'owner' ? ORG_ROLES : actorRole === 'admin' ? ORG_ROLES.filter((r) => r.id !== 'owner') : [];
