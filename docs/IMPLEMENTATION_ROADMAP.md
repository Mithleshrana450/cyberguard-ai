# CyberGuard AI — Implementation Roadmap

Principles:
- Keep the app runnable after every phase.
- Ship every schema change as an Alembic migration.
- Ship tests alongside every feature.
- Never fabricate an integration result.
- Each phase ends with: summary, files changed, migrations, configuration, test results, known limitations, next step.

Effort estimates assume one experienced engineer. "Ext." marks work that needs an external account, key, licence or infrastructure the owner must provide.

---

## Phase 1 — Audit & plan ✅ (this delivery)
- `PROJECT_AUDIT.md`, `SECURITY_AUDIT.md`, `SYSTEM_ARCHITECTURE.md`, `API_DOCUMENTATION.md`, this roadmap.
- Baseline: 198/198 backend tests passing; frontend builds; no frontend tests.

## Phase 2 — Critical security & architecture fixes ✅ (this delivery; see status in `SECURITY_AUDIT.md`)
1. SSRF guard for scanner and TLS check (CG-01).
2. OTP attempt limits and hashed verification codes (CG-02, CG-16, CG-17).
3. Role-gate incidents and global report data (CG-03 interim).
4. Production config guard: secret, debug, docs (CG-04, CG-12).
5. Refresh-token rotation, family reuse detection, logout without access token, revoke on deactivate (CG-05, CG-18, CG-19).
6. Network sweep: block loopback and link-local; server-side scan behind a flag (CG-06).
7. Redis rate limiter on auth, scan and intel endpoints (CG-07).
8. Trusted-proxy client IP (CG-09). Threat-intel input validators (CG-10).
9. CORS regex removed (CG-11). Security headers on API and Vercel (CG-13). Bounded `limit`s (CG-14).
10. Alembic as the sole schema owner on Postgres (CG-15). Readiness endpoint.
11. AI error sanitisation (CG-20).
12. CI workflow: pytest, frontend build, pip-audit, npm audit.

**Deferred to 2b:** httpOnly refresh cookie + CSRF (CG-08). This needs a coordinated deploy and a cross-site cookie test on the live domains.

## Phase 3 — Multi-tenancy, RBAC, assets (est. 3–4 weeks)
**Status:** 3.1 and 3.2 ✅ and most of 3.3 ✅ delivered on branch `phase3/multi-tenancy`. 3.4 ✅ (Asset Intelligence + scanner gate) delivered on branch `phase3/assets` (stacked on `phase3/multi-tenancy`). Meta-tag verification and the background risk worker were not built: risk is recomputed when a scan finishes. 3.3b ✅ (onboarding wizard, teams, plans and usage limits) delivered on branch `phase3/onboarding`: plans are a code catalog (`app/core/plans.py`) keyed by `organizations.plan`, usage is counted live from real rows (no counter tables), and plans are assigned by the platform admin (no payment integration). What shipped differs slightly from the plan below:
- The global `users.role == admin` *is* the platform super-admin (no new column). Org roles are 8 (`owner, admin, soc_manager, security_analyst, incident_responder, vulnerability_manager, auditor, viewer`); with the platform admin that makes the 9 roles.
- Backfill gives **each existing user a personal organization** (they own it), so data that was private per user stays private. `login_events` stay user-linked (org membership decides visibility). `incident_notes` and `scan_findings` inherit their parent's tenant.
- Teams, onboarding wizard, and plans/usage quotas were **not** built yet (moved to 3.3b). Departments, invitations, org switcher and the tenant audit-log viewer were built.

**3.1 Tenancy core**
- Migrations: `organizations`, `organization_members`, `departments`, `teams`, `invitations`. Add `users.is_platform_admin`.
- Backfill: one "Default Organization" per existing user, or a single org for the existing install (configurable script). Existing global admins become org owners.
- Add `organization_id NOT NULL` to scans, findings (via scan), login_events (nullable for platform auth), security_alerts, threat_lookups, forensics_records, phishing_analyses, network_scans, chat_messages, incidents, incident_notes, audit_logs. Use a two-step migration: add nullable → backfill → set NOT NULL + index.
- `TenantContext` dependency, `scoped()` and `get_owned_or_404()` helpers, and refactor of every service.
- **Cross-tenant test suite** (parametrized over every endpoint).

**3.2 RBAC**
- `core/permissions.py` role→permission map (9 roles), `require_perm()`, `/api/v1/me` returning memberships and permissions.
- Admin UI: members, invitations (email via existing email service), role changes. Audit everything.

**3.3 Onboarding & org management**
- Org registration flow; onboarding wizard (company profile, industry, first department, first asset); org switcher; tenant audit log viewer.
- Subscription architecture: a `plans` table + `org_usage` counters (scans/month, events/day, seats), enforced by the quota dependency. No payment integration (Ext.: Stripe, optional later).

**3.4 Asset Intelligence**
- `assets` (type enum of 13 types, identifier, environment, category tags, department, owner, criticality 1–5, status, last_seen, risk_score), `asset_history`, `asset_verifications` (method: DNS TXT / HTTP file / meta tag; token; verified_at).
- CRUD, CSV import (size and row limits, per-row validation report), ownership verification flow.
- **Scanner gate:** an active external scan requires a verified asset.
- Risk score = f(criticality, open findings by severity, exposure, age), recomputed by a worker.

## Phase 4 — Real security workflows (est. 6–8 weeks)
**Status:** 4.1 and the core of 4.2 are ✅ done and live (PR #5). 4.3 ✅ live (PR #6). 4.4 ✅ live (PR #7). 4.5 ✅ on branch `phase4/endpoint-agent`. See "Delivered in 4.1/4.2", "Delivered in 4.3", "Delivered in 4.4" and "Delivered in 4.5" below.

**4.1 Worker platform:** RQ worker service, `jobs` table, progress API/SSE, scheduler, Render worker deploy.

**4.2 Vulnerability management**
- Scan profiles: `passive` (headers/TLS/DNS/fingerprint) and `safe-active` (Nuclei safe templates; ZAP baseline). Ext.: binaries in the worker image.
- DNS (dnspython) and TLS config (protocols/ciphers) checks; tech fingerprinting from headers and HTML meta.
- `vulnerabilities` (deduped by asset + fingerprint), CVE/CWE/CVSS fields, status workflow (open → in_progress → fixed → verified / accepted_risk / false_positive), assignee, SLA, retest.
- OSV (free, no key) for dependency analysis; NVD (key recommended, Ext.) and CISA KEV feed (free) ingestion for enrichment.
- Scheduled scans, scan diff, CSV/JSON/PDF report.

**4.3 SIEM**
- Org ingest API keys; `POST /siem/ingest` (JSON batch); syslog relay container (Ext.: needs a public TCP/UDP endpoint, which Render Web services cannot expose, so use a separate host or the agent).
- Normalized schema, partitioned `siem_events`, normalizers (generic JSON, Linux auth.log, Windows Security event JSON from the agent, CloudTrail JSON).
- Rule engine (YAML-defined; threshold, sequence, field match), seeded with defensible rules: brute force, password spray, impossible travel (needs GeoIP, Ext.: MaxMind licence), new admin, suspicious DNS (high-entropy/DGA-like, known-bad from intel), malware hash match.
- Alerts: dedup key + suppression window, status (new/ack/resolved/false-positive), convert to incident.
- Retention job per org policy. SSE stream. **Demo seeder** flagged `is_demo=true` and labelled DEMO DATA in the UI, never run in production.

**Delivered in 4.3 (branch `phase4/siem`):** per-org ingest keys (hashed, revocable, plan-limited), `POST /siem/ingest` (JSON batch, text/plain and NDJSON lines; 500 events / 1 MB; per-key rate limit; daily plan cap), normalizers for generic JSON, Linux auth.log, Windows Security JSON and CloudTrail, a declarative rule engine (match, threshold, distinct-count, sequence, IOC) with 8 built-in rules mapped to MITRE ATT&CK, alert dedup/suppression, triage workflow with audit log, escalation to incidents, log search, per-org rule enable/disable, plan-based retention in the cron tick, and a DEMO DATA seeder refused in production.

**Delivered in 4.4 (branch `phase4/threat-intel`):** provider adapters for VirusTotal, AbuseIPDB, AlienVault OTX and URLhaus (each optional; unconfigured or failing providers are reported, never guessed), parallel queries with a per-provider 1 h cache, combined score/verdict/confidence based on provider agreement, a per-organization indicator store (types ip/domain/url/hash, verdict incl. allowlist, tags, watchlist, expiry by type, SIEM sighting counts, recheck), bulk import with defanged values, CSV export, plan limit, audit log, and the SIEM `ioc_match` rule now driven by the store (subdomain matching; malicious = high, watchlist = medium). Not done: campaigns, NVD enrichment, scheduled feed pulls (e.g. URLhaus/OTX subscriptions), ASN/geo context.
**Delivered in 4.5 (branch `phase4/endpoint-agent`):**
- Enrolment tokens: expiry, use limit, revocable, hashed.
- Each device exchanges a token for its own credential. It is shown once and stored hashed, and re-enrolment is keyed on a hashed machine ID.
- Heartbeat with health metrics, a daily software inventory, and OS security events forwarded into the existing SIEM pipeline, linked to the device.
- Device revoke and delete. Deleting keeps the events as evidence.
- Plan limit on devices, the `endpoints:read` and `endpoints:manage` permissions, and an audit log.
- An `endpoint_offline` SIEM rule checked by the cron tick.
- An Endpoints page with device detail and token management.
- The agent (`agent/`): Python 3.9+ standard library only. It runs as a systemd service under an unprivileged hardened user, or as a SYSTEM scheduled task on Windows. Sources: auth.log/secure or the journal on Linux; the Windows Security log (sign-ins, accounts, privileged groups, log clearing; process creation only if turned on). It refuses plain HTTP to remote servers and never runs server commands.

Deviations from the plan below:
- Credentials are bearer tokens stored hashed, not mTLS or device JWTs. The Render/Vercel edge terminates TLS, so client certificates would not reach the app.
- There is no Windows service binary or code signing; it is a scheduled task plus Python, so SmartScreen may warn.
- There is no macOS log source (health and inventory only).
- Version management: the reported version is shown, but there are no automatic updates.

Not built (yet): syslog relay (needs a public TCP/UDP host), table partitioning (plain indexed table for now), YAML-authored custom rules (built-in rules are reviewed in code), impossible travel (needs a GeoIP licence), malware hash match beyond the org's own intel lookups, SSE streaming (the UI polls every 30 s when auto-refresh is on). For hosts without the endpoint agent (4.5), ship logs with curl/cron or Fluent Bit/Vector HTTP output.

**4.4 Threat intelligence:** provider adapters for VirusTotal (existing), AbuseIPDB (Ext. key), URLhaus (free), AlienVault OTX (Ext. key), NVD, CISA KEV. Normalized IOC store, confidence scoring (provider agreement × recency), tags, watchlists, campaigns, expiry/freshness.

**4.5 Endpoint agent:** Go or Python agent (Windows service / systemd), enrolment token → per-device credential (mTLS cert issued by an org CA, or signed device JWT), heartbeat, inventory, metrics, installed software, Windows Security/Linux auth events → SIEM ingest. Revocation and version management. **Ext.: physical/virtual endpoints and code-signing certificates for Windows distribution.** Monitoring only; no EDR/AV claims.

**4.6 Network monitoring:** the collector (same agent in "collector" mode) runs ICMP/TCP availability, latency/loss, SNMP v2c/v3 polling (interfaces, bandwidth), NetFlow/IPFIX receiver and firewall syslog. Vendor adapters (generic SNMP MIB-II first). Server-side sweep is retired. The UI labels data as `collected` or `estimated`.

**4.7 Phishing:** SPF/DKIM/DMARC evaluation (dnspython + dkimpy, offline from raw headers), punycode/IDN homoglyph and lookalike scoring against the org's verified domains, redirect chain resolution through the SSRF-safe fetcher, TLS cert info, safe attachment metadata (`.eml` parse; file type by magic bytes; hash → intel; never executed), evidence-based explanation.

**4.8 Forensics:** investigations, evidence stored in object storage (Ext.: S3/R2 bucket), SHA-256 on ingest, hash-chained custody log, access log, investigator assignment, timeline, metadata extraction, role-based evidence permissions, investigation report.

**4.9 Incident response:** 8-state lifecycle (New → Open → Investigating → Contained → Eradication → Recovery → Resolved → Closed), alert → incident, tasks/checklists, playbook templates, approval workflow for response actions (`pending_approval → approved → executed`, with two-person rule configurable), timeline, RCA, post-incident review, closure approval, notifications.

### Delivered in 4.1/4.2
- **Jobs:** the `jobs` table plus an in-process thread pool (free-tier friendly; the same table can back a separate worker later), atomic claim, progress API (polling, not SSE), restart recovery, retention.
- **Scheduling:** `scan_schedules`; the API runs what is due by itself while it is awake (`app/services/maintenance.py`), and an external scheduler (GitHub Actions) calls the authenticated `POST /internal/cron/tick`, which also wakes it. A database lock lets only one run at a time. Authorization is re-checked on every run.
- **Checks:** DNS (SPF/DMARC/CAA/DNSSEC), TLS protocol probes (1.0/1.1 accepted, 1.3 missing), passive technology fingerprinting, meta-generator version disclosure. Stable `check_id` and CWE on every finding.
- **Vulnerabilities:** dedup, SLA due dates, status workflow with reasons, assignment, comments, history, retest, auto-verify only when the check ran, regression reopen, scan diff, CSV export, summary metrics, CISA KEV catalog sync and flags, manual findings with CVE/CWE/CVSS.
- **Not yet (moved to later slices):** `safe-active` profile (Nuclei/ZAP need binaries and a worker image); OSV dependency analysis (needs dependency manifests as input); NVD enrichment (needs an API key); PDF vulnerability report (CSV and JSON only); TLS cipher enumeration; SSE push.

### Delivered in 4.6a
- **Collector mode** for the existing agent (0.2.0), turned on per device by an admin; no separate install. The server-side sweep stays disabled.
- **Monitors:** ICMP (latency, loss), TCP port, and SNMP v2c (sysName/sysDescr/uptime; MIB-II and ifXTable interfaces with 64-bit counters, bandwidth and errors). States are up, degraded, down, pending, stale, paused and no-collector. "Stale" is shown when results stop, never a guessed "up".
- **SNMP credentials stay on the collector** (`snmp-profile set`, mode 0600). SNMP goes to private addresses only, with no SET requests.
- **Discovery** via a collector: private /24 or smaller, an explicit authorisation tick (audited), 3 active jobs at most, and the 18 common ports.
- **SIEM rules:** `network_monitor_down` (one alert per outage) and `network_interface_down` (only for interfaces the admin chooses to watch).
- **UI:** overview tiles, a latency chart with failed-check marks, bandwidth charts, interface table, discovery and collector management. Plan limits and retention.
- **Not yet:** SNMP v3, vendor-specific MIBs, topology maps. (NetFlow/IPFIX and firewall syslog: 4.6b.)

### Delivered in 4.6b
- **Firewall syslog on the collector** (agent 0.3.0): UDP and TCP (newline and RFC 6587 octet-counted framing) on a configurable port, default 5514. Only registered senders are accepted, checked on the collector before parsing and again on the server. Per-sender rate limit and a bounded queue, with drops counted and shown.
- **Parsers** for Linux netfilter/UFW/firewalld, pfSense/OPNsense `filterlog`, FortiGate key=value and Cisco ASA/FTD (106001/106006/106007/106015/106023/106100/302013/302015), with RFC 3164/5424 headers and auto-detection. Lines become SIEM events (format `firewall`, with `dst_port` and `protocol`). The same format is accepted through ingest keys.
- **NetFlow v5/v9 and IPFIX** receiver: per-exporter template cache with caps, variable-length and enterprise fields, IPv6, and sampling read from the v5 header or options records (1-in-N or RFC 5477). Tested against real softflowd 1.1.0 exports in all three versions.
- **Five-minute summaries** per exporter: totals by direction, the top 100 conversations, external addresses (checked server-side against the organization's indicators), probe fan-out (TCP SYN without ACK; reply traffic is excluded) and outbound bytes per internal host. Sampled data is shown as exported and labelled, never scaled up.
- **SIEM rules:** external and internal port scan (firewall events), scanning seen in flows, large outbound transfer (per-exporter threshold, can be turned off), and indicator matches on firewall lines and flow peers.
- **UI:** Network → Traffic (rate by direction, top sources, destinations and services, conversation search, sampling and coverage notes) and Sources (add/edit/pause/delete, status, received/dropped, listener errors reported by the collector, setup steps per vendor). Listener ports per collector; port column in SIEM log search.
- **Not yet:** sFlow; IPFIX over TCP/SCTP; syslog over TLS (RFC 5425); more vendors (Palo Alto, Check Point, Juniper SRX, MikroTik); application identification; geolocation.

## Phase 5 — AI, compliance, reporting, enterprise integrations (est. 4–5 weeks)
- **AI Copilot** per `SYSTEM_ARCHITECTURE.md` §B.6: provider abstraction, scoped context, structured output, read-only tools, proposed actions, prompt-injection defences, `ai_interactions` audit log.
- **Compliance Center:** control library seeded from openly licensed sources (NIST CSF 2.0, CIS Controls v8 IDs/titles; ISO 27001 Annex A and SOC 2 as **control IDs + owner-entered descriptions** because of licensing), evidence mapping to platform records, assessment status, risk register and treatment, policy management, gap analysis, audit history, reports. Never claim certification.
- **Reports:** 9 report types, PDF/CSV/JSON, async generation, methodology/filters/timestamps/org identity in every report.
- **Notifications:** in-app (table + SSE), email (existing providers), signed webhooks (HMAC-SHA256), Slack/Teams incoming webhooks (Ext. URLs), per-org severity thresholds and policies.
- **Dashboard:** SOC overview from real aggregates; 24h/7d/30d/custom; filters; every KPI links to a filtered record list.
- **Frontend modularisation:** finish splitting `CyberGuardAI.jsx`; new 17-item navigation.

## Phase 6 — Verification & production readiness (est. 2–3 weeks)
- Backend: unit, API, auth, authz matrix, tenant isolation, adapter (recorded fixtures), error handling. Run against Postgres in CI (service container).
- Frontend: Vitest + Testing Library for components/forms/permission rendering.
- E2E: Playwright for the 12 critical flows listed in the brief, against docker-compose.
- Security: Bandit, pip-audit, npm audit, Semgrep, ZAP baseline against staging, secret scanning (gitleaks).
- Deployment verification checklist, backup/restore drill, rollback drill, runbook.

---

## External dependencies the owner must provide

| Capability | Requirement |
|---|---|
| Threat intel beyond VT | AbuseIPDB, AlienVault OTX keys (free tiers); NVD API key (free, recommended) |
| GeoIP / impossible travel | MaxMind GeoLite2 licence key (free) |
| Evidence & report storage | S3-compatible bucket (AWS S3, Cloudflare R2, Backblaze B2) |
| Worker service | Render Background Worker (paid instance) |
| Nmap/Nuclei/ZAP | Worker container image; scanning only verified assets |
| Syslog ingestion | Host with public TCP/UDP port (Render web services can't), or agent forwarding |
| Endpoint agent | Test endpoints; Windows code-signing cert for distribution |
| Network telemetry | SNMP/NetFlow-capable devices reachable from an org collector |
| Email / Slack / Teams | Brevo/Resend/SMTP (exists); Slack/Teams webhook URLs per org |
| Error monitoring | Sentry DSN (optional) |

## Exact next step after this delivery
**Phase 4.1 + 4.2 ✅** on branch `phase4/vuln-management`: background scan jobs with progress, scheduled scans (cron tick), DNS/TLS/fingerprint checks, and vulnerability management (dedup, workflow, SLA, retest/verify, KEV, export).
**Phase 4.3 ✅** live (PR #6): SIEM log ingestion, normalization, detection rules and alert triage.
**Phase 4.4 ✅** live (PR #7): multi-provider threat intelligence and the indicator store feeding SIEM detection.
**Phase 4.5 ✅** live (PR #8): endpoint monitoring (server) and the Python agent.
**Phase 4.6a ✅** live (PR #9): collector mode, ICMP/TCP/SNMP monitors, discovery via collectors.
**Phase 4.6b ✅** live (PR #10): firewall syslog and NetFlow/IPFIX on the collector, feeding the SIEM and the Traffic view.
**Phase 4.7 ✅** merged as PR #11: SPF/DKIM/DMARC evaluation, lookalike domains, link following, attachment metadata.

**Phase 4.8a ✅** live (PR #12): investigations, evidence records, hash-chained custody log, case access rules, timeline, PDF case report.

**Phase 4.9a ✅** live (PR #14): eight stages, due dates, tasks, playbooks, timeline, links, closing with approval, PDF incident report.

**Phase 4.9b ✅** live (PR #15): response actions that run only after approval, with a two-person rule.

**Phase 5** is split into parts, one pull request each:
- **5.1 ✅** live (PR #16): notifications in the app and by email (migration `v7c3e9a6b4d2`).
- **Two-factor sign-in ✅** live (PR #21): authenticator app, backup codes, reset by a platform admin (migration `w8d4f1b7c5e3`; take a Neon snapshot first).
- **Account deletion ✅** live (PR #22) (migration `x9e5a2c8d6f4`).
- **5.2 ✅** (live): Slack, Teams and signed webhooks (migration `y1f6b3d9e7a5`; take a Neon snapshot first). Tested against a local stand-in; not yet with a real Slack or Teams workspace.
- **5.3 ✅** (live, PR #26): the assistant answers from the organization's records and names its sources (migration `z2a7c4e1f8b6`; take a Neon snapshot first). The owner confirmed it with the real Groq model.
- **5.4 ✅** (live): dashboard with 24 hours, 7, 30 and 90 days, compared with the period before, and a list of what needs attention. No migration. Corrected on the way:
  - Alerts were always 0 in the dashboard chart, analytics, reports and the AI assistant, because they read the old sign-in alert table instead of the SIEM alerts.
  - "Findings" added up every scan ever run; now each open vulnerability counts once.
  - The score came from the last site scanned, and was 0 without scans; now it is the average of the latest scan of each site, or "No scans yet".
  - Totals in reports stopped at 100.
  - Switching, creating or leaving an organization stopped halfway in the browser because of a leftover call from the threat intelligence change. Signing out now also clears the loaded data.
- **5.5 ✅** (live, PR #27): nine reports with a chosen period, filters and a preview, as PDF, CSV and JSON. No migration. Corrected on the way: CSV files stopped at 100 rows without saying so and did not neutralize spreadsheet formulas.
- **Phase 6, final review** on branch `phase6/final-review`: access rules tested on every route, all backend tests also on PostgreSQL, speed with a large organization, a walk through every page as owner, viewer and new organization, and the fixes. No migration. Results: `SECURITY_AUDIT.md`, review of 25 December 2026. Not done: automatic browser tests (Vitest, Playwright), a ZAP or Semgrep scan, and a restore test (left out by the owner).
- **Page addresses and browser tests** on branch `feat/page-addresses`: every page, and a single vulnerability, detection, device or incident, has its own address, so reload, Back and shared links work. Forensic cases, scans and tabs inside a page have none yet. First automatic browser tests, also in CI. No migration.
- **Database barrier** on branch `feat/database-barrier`: PostgreSQL itself hides the rows of other organizations, also when a query forgets to. Migration `c7e2a4f9d1b6`; details in `SECURITY_AUDIT.md` and `DEPLOYMENT.md`.
- **5.6 / 5.7** Compliance: controls and evidence, then risks and policies.

**Phase 4.8b** (original evidence files in a private S3-compatible bucket) waits for the owner's bucket and keys.

**Not in 5.5:** scheduled reports by email, stored reports, an own logo, and non-Western letters in PDFs.

**Not in 5.3:** actions started by the assistant, searching uploaded evidence or raw log events, and answers that appear word by word.

**Not in 5.4:** a free choice of dates, filters by department or asset, and lists that open already filtered from a figure.

**Not in 5.2:** answering or approving from Slack or Teams, one channel per severity or department, and SMS.

**Not in 5.1:** live push to the browser (the count is checked every minute), and notices about new incident reports nobody is assigned to.

**Not in 4.9b:** blocking on firewalls, isolating devices and resetting passwords are recorded as manual work, not carried out. Email notifications came in 5.1, chat in 5.2.

**Not in 4.8a:** storage of the original files, recording the log's last hash with an outside party, and metadata extraction beyond images.

**Not in 4.7:** Outlook `.msg` files, RAR/7z contents, ed25519 DKIM signatures (reported as `unknown`), QR codes in images, and separate analysis of a message attached to a forward.
