# CyberGuard AI — API Documentation

Base path: `/api/v1`. Auth: `Authorization: Bearer <access_token>` (JWT, HS256, 15-minute default TTL). Errors use `{"detail": "<message>"}` (string), or a list of Pydantic validation errors with HTTP 422.

This reference was generated from the running app's OpenAPI schema on branch `phase2/security-hardening` and annotated from source. The interactive docs (`/api/docs`, `/api/redoc`, `/api/openapi.json`) are available in development. **In production they are disabled** unless `EXPOSE_API_DOCS=true`. The per-module request/response examples in `docs/api/module*.md` remain valid unless a change is listed below.

**Multi-tenancy (Phase 3):** every module endpoint acts inside one organization. Send `X-Organization-Id: <uuid>` to choose it. Without the header, the user's oldest active membership is used. The backend checks membership on every request: a non-member gets **403**, and records of another organization return **404**. Module access depends on the caller's **organization role** (permissions in `backend/app/core/permissions.py`). A missing permission returns 403 `Your role '<role>' lacks the required permission: <perm>`. In the tables below, `analyst+` now means the matching permission (for example `siem:read`). The global `admin` role is the platform super-admin and applies to `/admin/*` only.

**Legend:**
- **Access:** `public` · `auth` (any signed-in user) · `analyst+` (analyst or admin) · `admin`.
- **RL:** per-client-IP rate limit, shown as requests/window.

## Health

| Method | Path | Access | Notes |
|---|---|---|---|
| GET | `/health` | public | Liveness only. |
| GET | `/ready` | public | **New.** Checks the DB (plus Alembic head on Postgres) and Redis. 200 `{"status":"ready","checks":{...}}` or 503. Exposes no versions or errors. |

## Authentication

| Method | Path | Access | RL | Notes / Phase 2 changes |
|---|---|---|---|---|
| POST | `/auth/register` | public | 10/h | Turnstile enforced when configured. Sends a 6-digit code (now stored **hashed**). |
| POST | `/auth/verify-email` | public | 20/15 min | `code` must match `^\d{6}$`. **Unknown email → 400** (was 404). **5 wrong attempts invalidate the code.** |
| POST | `/auth/resend-verification` | public | 10/15 min | 60 s cooldown, max 5 per 15 min per email. |
| POST | `/auth/forgot-password` | public | 10/15 min | Always 200 (anti-enumeration). |
| POST | `/auth/reset-password` | public | 20/15 min | **5 wrong attempts burn the code.** Success revokes all sessions. |
| POST | `/auth/login` | public | 20/5 min | **Phase 2b:** returns `{access_token, token_type, expires_in, csrf_token}` and sets the refresh token as the `cg_refresh` cookie (`HttpOnly`, `SameSite=Lax`, `Path=/api/v1/auth`, `Secure` in production). The body never contains the refresh token. `Cache-Control: no-store`. |
| POST | `/auth/refresh` | cookie + `X-CSRF-Token` | 60/5 min | No body. No cookie → 401. Missing or wrong CSRF header → 403 (the session is not consumed). **Rotation:** sets a new cookie and returns a new `csrf_token`; the old token is revoked. **Replaying a revoked token revokes the whole session family** (401, and the cookie is cleared). Send `credentials: 'include'` when calling cross-origin. |
| POST | `/auth/logout` | cookie + `X-CSRF-Token` | 60/5 min | Revokes the session family and clears the cookie. No access token needed; without a cookie it just returns 204. |
| GET | `/auth/me` | auth | — | Current user. |

The same auth routes are also mounted at `/api/auth/*` for backward compatibility. They are not shown in the schema. The refresh cookie is scoped to `/api/v1/auth`, so cookie-based refresh/logout only works on the `/api/v1` paths.

**Rate limits added in Phase 2b:** `POST /phishing/analyze-url` and `/phishing/analyze-email` 30 per 5 min (shared); `POST /incidents` 30 per 10 min; incident changes 120 per 10 min (shared); incident PDF 20 per 10 min; `POST /forensics/analyses/{id}/verify` 30 per 10 min.

## Dashboard & analytics

| Method | Path | Access | Notes |
|---|---|---|---|
| GET | `/dashboard/summary?range=24h\|7d\|30d\|90d` | `dashboard:read` | Figures of the current organization (default `7d`). |
| GET | `/analytics/summary?days=1..90` | `analytics:read` | What happened in that number of days (whole UTC days). |

Phase 5.4. Dashboard, analytics, reports and the AI assistant count with the same code (`services/security_metrics.py`):

- **`null` means "your role may not see this"**, never zero. A section is only filled for roles that may read its module.
- Alerts are the organization's own SIEM alerts. Demo alerts never count.
- Vulnerabilities count once, however many scans saw them. "Open" is `open` or `in_progress`.
- The score is the average of the latest completed scan of each **active asset**; `null` when there is none. Scans from before assets existed do not count. `change` compares only sites that already had a result at the start of the period.
- Dashboard periods are rolling (7 days = the last 168 hours) and `before` is the same length of time just before. Analytics uses whole UTC days, so its totals can differ slightly.
- `attention` does not depend on the period: critical or actively exploited vulnerabilities, open critical and high alerts, overdue incidents, requests **this person** may approve, and offline devices. Each group has the full `count` and at most three records.

## Website scanner

| Method | Path | Access | RL | Notes |
|---|---|---|---|---|
| POST | `/scanner/scans` | `scans:run` | 10/10 min | `{target_url, asset_id, authorization_confirmed}`. **Asset gate (Phase 3.4):** missing `asset_id` or `authorization_confirmed != true` → **400**; asset of another org or unknown → **404**; asset inactive, unverified, verification older than 90 days, or target host not covered → **403**. A DNS-verified `domain` covers its subdomains; HTTP-file verification covers the exact host only. Redirects off the asset host are not followed (scan `status=failed`). **SSRF guard:** http/https only; ports 80/443/8080/8443; no embedded credentials; every resolved IP must be public; redirects re-validated (max 5). Invalid or blocked target → **422** with the reason. A redirect into an internal address mid-scan gives a scan with `status=failed`, `error_message="Blocked: …"`. |
| GET | `/scanner/scans?limit=1..200` | auth | — | Own scans only. |
| GET | `/scanner/scans/{id}` | auth | — | Own scans only; others → 404. **Phase 4.2:** findings carry `check_id` and `cwe`; the scan carries `technologies` [{name, version, evidence}] and `checks_run` (check groups that completed). |
| POST | `/scanner/jobs` | `scans:run` | 10/10 min (shared with `/scans`) | **Phase 4.1.** Same body and gate as `POST /scans`, but returns **202** with a job. The scan runs in the background; authorization, membership/permission and the plan limit are **checked again when the job starts**. More than `MAX_ACTIVE_JOBS_PER_ORG` (5) queued/running jobs → **429**. Domain assets also get DNS checks (SPF, DMARC, CAA, DNSSEC); HTTPS targets get TLS protocol probes (TLS 1.0/1.1 accepted, TLS 1.3 support). On success, findings are merged into `/vulnerabilities`. |
| GET | `/jobs?limit=1..200` | `scans:read` | — | The organization's jobs, newest first. |
| GET | `/jobs/{id}` | `scans:read` | — | `{status: queued|running|succeeded|failed|cancelled, progress 0-100, message, error, scan_id, schedule_id}`. Poll every 1-2 s. Other tenants → 404. |
| POST | `/jobs/{id}/cancel` | `scans:run` | — | Stops a queued or running job; returns it with status `cancelled`. A running scan ends before its next step. Already ended → **409**. Audit-logged. |
| GET | `/scanner/scans/{id}/diff` | `scans:read` | — | Compares with the previous completed scan of the same asset and URL: `new`, `resolved`, `unchanged` (by `check_id`), and `not_compared` check groups that ran in only one of the two scans. |
| GET | `/scanner/schedules` | `scans:read` | — | Scheduled scans. |
| POST | `/scanner/schedules` | `scans:run` | 30/10 min | `{asset_id, target_url, frequency: daily|weekly|monthly, authorization_confirmed}`. Same gate as a scan (400/403/404/422), duplicate target → 409, plan limit (`max_schedules`: Free 3, Pro 50) → 402. Audit-logged. |
| PATCH | `/scanner/schedules/{id}` | `scans:run` | 30/10 min | `{frequency?, enabled?}`. Re-enabling needs `authorization_confirmed: true` and re-runs the gate. |
| DELETE | `/scanner/schedules/{id}` | `scans:run` | — | 204. |

Schedules run by themselves while the API is awake, and from `POST /internal/cron/tick` (header `X-Cron-Secret`, value = `CRON_SECRET`, ≥ 24 chars; 404 when unset, 401 when wrong). The tick runs due schedules, syncs the CISA KEV catalog once a day, fails running jobs without a sign of life for 5 minutes (also checked when someone reads or starts a job) and deletes finished jobs older than `JOB_RETENTION_DAYS` (30). A scheduled run that is no longer authorized (asset unverified/expired, creator removed or without `scans:run`) fails with `Not authorized: …` and **disables the schedule**.

## Vulnerabilities (Phase 4.2)

A scanner vulnerability belongs to one host of an asset. Only a scan of the same host can mark it verified.

Permissions: `vulns:read` (all roles), `vulns:manage` (owner, admin, SOC manager, security analyst, vulnerability manager).

| Method | Path | Access | RL | Notes |
|---|---|---|---|---|
| GET | `/vulnerabilities` | `vulns:read` | — | `{items, total}`. Filters: `status` (comma list, or `active` = open+in_progress, `unresolved` = +fixed), `severity` (comma list), `asset_id`, `assignee` (`me`, `unassigned`, member id), `overdue`, `kev`, `q` (title/CVE/check), `limit` ≤ 500, `offset`. Sorted: known-exploited, severity, due date. |
| GET | `/vulnerabilities/summary` | `vulns:read` | — | Counts by status, active by severity, overdue, known-exploited, unassigned, awaiting verification, mean days to verified fix (90 days), KEV catalog status. |
| GET | `/vulnerabilities/export.csv` | `vulns:read` | — | All vulnerabilities (max 10,000). Cells starting with `= + - @` are prefixed with `'` (formula injection). Audit-logged. |
| POST | `/vulnerabilities` | `vulns:manage` | 120/10 min | Manual finding: `{title, severity, asset_id?, description?, recommendation?, cve_ids[]?, cwe?, cvss_score? (0-10)}`. CVE ids validated (`CVE-YYYY-NNNN`), flagged if in CISA KEV. |
| GET | `/vulnerabilities/{id}` | `vulns:read` | — | Includes `overdue`, `asset_identifier`, `location` (the scanned host, with its port if unusual; empty for DNS checks and manual entries), `assignee_email`. Other tenants → 404. |
| PATCH | `/vulnerabilities/{id}` | `vulns:manage` | 120/10 min | `{assignee_member_id?, due_at?, severity?}`. Assignee must be an active member of the same organization (422). |
| POST | `/vulnerabilities/{id}/status` | `vulns:manage` | 120/10 min | `{status, reason?, accepted_until?}`. Allowed: open → in_progress/fixed/accepted_risk/false_positive; in_progress → open/fixed/accepted_risk/false_positive; fixed → open/verified; verified/accepted_risk/false_positive → open. Others → 409. `accepted_risk` and `false_positive` need a reason ≥ 5 chars (422); `accepted_until` must be in the future and ≤ 365 days. |
| POST | `/vulnerabilities/{id}/comments` | `vulns:manage` | 120/10 min | `{note}`. |
| GET | `/vulnerabilities/{id}/events` | `vulns:read` | — | History: detected, reopened, verified, status_changed, assigned, due_changed, severity_changed, comment, kev_flag. |
| POST | `/vulnerabilities/{id}/retest` | `vulns:manage` + `scans:run` | 10/10 min | `{authorization_confirmed: true}`. Queues a scan of the asset (202, a job). Manual findings → 409. |
| POST | `/vulnerabilities/kev/sync` | platform admin | — | Download the CISA KEV catalog now (502 if the download fails; the previous copy is kept). |

**Lifecycle from scans:** findings (severity ≥ low, with a `check_id`) are deduplicated per asset by `sha256(asset_id:check_id)`. New → `open` with a due date from the SLA (critical 7 days, high 30, medium 90, low 180). Seen again → `occurrences`+1. Detected again after fixed/verified, or after an expired risk acceptance → reopened. **No longer detected by a scan in which that check group actually ran → `verified`.** A check that failed to run (e.g. TLS handshake or DNS lookup failed) never closes a vulnerability.

## SIEM

| Method | Path | Access | Notes |
|---|---|---|---|
| GET | `/siem/alerts?limit=1..200` | `siem:read` | Brute-force alerts on CyberGuard's own sign-in. |
| GET | `/siem/events?limit=1..200` | `siem:read` | CyberGuard sign-in events of members. |

### SIEM log pipeline (Phase 4.3)

| Method | Path | Access | Notes |
|---|---|---|---|
| POST | `/siem/ingest` | ingest key | `Authorization: Bearer cgk_...` (or `X-CyberGuard-Key`). JSON `{"format", "source", "events": [...]}` or `text/plain` / `application/x-ndjson` lines with `?format=&source=`. Formats: `json`, `linux_auth`, `windows_security`, `cloudtrail` (a `{"Records": [...]}` file is unwrapped), `firewall` (syslog lines from netfilter/UFW/firewalld, pfSense/OPNsense filterlog, FortiGate or Cisco ASA/FTD; one line per record, also as `text/plain`). Max 500 events and 1 MB per request; 120 requests/min per key. The organization comes from the key only. Returns `{accepted, rejected, errors[≤20], alerts_created, alerts_updated}`. 401 bad/revoked key, 413 too large, 429 per-key rate or plan daily cap (`Retry-After`). |
| GET | `/siem/overview` | `siem:read` | Events (24h) by category, open detections by severity, active sources, today's ingest vs plan cap, retention, demo flags. |
| GET | `/siem/detections?view=open\|closed\|all&severity=&rule_id=&q=&include_demo=&limit=&offset=` | `siem:read` | `{items, total}` |
| GET | `/siem/detections/{id}` | `siem:read` | Alert plus up to 20 evidence events with the original `raw` record. |
| POST | `/siem/detections/{id}/status` | `siem:triage` | `{status: new\|acknowledged\|resolved\|false_positive, note}`. False positive needs a note (≥5 chars). Resolved/false positive can only be reopened. Audited. |
| POST | `/siem/detections/{id}/incident` | `siem:triage` + `incidents:create` | Creates an incident (`source_type=siem_alert`), links it, acknowledges a new alert. 409 if already linked. Demo alerts give a `[DEMO DATA]` incident title. |
| GET | `/siem/logs?q=&category=&outcome=&source_type=&src_ip=&user_name=&host=&hours=1..2160&include_demo=&limit=&offset=` | `siem:read` | Normalized events (no `raw`). Network events also carry `dst_port` and `protocol` (Phase 4.6b). |
| GET | `/siem/logs/{id}` | `siem:read` | One event including `raw`. |
| GET | `/siem/rules` | `siem:read` | Built-in rules with enabled flag and 7-day alert count. |
| PATCH | `/siem/rules/{rule_id}` | `siem:manage` | `{enabled}`; per organization, audited. |
| GET/POST | `/siem/sources` | `siem:manage` | Ingest keys. POST `{name}` returns the key once (`key`); only a SHA-256 hash is stored. Plan limit → 402. |
| DELETE | `/siem/sources/{id}` | `siem:manage` | Revokes the key (kept for history). |
| POST/DELETE | `/siem/demo` | `siem:manage` | Generate / delete DEMO DATA through the real pipeline (`is_demo=true`). POST returns 403 in production. Demo events never count toward the plan cap and never share a detection window with real events. |

Detection rules (code: `app/services/siem_rules.py`): brute force (≥10 failures per IP+user in 5 min), password spray (≥8 users per IP in 10 min), success after ≥5 failures (15 min), administrator rights granted, new account, audit log cleared/stopped, generated-looking DNS names, and active malicious or watchlisted indicators from your organization's Threat Intelligence list. Phase 4.6b adds: port scan from outside (≥25 distinct destination ports denied or seen from one external address in 2 min, medium) and from inside (same, internal source, high), scanning seen in network flows, and large outbound transfer (both from flow summaries; see Network). Repeated hits within a rule's suppression window update the open alert instead of creating new ones. Detection runs synchronously on each ingested batch.

## Threat intelligence

| Method | Path | Access | RL | Notes |
|---|---|---|---|---|
| POST | `/threat-intel/lookup` | `intel:query` | 30/5 min | `{lookup_type: ip\|domain\|url\|hash, value}`. **Strict per-type validation** (422); defanged input (`hxxp`, `[.]`) is refanged first. Queries every configured provider that supports the type, in parallel. Returns the combined `verdict`, `score` (0–100), `confidence` (low/medium/high) and `providers[]` (each: `status` ok / not_found / not_configured / rate_limited / error, `verdict`, `score`, `summary`, `reference`). 503 if no configured provider supports the type, 429 if all were rate limited, 502 if all failed; nothing is stored in those cases. Malicious/suspicious results are added to (or refresh) the indicator list. |
| GET | `/threat-intel/history?limit=1..200` | `intel:read` | — | Own lookups. `GET /threat-intel/history/{id}` returns one. |
| GET | `/threat-intel/providers` | `intel:read` | — | Which providers are configured and the indicator types each supports. Never returns keys. |
| GET | `/threat-intel/iocs` | `intel:read` | — | Indicator list. Filters: `q`, `ioc_type`, `verdict`, `watchlist`, `state=active\|expired`, `tag`; `limit`/`offset`. |
| GET | `/threat-intel/iocs/summary` | `intel:read` | — | Totals by verdict and type, watchlist, expired, SIEM hits in 7 days, plan limit. |
| GET | `/threat-intel/iocs/export.csv` | `intel:read` | — | CSV export (spreadsheet-formula safe, audited). |
| POST | `/threat-intel/iocs` | `intel:manage` | — | `{value, ioc_type?: auto, verdict: malicious\|suspicious\|clean, tags, description, on_watchlist, expires_in_days?: 0=never}`. 409 if it exists, 402 at the plan limit. `clean` = allowlist. |
| POST | `/threat-intel/iocs/import` | `intel:manage` | — | `{text, verdict, tags, on_watchlist, expires_in_days}`; values separated by newlines, commas or spaces, `#` comments, defanged accepted, max 1,000 (413). Existing indicators are updated (tags merged). Returns `created`, `updated`, `invalid`, `errors[]`. |
| GET / PATCH / DELETE | `/threat-intel/iocs/{id}` | read / `intel:manage` | — | Another organization's indicator is 404. An analyst verdict is never overwritten by later lookups. All changes are audited. |
| POST | `/threat-intel/iocs/{id}/recheck` | `intel:query` | shares lookup limit | Runs a fresh lookup and refreshes score/provider data. |

Providers (all optional, server-side keys only): VirusTotal (`VIRUSTOTAL_API_KEY`; ip, domain, url, hash), AbuseIPDB (`ABUSEIPDB_API_KEY`; ip), AlienVault OTX (`OTX_API_KEY`; all types), URLhaus (`URLHAUS_AUTH_KEY`; url, domain/ip host, MD5/SHA-256). Each answer is cached for 1 hour per provider; failures are not cached. Combined score = highest provider score + 10 for each other provider scoring ≥ 50 (max 100); ≥ 70 malicious, ≥ 40 suspicious. A provider that is not configured or fails never contributes a verdict.

Indicator expiry defaults: IP 30 days, domain/URL 90 days, hashes never. The SIEM `ioc_match` rule alerts on an **active** indicator that is malicious (high) or watchlisted (medium); domains also match subdomains; allowlisted and expired indicators never alert.

## Endpoints (Phase 4.5)

Monitoring only: the agent reports health, inventory and OS security events. It does not block or remove anything and receives no commands.

**Agent routes.** Each is authenticated with `Authorization: Bearer <device credential>`, except enrol. The body limit is 1 MB (413), and the body is validated strictly (422).

| Method | Path | RL | Notes |
|---|---|---|---|
| POST | `/endpoints/agent/enroll` | 20/10 min per IP | `{token, machine_key (sha256 hex), hostname, platform: windows\|linux\|macos, os_name, os_version, arch, agent_version}`. Exchanges an enrolment token for a per-device credential (`cgd_…`), which is shown only once and stored hashed. 401 if the token is invalid, expired, revoked or used up. The same `machine_key` re-enrols (rotates the credential of) the existing active device. 402 at the plan's device limit. |
| POST | `/endpoints/agent/heartbeat` | 20/min per device | Health: CPU, memory, disks, IPs (invalid entries dropped), uptime and log-source status. Returns `heartbeat_interval`, `inventory_due` and `server_time`. |
| POST | `/endpoints/agent/inventory` | 10/h per device | `{software: [{name, version, publisher}]}`, up to 10,000 entries; stored deduplicated, up to 5,000. Replaces the previous list. |
| POST | `/endpoints/agent/events` | 60/min per device | `{format: linux_auth\|windows_security\|json, events: [...]}`, 1–500 events. Goes through the SIEM pipeline as source `agent:<hostname>`: the device's daily ingest cap and detection rules apply, events are linked to the device, and missing hosts are filled in. |

A revoked device gets 401 on every agent route. A device credential is not accepted as a user token, and a user token is not accepted as a device credential.

**Admin routes.** These are scoped to the organization: another organization's device or token returns 404.

| Method | Path | Access | Notes |
|---|---|---|---|
| GET | `/endpoints/overview` | `endpoints:read` | Totals: online, offline and revoked devices; counts by platform; stale inventory; events in the last 24 h; the plan limit; `download_url`. |
| GET | `/endpoints/devices` | `endpoints:read` | Filters: `q` (hostname, name, IP or OS), `state=online\|offline\|revoked`, `platform`; `limit`/`offset`. A device is offline after 5 missed heartbeats, and no sooner than 15 minutes. |
| GET | `/endpoints/devices/{id}` (+ `/software`, `/events`) | `endpoints:read` | Detail; software list (search with `q`, up to 500 entries); recent SIEM events from this device. |
| PATCH | `/endpoints/devices/{id}` | `endpoints:manage` | `{display_name?, heartbeat_interval?: 30–3600}`. Audited. |
| POST | `/endpoints/devices/{id}/revoke` | `endpoints:manage` | Invalidates the credential. Audited. |
| DELETE | `/endpoints/devices/{id}` | `endpoints:manage` | Revoked devices only (409 otherwise). Deletes the software list. SIEM events are kept, unlinked from the device. Audited. |
| GET / POST | `/endpoints/tokens` | `endpoints:manage` | Create with `{name, expires_in_hours: 1–720 (default 168), max_uses: 1–10,000 or null}`. The token (`cge_…`) is returned only once, with `download_url`. |
| DELETE | `/endpoints/tokens/{id}` | `endpoints:manage` | Revokes the token; devices already enrolled are unaffected. Audited. |

Detection: the SIEM rule `endpoint_offline` (type `system`, medium severity) raises one alert per offline period. The hourly maintenance tick (`offline_endpoints` in its output) runs this check. The rule can be turned off under SIEM → Rules. Agent source and install scripts: [`agent/`](../agent/README.md).

## Digital forensics

| Method | Path | Access | Notes |
|---|---|---|---|
| POST | `/forensics/analyze` | auth | multipart `file`, at most 25 MB (413). Hashes and metadata only; the file is not stored. |
| GET | `/forensics/analyses?limit=1..200` | `forensics:read` | The organization's records. A record that is evidence in a case is only visible to people who can open that case. |
| GET | `/forensics/analyses/{id}` | `forensics:read` | Same visibility rule (404 otherwise). |
| POST | `/forensics/analyses/{id}/verify` | `forensics:write` | Re-upload to compare SHA-256. Audited, or written to the custody log when the record is evidence. |

### Cases and custody log (Phase 4.8a)

All paths start with `/forensics/cases`. Changes return the updated case.

| Method | Path | Notes |
|---|---|---|
| GET | `?status=active\|open\|on_hold\|closed&q=&limit=&offset=` | Cases the caller may open. `q` matches the title or case number. |
| POST | `` | `{title, description?, lead_user_id?, incident_id?}`. Plan limit on open cases (Free 3, Pro 100) returns 402. |
| GET | `/{id}` | Detail with members, evidence and the newest 500 timeline items. Writes `case.viewed` if the caller has no log entry in the past hour. |
| PATCH | `/{id}` | Title, description, `status` (`open`, `on_hold`), lead, incident. Manager or lead. |
| POST | `/{id}/close`, `/{id}/reopen` | `{summary}` / `{reason}`. Manager or lead. |
| POST, DELETE | `/{id}/members`, `/{id}/members/{user_id}` | Manager or lead. The lead and people holding evidence cannot be removed. |
| POST | `/{id}/evidence` | Multipart: `file` (25 MB), `source`, `collected_by`, `collected_at`, `description?`. An identical file in the same case returns 409. |
| POST | `/{id}/evidence/existing` | `{record_id, source, collected_by, collected_at, description?}`. A record can be in one case only. |
| GET | `/{id}/evidence/{evidence_id}` | Writes `evidence.viewed`. |
| POST | `/{id}/evidence/{evidence_id}/verify` | Compares an uploaded copy; every result is logged. |
| POST | `/{id}/evidence/{evidence_id}/transfer` | `{to_user_id, reason}`. By the custodian, the lead or a manager, to a case member. |
| POST | `/{id}/notes` | `{content, event_time?}`. Cannot be edited or deleted. |
| GET | `/{id}/custody`, `/{id}/custody/verify` | Log entries, and a full recomputation: `{ok, entries, head, problems}`. |
| GET | `/{id}/report.pdf` | Also needs `reports:export`. Writes `report.exported`. |

`GET /forensics/assignees` lists the members who can work on a case.

- **Access:** case members, `forensics:manage` (owner, admin, SOC manager) and auditors (read-only). Everyone else gets 404. A closed case is read-only (409), but evidence can still be viewed, checked and exported.
- **Custody log:** each entry holds the SHA-256 of its content and of the entry before it. The case row holds the entry count and last hash. Database triggers refuse UPDATE, DELETE and (PostgreSQL) TRUNCATE on the log and notes. Evidence details and notes are covered by a digest in their entry.
- **What it proves:** tampering becomes visible. Someone who can rewrite the whole database could also rebuild the log, so keep exported reports: they hold the last hash outside the system. No claim of legal admissibility is made.

## Phishing (Phase 4.7)

| Method | Path | Access | Notes |
|---|---|---|---|
| POST | `/phishing/analyze-url` | `phishing:analyze` | `{url, follow_links=false}`. Defanged links (`hxxp://`, `[.]`) are accepted. |
| POST | `/phishing/analyze-email` | `phishing:analyze` | `{raw_email, follow_links=false}`. Pasted message source, up to 1 MB. |
| POST | `/phishing/analyze-file` | `phishing:analyze` | Multipart `file` (`.eml`, up to 10 MB) and `follow_links`. Outlook `.msg` returns 422. |
| GET | `/phishing/history?limit=1..200` | `phishing:read` | The organization's analyses, without `details`. |
| GET | `/phishing/analyses/{id}` | `phishing:read` | One analysis with `details`. Another organization's analysis returns 404. |

The three analyze routes share a limit of 30 per 5 minutes. `details` is null for analyses made before Phase 4.7.

- **Authentication:** `spf`, `dkim` and `dmarc` are the results the receiving mail server wrote in the top `Authentication-Results` header (or `Received-SPF`). A sender can forge headers, so a reported pass never lowers the score. SPF cannot be re-evaluated after delivery. `dkim_check` is our own signature verification using the signer's DNS key: `pass`, `fail`, `none`, or `unknown` (key no longer published, DNS unavailable). A failure is only scored for uploaded files, because pasted text is often altered. `policy` is what the sender's domain publishes now.
- **Lookalike domains:** compared with the organization's **verified** assets and ten well-known brands. Uses a built-in list of country endings and hosting platforms, not the full Public Suffix List.
- **Links:** not requested unless `follow_links` is true. Then up to 5 links and 6 requests per link are followed; every hop must be a public address on port 80, 443, 8080 or 8443, and only the status, `Location` and certificate are read. Audited as `phishing.links_followed`.
- **Attachments:** size, SHA-256, real type from the first bytes, macro and archive flags, and names inside ZIP files. Never extracted, executed or stored.
- **Indicators:** matched against the organization's own indicator store. No outside reputation service is called.
- **Stored:** headers shown in the result, links, attachment metadata and findings. The message body and the file are not stored. Pasted text without a sender keeps its first 320 characters as the preview.

## Network (Phase 4.6a)

Checks run on your own **collectors**: enrolled endpoint agents (0.2.0 or newer) with collector mode turned on. The server never probes your network itself. Everything shown is a measured result; a monitor with no recent result is reported as `stale`, never as up.

**Admin routes** (scoped to the organization; another organization's collector, monitor or interface returns 404):

| Method | Path | Access | Notes |
|---|---|---|---|
| GET | `/network/overview` | `network:read` | Monitor counts by state, collectors enabled/online, watched interfaces down, plan limit, retention days, `server_side_scan`. |
| GET | `/network/collectors` | `network:read` | Every enrolled, non-revoked device with `collector_enabled`, status and monitor count. |
| PATCH | `/network/collectors/{device_id}` | `network:manage` | `{collector_enabled}`. 409 for a revoked device. Audited. The agent starts or stops at its next heartbeat. |
| GET | `/network/monitors` | `network:read` | Filters: `q`, `check_type=icmp\|tcp\|snmp`, `state=up\|degraded\|down\|stale\|pending\|paused\|no_collector`, `collector_id`. |
| POST | `/network/monitors` | `network:manage` | `{name?, check_type, target, port?, collector_id, interval_seconds?, timeout_ms?, failure_threshold? (1–10), latency_warn_ms?, snmp_profile?}`. Target: IP or hostname (multicast, unspecified and broadcast refused). **SNMP targets must be private IP addresses.** Interval min 30 s (ICMP/TCP) or 60 s (SNMP), max 3600 s. The collector must be in this organization and enabled (422). 402 at the plan's monitor limit. Audited. |
| GET / PATCH / DELETE | `/network/monitors/{id}` | read / `network:manage` | PATCH accepts the create fields plus `enabled`. Changing target, port or collector resets the state. DELETE removes the history. Audited. |
| GET | `/network/monitors/{id}/history?hours=1..168` | `network:read` | Up to 120 buckets of `{at, checks, failures, latency_ms, loss_pct}`, plus `uptime_pct`, `avg_latency_ms` and `checks`. |
| GET | `/network/monitors/{id}/interfaces` | `network:read` | SNMP interfaces: name, alias, admin/oper status, speed, in/out bps, errors per minute, `alert_on_down`. |
| PATCH | `/network/interfaces/{id}` | `network:manage` | `{alert_on_down}`. Audited. Watching an interface that is already down does not alert until it recovers and fails again. |
| GET | `/network/interfaces/{id}/samples?hours=1..168` | `network:read` | `{at, in_bps, out_bps}` points. |
| POST | `/network/scan` | `network:scan` | 20/h. With `collector_id`: queues a **discovery job** for that collector. It needs `confirm_authorized: true` (422 otherwise; recorded in the audit log), a private IPv4 range of /24 or smaller (403 otherwise; loopback, link-local and multicast refused), and at most 3 active jobs (429). Without `collector_id`: the legacy server-side sweep, still **503 unless `ALLOW_SERVER_SIDE_NETWORK_SCAN=true`**. |
| GET | `/network/scans?limit=1..200`, `/network/scans/{id}` | `network:read` | Discovery history and hosts. Status `pending` → `running` → `completed`/`failed`; a job that has not finished within 30 minutes is failed by the maintenance tick. |

**Agent routes** (device credential, 1 MB body limit, per-device rate limits):

| Method | Path | RL | Notes |
|---|---|---|---|
| POST | `/endpoints/agent/collector/config` | 30/min | Returns `{enabled, monitors: [{id, type, target, port, interval, timeout_ms, snmp_profile}], discovery: [{id, target_range, ports}]}` and marks returned discovery jobs `running`. `enabled: false` with empty lists when collector mode is off. |
| POST | `/endpoints/agent/collector/results` | 60/min | `{results: [{monitor_id, checked_at, ok, latency_ms?, loss_pct?, error?, snmp?}]}`, 1–500. 409 when collector mode is off. Results for monitors not assigned to this device are rejected (counted, not stored); timestamps in the future are clamped; results not newer than the last one are ignored. `snmp`: `{sys_name, sys_descr, sys_uptime_seconds, interfaces: [≤512]}`. |
| POST | `/endpoints/agent/collector/discovery` | 30/h | `{job_id, hosts: [{ip, hostname?, ports}], error?}`. Only for a running job of this device. Hosts outside the job's range, and ports outside the common-port list, are dropped. |

The heartbeat response now includes `collector: true|false`.

**SNMP credentials never reach the server.** The community string is stored on the collector (`snmp-profile set`, file mode 0600) and the server only knows the profile name. Only SNMP v2c GET/GETNEXT/GETBULK requests are sent: no SET.

**Detections** (type `system`, can be turned off under SIEM → Rules): `network_monitor_down` (high) raises one alert per outage, when a monitor reaches its failure threshold, and recovery re-arms it. `network_interface_down` (medium) fires when a watched interface that is administratively up goes from oper up to not up.

**Retention:** check results and interface samples are kept per plan (Free 7 days, Pro 30, Enterprise 90) and purged by the hourly tick (`purged_network_results`). Monitor limit: Free 20, Pro 500, Enterprise unlimited.

## Network: firewall syslog and flows (Phase 4.6b)

Firewalls send syslog, and routers/switches send NetFlow v5, v9 or IPFIX, to a **collector agent (0.3.0 or newer)**. The collector accepts packets only from registered sources and forwards them. Nothing is estimated: the traffic views show what exporters report, and sampled exporters are labelled, not scaled up.

**Admin routes** (organization-scoped; another organization's source returns 404):

| Method | Path | Access | Notes |
|---|---|---|---|
| GET | `/network/sources?kind=syslog\|flow` | `network:read` | `{id, kind, name, collector_id, collector_name, listen_port, address, syslog_format, outbound_alert_mb, enabled, last_received_at, received_total, dropped_total, sampling_interval, last_error, created_at}`. `outbound_alert_mb: null` means the large-outbound alert is off. |
| POST | `/network/sources` | `network:manage` | `{kind: syslog\|flow, collector_id, address, name?, syslog_format?: auto\|netfilter\|pfsense\|fortigate\|cisco_asa, outbound_alert_mb?}`. `address`: one IP or a network; it must be private (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7), not loopback or link-local, and no wider than /16 (IPv6 /48), else 422. The collector must belong to the organization and be enabled (422). Same sender twice on one collector → 409. Plan limit → 402. `outbound_alert_mb`: blank = 1000, 0 = off, otherwise 10–1,000,000 MB per internal host per 5 minutes (flow sources only). Audited. |
| PATCH | `/network/sources/{id}` | `network:manage` | Any create field except `kind`, plus `enabled`. Audited. |
| DELETE | `/network/sources/{id}` | `network:manage` | Stops acceptance and deletes the source's flow summaries and records. SIEM events already received are kept. Audited. |
| PATCH | `/network/collectors/{device_id}` | `network:manage` | Also accepts `{syslog_port?, flow_port?}`: 1024–65535 and different from each other (422). Defaults 5514 (syslog, UDP+TCP) and 2055 (flows, UDP). Audited (`network.collector_ports`). |
| GET | `/network/traffic?hours=1..168&source_id=` | `network:read` | `{hours, step_seconds, timeline: [{at, bytes_in, bytes_out, bytes_internal, bytes_external}] (bits/s averaged per step), totals, top_sources, top_destinations, top_ports, coverage_pct, sampling_intervals, buckets}`. `coverage_pct` = share of bytes covered by the stored top conversations. |
| GET | `/network/flows?hours=1..168&source_id=&ip=&port=&limit=1..500` | `network:read` | Stored conversations, largest first: `{bucket_start, source_id, src_ip, dst_ip, dst_port, protocol, direction: in\|out\|internal\|external, bytes, packets, flows}`. |

**Agent routes** (device credential, 1 MB body limit, per-device rate limits; 409 when collector mode is off):

| Method | Path | RL | Notes |
|---|---|---|---|
| POST | `/endpoints/agent/collector/config` | 30/min | Adds `syslog: {port, sources: [{id, address, format}]}` and `flow: {port, exporters: [{id, address}]}` (enabled sources only). The request may carry `listeners: {syslog, flow}` (error text ≤300 or null); a non-null value is shown on that collector's sources as `last_error` (`Collector listener: …`), null clears it. |
| POST | `/endpoints/agent/collector/syslog` | 120/min | `{messages: [{source_id, sender, line ≤8192}] (1–500), dropped: {source_id: count}}`. Lines go through the SIEM pipeline as format `firewall`, source `syslog:<name>`; the daily ingest cap and rules apply (429 at the cap; the source's `last_error` says why). Messages for unknown or disabled sources, other collectors' sources, or a `sender` outside the source's address are rejected (counted in `dropped_total`). Returns `{accepted, rejected, alerts_created}`. |
| POST | `/endpoints/agent/collector/flows` | 30/min | `{buckets: [{source_id, start, totals, records[≤100], external_ips[≤5000], scanners[≤50], outbound[≤50], sampling_interval?, dropped?}] (1–24)}`. `start` must be aligned to 5 minutes, at most 2 days old and not more than 5 minutes ahead. A repeated bucket is ignored (`duplicates`). Direction is computed on the server. External addresses are checked against the organization's indicators (no outside lookups). Returns `{accepted, duplicates, rejected, events, alerts_created}`. |

**Detections** (SIEM → Rules, each can be turned off): `port_scan` (external source, medium) and `internal_port_scan` (high) from firewall events; `flow_scan` (≥25 ports on one host, or ≥50 hosts on one port, in one 5-minute summary) and `large_outbound_transfer` (above the source's threshold) from flow summaries, created as SIEM events with source type `netflow`; `ioc_match` also fires on firewall lines and on flow peers that match an active indicator.

**Limits and retention:** syslog and flow sources: Free 2, Pro 50, Enterprise unlimited. Flow summaries and records follow the network retention (Free 7 days, Pro 30, Enterprise 90; hourly tick `purged_flow_records`). Firewall lines are SIEM events and follow SIEM retention.

## AI assistant

| Method | Path | Access | RL | Notes |
|---|---|---|---|---|
| POST | `/assistant/chat` | `ai:use` | 10/min per address, and `AI_DAILY_LIMIT` per organization and day | `{message ≤ 2000 chars}`. 503 if `AI_API_KEY` is unset, 403 if an owner turned AI off, 429 when the day's requests are used. Provider errors return a **generic message** (502) and the details are logged server-side. |
| GET | `/assistant/history` | auth | — | **Latest 200** messages, oldest first. |
| DELETE | `/assistant/history` | auth | — | 204. |

`GET /assistant/state` (`ai:use`) returns `{enabled, configured, used_today, daily_limit}`. `PATCH /organizations/current` accepts `ai_enabled` from owners.

Phase 5.3. How an answer is made:

1. The server picks the records: only the current organization, only modules the person's role may read, no demo data, at most about 6,000 characters. Records named in the question and those of the last answer come first.
2. IP, MAC and email addresses, member names, user names and device names are replaced by placeholders (`IP_1`). Passwords and keys that were typed are removed.
3. The provider must answer in a fixed format. Its answer is untrusted: sources that were not given to it are dropped.
4. The answer has `parts: [{text, sources: [{ref, page, id, title}]}]`. **A part without sources is general advice.** `parts` is `null` for questions and for answers from before 5.3.

The assistant only reads. If a role loses access to a source, the old answer is hidden from that person. The audit log gets `assistant.asked` with the number of records, never the question. A request that got no usable answer does not count. AI texts in phishing checks use the same switch, limit and placeholders for addresses.

## Incidents

Phase 4.9a. All data is limited to the caller's organization. Every change is added to the incident's timeline and the audit log.

Permissions: `incidents:read`, `incidents:create`, `incidents:comment` (roles that can manage, plus vulnerability manager), `incidents:manage` (owner, admin, SOC manager, security analyst, incident responder), `incidents:approve` (owner, admin, SOC manager).

| Method | Path | Permission | Notes |
|---|---|---|---|
| POST | `/incidents` | create, read | `{title, description, severity}`. Starts as `new`, due in 1/3/7/30 days for critical/high/medium/low. |
| GET | `/incidents` | read | Filters: `status_filter`, `active`, `severity`, `assigned=me\|nobody`, `overdue`, `awaiting_approval`, `q`, `limit` (1 to 200), `offset`. |
| GET | `/incidents/{id}` | read | Tasks, links, notes, timeline (newest 500 entries) and `next_statuses`. |
| PATCH | `/incidents/{id}` | manage | `status`, `severity`, `assigned_to`, `due_at`. The last two accept null. The automatic due date follows the severity until someone sets one. |
| POST | `/incidents/{id}/notes` | read, comment | Notes cannot be changed later. |
| POST | `/incidents/{id}/close` | manage | `{root_cause, summary, lessons_learned?}`. See the closing rules below. |
| POST | `/incidents/{id}/close/approve`, `/close/reject` | approve | Never the person who asked (403). Rejecting needs `{reason}`. |
| POST | `/incidents/{id}/tasks` | manage | `{title, details?, assigned_to?}`. At most 200 tasks. |
| PATCH | `/incidents/{id}/tasks/{task_id}` | manage | `status` (`open`, `done`, `skipped`), `assigned_to`. Skipping needs `skip_reason`. |
| POST | `/incidents/{id}/playbook` | manage | `{playbook}`: a built-in key or an own playbook's ID. Copies its steps as tasks, once per incident. |
| POST | `/incidents/{id}/links` | manage | `{kind, target_id}`; kinds: `alert`, `device`, `vulnerability`, `phishing`, `case`. Only records the caller may open (404). |
| DELETE | `/incidents/{id}/links/{kind}/{target_id}` | manage | A link set on a forensic case is changed there (409). |
| GET | `/incidents/{id}/report.pdf` | read, `reports:export` | |
| GET | `/incidents/assignees`, `/incidents/link-options?kind=&q=` | manage | Choices for the page. |
| GET | `/incidents/playbooks` | read | Built-in and own. |
| POST, PUT, DELETE | `/incidents/playbooks[/{id}]` | approve | Own playbooks only; at most 50 with 50 steps each. |

**Stages:** `new`, `open`, `investigating`, `contained`, `eradication`, `recovery`, `resolved`, `closed`. Active stages can be skipped or repeated. Only a resolved incident can be closed, and a closed one can only be reopened to `open`.

**Closing** needs a root cause, a summary and no open tasks. High and critical incidents also need lessons learned. An incident that is, or ever was, critical also needs the approval of a second person; if nobody else in the organization can approve, it closes directly and the timeline says so. Changing the status or adding work withdraws a waiting request. Closed incidents are read-only.

**Links** a reader may not open are only counted (`hidden_links`), never named.

### Response actions (Phase 4.9b)

Nothing runs until a person approves it. AI features cannot create or approve actions.

| Method | Path | Permission | Notes |
|---|---|---|---|
| POST | `/incidents/{id}/actions` | manage | `{kind, target_id?, target?, reason}`. Withdraws a waiting request to close. |
| POST | `/incidents/{id}/actions/{action_id}/approve` | approve, plus the one below | Runs the change at once, in the approver's name. |
| POST | `/incidents/{id}/actions/{action_id}/reject` | approve | `{reason}`. |
| POST | `/incidents/{id}/actions/{action_id}/withdraw` | manage | Only the person who asked. |
| POST | `/incidents/{id}/actions/{action_id}/finish` | manage | `{done, note}`: the result of an approved manual action. |
| GET | `/incidents/action-options?kind=&q=` | manage | Devices, keys or members to choose from. |

| `kind` | Target | Needed to ask and to see the target | Also needed to approve |
|---|---|---|---|
| `revoke_device` | `target_id`: device | `endpoints:read` | `endpoints:manage` |
| `revoke_key` | `target_id`: log source key | `siem:manage` | `siem:manage` |
| `suspend_member` | `target_id`: membership | `members:read` | `members:manage` |
| `add_indicator` | `target`: IP, domain, URL or hash | `intel:read` | `intel:manage` |
| `firewall_block`, `isolate_device`, `reset_password`, `other` | `target`: what to do | | |

The last row is **manual**: CyberGuard AI does not do it. After approval a person does it elsewhere and records the result.

Statuses: `pending`, `approved` (manual, still to be done), `done`, `rejected`, `cancelled`. If a change fails, nothing is changed, the request stays `pending` and the timeline records the failure. Pending and approved actions block closing the incident.

**Two-person rule:** the person who asked cannot approve (403). Only an owner can turn this off, with `PATCH /organizations/current {"two_person_actions": false}`; the audit log records it.

## Notifications

Phase 5.1. Everyone sees only their own notifications, in the current organization, and only kinds their role works with.

| Method | Path | Notes |
|---|---|---|
| GET | `/notifications?unread=&limit=&offset=` | `{unread, more, items}`. `page` and `target_id` say what to open. |
| GET | `/notifications/unread-count` | The website asks every minute while it is visible. |
| POST | `/notifications/read` | `{ids}`, or no ids for all. |
| GET, PUT | `/notifications/settings` | PUT `{email: {kind: true or false}}`: which kinds to get by email. All are on by default. |
| POST | `/notifications/test-email` | To the caller's own address. 3 per 10 minutes. |

| `kind` | Who is told |
|---|---|
| `siem_alert` | Roles with `siem:triage`. New alerts at or above the organization's level, or alerts that rise to it. |
| `incident_assigned` | The person an incident or task is assigned to. |
| `incident_overdue` | The assignee; without one, everyone with `incidents:approve`. Once per due date. |
| `approval_needed` | People who may approve the request, except the person who asked. Marked as read once it is decided. |
| `approval_result` | The person who asked. |
| `device_offline` | Roles with `endpoints:manage`. |
| `scan_failed` | The person who made the schedule; if they can no longer scan, owners and admins. |
| `channel_problem` | Owners and admins, when an alert channel stops working. |

- The lowest severity for SIEM alerts is `notify_min_severity` in `PATCH /organizations/current` (`org:manage`): `low`, `medium`, `high` (default) or `critical`.
- Repeats of the same unread thing within 24 hours are counted on one row. Demo data never notifies.
- **Email:** sent about 20 seconds after the event, so things that happen together arrive as one message. At most 10 an hour per person; the rest wait. Emails contain fixed texts and a link: no addresses, user names or incident titles. The organization's name is included.
- A failed email is tried 5 times over about 9 hours, then shown as `failed`. `email_status`: `none`, `pending`, `sent`, `failed`, `skipped` (already read, turned off or no longer allowed).
- Read notifications are deleted after 30 days, unread ones after 90.

## Alert channels (Slack, Microsoft Teams, webhooks)

Phase 5.2. Channels belong to the organization. All routes need `org:manage` (owners and admins); changes are in the audit log.

| Method | Path | Notes |
|---|---|---|
| GET | `/alert-channels` | `{items, kinds, max_channels}`. Shows only the host of the link, the last error and the latest 5 messages. |
| POST | `/alert-channels` | `{type: slack, teams or webhook, name, url, kinds}`. For webhooks the answer contains `secret`, only this once. At most 10 per organization. |
| PATCH | `/alert-channels/{id}` | `{name, url, kinds, enabled}`, each optional. |
| DELETE | `/alert-channels/{id}` | Also deletes its message history. |
| POST | `/alert-channels/{id}/secret` | A new signing secret; the old one stops working at once. |
| POST | `/alert-channels/{id}/test` | `{sent, detail}`. 10 per 10 minutes. |

- **Kinds:** `siem_alert` (from the organization's `notify_min_severity`), `incident_overdue`, `approval_needed`, `device_offline`, `scan_failed`. Assignments and decisions are for one person and stay out.
- **Content:** fixed texts and a link, like the emails: no addresses, user names or incident titles. Slack and Teams messages include the organization's name. The name of a detection rule is included.
- **Links:** Slack only on `hooks.slack.com` (or `hooks.slack-gov.com`), Teams only Workflows links on Microsoft's hosts, webhooks any public `https` address. Redirects are not followed.
- **Timing:** about 20 seconds after the event. Slack and Teams get one combined message, at most 20 an hour; webhooks get one request per event, at most 120 an hour. The rest wait.
- **Failures:** 5 attempts over about 9 hours, then `failed` and a notification to owners and admins. If the other side says the link is gone (410, or Slack's `no_service` and similar), the channel is turned off at once.
- Message history is deleted after 30 days.

**Webhook requests** follow [Standard Webhooks](https://www.standardwebhooks.com/):

```json
{"type": "cyberguard.siem_alert", "timestamp": "2026-12-25T07:09:55+00:00",
 "data": {"organization_id": "...", "severity": "high", "count": 1, "text": "High SIEM alert: Brute-force login attempts", "url": "https://..."}}
```

`webhook-signature` is `v1,` + base64(HMAC-SHA256(key, `{webhook-id}.{webhook-timestamp}.{body}`)), where the key is the base64 part of the secret after `whsec_`. Receivers should check it over the raw body, refuse old timestamps (more than 5 minutes) and ignore a `webhook-id` they already handled: a request may be repeated. Answer with any 2xx within 5 seconds.

## Reports

Phase 5.5. Reading needs `reports:read`, downloading `reports:export`, and every report also the permission of its module.

| Method | Path | Notes |
|---|---|---|
| GET | `/reports/kinds` | The reports this role may read. |
| GET | `/reports/preview/{kind}` | The report as JSON, with at most 10 rows per list. |
| GET | `/reports/export/{kind}/{pdf\|csv\|json}` | Download, 30 per 10 minutes. Up to 300 rows per list in a PDF, 10,000 in CSV and JSON. Writes `report.exported`. |
| GET | `/reports/pdf` | Executive summary of the last 30 days as PDF. |
| GET | `/reports/summary` | Short totals. A figure is `null` if the role may not read that module. |
| GET | `/reports/csv/{scans\|alerts\|threat-intel\|phishing\|network\|incidents}` | The newest 10,000 records, without a period. |

`kind`: `executive`, `vulnerabilities`, `incidents`, `alerts`, `websites`, `devices`, `threat-intel`, `phishing`, `network`.

| Parameter | Values |
|---|---|
| `period` | `7d`, `30d` (default), `90d`, `custom` |
| `first_day`, `last_day` | For `custom`: whole days in UTC, both included, at most 366 days |
| `severity` | This level and above (vulnerabilities, incidents, alerts) |
| `show` | `open` (default): the list has what is open now. `period`: what is new in the period |

- Screen, PDF, CSV and JSON come from the same code, and the figures from the same definitions as the dashboard.
- A list that was cut has `shown` smaller than `total`. `not_included` names modules the role cannot read.
- Figures with "now" describe the moment the report was created, also for a past period: the platform does not keep daily copies of old states.
- CSV holds the main list; for `executive` the figures. Text that a spreadsheet would run as a formula gets a leading `'`.

## Admin

| Method | Path | Access | Notes |
|---|---|---|---|
| GET | `/admin/users` | admin | Up to 500 users. |
| PATCH | `/admin/users/{id}` | admin | `{role?, is_active?}`. Self-demotion and self-deactivation are blocked. **Any change revokes the target's refresh tokens** (recorded in the audit log). |
| GET | `/admin/audit-logs` | admin | Latest 100. |
| GET | `/admin/settings` | admin | — |
| PATCH | `/admin/settings/{key}` | admin | Audited. |
| GET | `/admin/organizations` | admin | All organizations with plan and active member count (Phase 3.3b). |
| PUT | `/admin/organizations/{id}/plan` | admin | `{plan: free\|pro\|enterprise}`. No payment integration; audit-logged in both the platform and the organization log. |

## Assets (Phase 3.4)
All scoped to the current organization (`X-Organization-Id`); other organizations' assets → 404. Read: `assets:read` (every role). Write: `assets:manage` (owner, admin, soc_manager, security_analyst, vulnerability_manager).

| Method | Path | Perm | Notes |
|---|---|---|---|
| GET | `/assets?asset_type=&verification=&status=&q=&limit=` | read | List with filters and search. `risk_score` is `null` until a scan completes. |
| POST | `/assets` | manage | `{asset_type, identifier, name?, environment?, criticality 1–5, tags?, description?, department_id?, owner_user_id?}`. Identifier is normalized (IDNA, canonical IP/CIDR, URL for web apps/APIs). Duplicate → 409. |
| POST | `/assets/import?dry_run=true\|false` | manage | CSV upload, ≤ 256 KB, ≤ 500 rows; columns `asset_type, identifier` required. Returns `{created, errors:[{row, error}]}`. 20/hour. |
| GET / PATCH / DELETE | `/assets/{id}` | read / manage / manage | Changing `identifier` or `asset_type` resets verification. Delete keeps past scans (`asset_id` set to null). |
| GET | `/assets/{id}/history` | read | Asset change history. |
| GET | `/assets/{id}/verification` | read | Asset plus the pending challenge with instructions. |
| POST | `/assets/{id}/verification` | manage | `{method: dns_txt\|http_file}`. Creates a 7-day challenge; supersedes older ones. DNS only for host types; IPs use HTTP file. |
| POST | `/assets/{id}/verification/check` | manage | Checks the DNS TXT record / `.well-known` file (redirects never followed). Returns `{verified, asset, challenge}`. 30 per 10 min; max 20 checks per challenge (then 429). |
| DELETE | `/assets/{id}/verification` | manage | Revoke verification (blocks scanning). |

## Organizations (Phase 3)

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/organizations` | auth | The caller's active memberships, each with role and permissions |
| POST | `/organizations` | auth, RL 10/h | Create an organization; the caller becomes owner (max 10 owned) |
| POST | `/organizations/invitations/accept` | auth, RL 20/15 min | `{token}`. The caller must be verified and the email must match the invitation. Single use, 7-day expiry |
| GET | `/organizations/current` | member | Resolved org, role, permissions, `via_platform_admin` |
| PATCH | `/organizations/current` | `org:manage` | name, industry, company_size, country, website, onboarding_completed |
| POST | `/organizations/current/leave` | member | The last owner cannot leave |
| GET | `/organizations/current/members` | `members:read` | |
| PATCH | `/organizations/current/members/{id}` | `members:manage` | role / status / department_id / clear_department. Only owners grant or modify the owner role, and at least one active owner is always kept |
| DELETE | `/organizations/current/members/{id}` | `members:manage` | |
| GET/POST | `/organizations/current/departments` | `members:read` / `members:manage` | Names unique per org (case-insensitive) |
| PATCH/DELETE | `/organizations/current/departments/{id}` | `members:manage` | Deleting a department un-assigns its members |
| GET | `/organizations/current/invitations` | `members:manage` | Never returns tokens |
| POST | `/organizations/current/invitations` | `members:manage`, RL 30/h | `{email, role}`. The response includes `invite_url` **once** plus `email_sent`. The token is stored as SHA-256 |
| DELETE | `/organizations/current/invitations/{id}` | `members:manage` | Revoke a pending invitation |
| GET | `/organizations/current/audit-logs` | `audit:read` | Tenant audit trail. `/admin/audit-logs` now shows platform-level events only |
| GET | `/organizations/current/onboarding` | `org:read` | Setup progress derived from real data: `steps.{profile, department, asset, verified_asset, scan, team_invited}`, `completed`, `can_manage`. Finish/reopen with `PATCH /organizations/current {onboarding_completed}` (`org:manage`). |
| GET | `/organizations/current/usage` | `org:read` | `plan`, `limits` (`null` = no plan limit), real `usage` (scans this UTC month, assets, seats = active members + pending invitations, teams). |
| GET / POST | `/organizations/current/teams` | `members:read` / `members:manage` | `{name, description?, department_id?}`. Name unique per org (409). |
| PATCH / DELETE | `/organizations/current/teams/{id}` | `members:manage` | `clear_department` to unlink. Other orgs' teams → 404. |
| POST | `/organizations/current/teams/{id}/members` | `members:manage` | `{member_id}` (an organization member id). Another org's member → 404. |
| DELETE | `/organizations/current/teams/{id}/members/{member_id}` | `members:manage` | |

**Plan limits (Phase 3.3b).** Exceeding a limit returns **402** with a message naming the plan and limit. Enforced on: website scans (`POST /scanner/scans`), asset create/CSV import (valid rows only), invitations (a re-invite of a pending address needs no extra seat), invitation accept and member reactivation, team create. `PATCH /organizations/current` validates `company_size` (`1-10 … 5000+`) and `website` (http/https, no credentials); `plan` cannot be changed there.

| Plan | Scans / month | Assets | Seats | Teams |
|---|---|---|---|---|
| Free (default) | 30 | 25 | 5 | 3 |
| Pro | 500 | 500 | 25 | 25 |
| Enterprise | no limit | no limit (hard cap 5000) | no limit | no limit |

`POST /auth/register` accepts an optional `organization_name`. Every new account owns a new organization.

## Cross-cutting behaviour (Phase 2)

- **Security headers** on every response: `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, COOP/CORP, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` (except docs routes), `Cache-Control: no-store` on `/api/*`, and HSTS over HTTPS.
- `X-Request-ID` is echoed back, or generated if missing.
- **Body size:** JSON requests over 1 MB are rejected with 413. Forensics uploads may be up to 26 MB at the transport level and 25 MB at the application level.
- **CORS:** explicit allow-list only (`CORS_ORIGINS`, `FRONTEND_URL`, the production Vercel origin; localhost only outside production). The wildcard `cyberguard-ai-*.vercel.app` regex was removed; use `CORS_ORIGIN_REGEX` if previews are needed.
- **429** responses include `Retry-After`.

### Two-factor sign-in

| Method | Path | Body | Result |
|---|---|---|---|
| POST | `/api/v1/auth/login` | email, password | With two-factor on: `{two_factor_required, ticket}` and no session. The ticket is valid for 5 minutes. |
| POST | `/api/v1/auth/login/two-factor` | `ticket`, `code` (app or backup code) | The normal session |
| GET | `/api/v1/auth/two-factor` | – | `enabled`, `enabled_at`, `backup_codes_left` |
| POST | `/api/v1/auth/two-factor/setup` | `password` | `secret`, `uri`, `qr` (rows of 0 and 1); not active yet |
| POST | `/api/v1/auth/two-factor/enable` | `code` | `backup_codes`, shown once; other devices are signed out |
| POST | `/api/v1/auth/two-factor/backup-codes` | `password`, `code` | New `backup_codes`; the old ones stop working |
| POST | `/api/v1/auth/two-factor/disable` | `password`, `code` | 204 |
| POST | `/api/v1/admin/users/{id}/two-factor/reset` | – | 204; platform admin only, not for yourself |

Five wrong codes in 15 minutes block further tries for that account (429). Each code works once.

### Deleting your own account

| Method | Path | Body | Result |
|---|---|---|---|
| GET | `/api/v1/auth/account/deletion` | – | `organizations_deleted`, `organizations_left`, `organizations_blocking`, `forensic_cases_deleted`, `last_platform_admin`, `two_factor` |
| POST | `/api/v1/auth/account/delete` | `password`, `code` (with two-factor on), `organizations_deleted` (ids from the first call) | 204; ends every session |

409 when the person is the only active owner of an organization with other members, is the only platform administrator, or when the list of organizations changed since the first call. Everything happens in one transaction.
