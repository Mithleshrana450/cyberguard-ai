# Deploying Phase 2 (security hardening)

The topology is unchanged: Vercel (frontend), Render (API), Neon (PostgreSQL), Redis. Phase 2 adds required configuration, a migration and stricter behaviour. Follow this checklist **in order**.

## 1. Render environment variables (API service)

| Variable | Required value | Why |
|---|---|---|
| `ENVIRONMENT` | `production` | Enables the boot-time configuration guard, disables API docs and localhost CORS. |
| `SECRET_KEY` (or `JWT_SECRET`) | random, ≥ 32 chars (`openssl rand -hex 32`) | **The app refuses to start otherwise.** Changing it logs everyone out. |
| `DEBUG` | `false` | The app refuses to start if true in production. |
| `TRUST_PROXY_HEADERS` | `true` | Render sits behind Cloudflare. Without this, every user shares one IP for brute-force detection and rate limits. |
| `TRUST_VERCEL_FORWARDED_FOR` | `true` | **Phase 2b.** The browser now reaches the API through the Vercel `/api` rewrite, so Render sees Vercel's IP. This reads the real client IP from `X-Vercel-Forwarded-For` (a forged header is still capped per network, 10× the limit). |
| `REFRESH_COOKIE_SAMESITE` | leave unset (`lax`) | Only set `none` if the browser must call the API cross-site (not recommended: Safari blocks third-party cookies). |
| `CORS_ORIGINS` | `https://cyberguard-ai-steel.vercel.app` (plus any other real frontend origins) | The previous wildcard regex for `cyberguard-ai-*.vercel.app` is gone. |
| `CORS_ORIGIN_REGEX` | empty, or a regex anchored to **your** Vercel team scope | Only if preview deployments must call the API. |
| `DATABASE_URL` | Neon URL **with `?sslmode=require`** | Encryption in transit. |
| `REDIS_URL` | a real Redis URL | Rate limits and OTP throttles degrade to per-instance memory if Redis is unreachable. `/api/v1/ready` asks Redis on every call and reports `ok`, `degraded_in_memory_fallback` (cannot connect) or `in_memory` (`REDIS_URL` empty or `memory://`). The client reconnects by itself. |
| `ALLOW_SERVER_SIDE_NETWORK_SCAN` | leave unset (`false`) | Network sweeps from Render would probe Render's network, not yours. |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `15` (default) | Shorter window for stolen access tokens. |
| `CRON_SECRET` | random, ≥ 24 chars | **Phase 4.1.** Enables `POST /api/v1/internal/cron/tick` (scheduled scans, CISA KEV sync, job cleanup). Unset = endpoint disabled (404). |

Health checks: Render's health check path can stay `/api/v1/health` (liveness). Use `/api/v1/ready` for monitoring and alerting.

## 2. Database migration

The Docker `CMD` runs `alembic upgrade head` before starting uvicorn, so the new revision `h2a7c1e9d4b3` applies automatically. It adds `users.verification_attempts`, `users.reset_attempts`, `refresh_tokens.family_id` and `refresh_tokens.revoked_at`. It also adds `reset_code`/`reset_expires_at`, which were previously never created by a migration.

**If your production database was originally built by the app's old `create_all()` startup code** (and so has no `alembic_version` table), `alembic upgrade head` fails with "table already exists". Fix this once, before deploying:

```bash
# from backend/, with DATABASE_URL pointing at production
alembic current            # prints nothing => not stamped
alembic stamp g1b2c3d4e5f6 # mark the pre-Phase-2 schema as current
alembic upgrade head       # applies h2a7c1e9d4b3 (idempotent column adds)
```

**Phase 3 migration `i3b8d2f0a5c6` (multi-tenancy):**
- Creates `organizations`, `organization_members`, `departments` and `invitations`.
- Gives **every existing user a personal organization** (they become its owner), named "<Full name>'s Organization". Users can rename it under Team & Organization.
- Assigns each existing record to its creator's organization, then makes `organization_id` NOT NULL. Existing SIEM alerts and audit log rows become platform-level (visible to platform admins only).
- Nothing that was private becomes shared. To merge colleagues into one organization after deploy, the owner invites them from Team & Organization. Their old personal data stays in their personal organization.
- Take a Neon snapshot first. Downgrade drops the tenancy tables and columns, so organization data created after the upgrade is lost on rollback.

**Phase 2b (httpOnly session cookie, no migration):**
- `frontend/vercel.json` now rewrites `/api/*` to `https://cyberguard-ai-mtey.onrender.com/api/*`, and the production frontend always calls the API on its own origin. **If the Render URL changes, update this rewrite.** `VITE_API_URL` in Vercel is no longer used in production and can be left or removed.
- On Render, set `TRUST_VERCEL_FORWARDED_FOR=true` (see the table above) **before or with** this deploy.
- **Everyone is signed out once**, because old tokens in localStorage are discarded. Users sign in again.
- Local development: `npm run dev` proxies `/api` to the backend. It uses `VITE_PROXY_TARGET`, or else your existing `VITE_API_URL`, or else `http://127.0.0.1:8000`. Open the app at `http://localhost:5173`.

**Stage 1 migration `c7e2a4f9d1b6` (database barrier between organizations):**
- Creates the role `cyberguard_tenant` (it cannot sign in) and row rules for it. No data changes, and no new login, password or environment variable. Take a Neon snapshot first.
- The user in `DATABASE_URL` must own the tables and be allowed to create roles. Neon's default owner is. If it is not, the migration fails, the deployment stops, and the previous version keeps running.
- The migration gives up after waiting 15 seconds for a busy table. Then deploy again.
- **If pages fail after the deployment:** set `DATABASE_TENANT_BARRIER=false` on Render, which switches the barrier off without a new version. Set it back to `true` once the problem is fixed. The app logs a critical message at the start while it is off.

**Phase 5.3 migration `z2a7c4e1f8b6` (AI assistant with sources):**
- Adds `organizations.ai_enabled` (on), `chat_messages.parts` and the table `ai_usage`. Take a Neon snapshot first. Downgrading deletes the stored sources and the counters.
- Optional: `AI_DAILY_LIMIT` (default 20), AI requests per organization and day. Groq's free plan allowed 100 requests a day and 8,000 tokens a minute for the whole platform in December 2026; check the Limits page of the Groq account.
- By default Groq may keep requests for up to 30 days to find misuse. This can be turned off in the Groq console under Data Controls.

**Phase 5.2 migration `y1f6b3d9e7a5` (Slack, Teams and webhooks):**
- Creates `alert_channels` and `alert_deliveries`; nothing existing changes. Take a Neon snapshot first. Downgrading deletes the channels and their history.
- No new environment variables or dependencies. Nothing is sent until an owner or admin adds a channel under **Settings**.
- Links and signing secrets are encrypted with a key derived from `SECRET_KEY`. If `SECRET_KEY` changes, channels turn themselves off and must be added again.
- Retries and messages over the hourly limit depend on the maintenance tick, as in 5.1.

**Phase 5.1 migration `v7c3e9a6b4d2` (notifications):**
- Creates `notifications` and `notification_settings`; adds `organizations.notify_min_severity` ("high") and `incidents.overdue_notified_for`. Take a Neon snapshot first.
- No new environment variables. Emails use the existing sender (`BREVO_API_KEY`, `RESEND_API_KEY` or `SMTP_*`, with `SMTP_SENDER`). The link in them uses `FRONTEND_URL`, which must be the public website address.
- Emails are on for everyone from the start. The first maintenance tick tells people about incidents that are already overdue, as one notification each.
- Overdue incidents, offline devices, retries and emails over the hourly limit depend on the maintenance tick (`/internal/cron/tick`). Run it every 10 to 15 minutes; GitHub's schedule can be hours late.
- Check it with **Settings > Notifications > Send me a test email**.

**Phase 4.9b migration `u6b2d8f5a3c1` (response actions):**
- Creates `incident_actions` and adds `organizations.two_person_actions`, on for every organization. Existing rows are otherwise unchanged. Take a Neon snapshot first.
- Downgrading deletes the record of response actions. Changes they made, such as revoked devices, stay.
- No new environment variables, dependencies or permissions.

**Phase 4.9a migration `t5a1c7e4f9b2` (incident response):**
- `incidents.status` changes from a PostgreSQL enum to text with a check. Existing incidents keep their status and notes, have no due date, and their timeline starts with the first change after the update.
- Adds six columns to `incidents` and creates `incident_tasks`, `incident_events`, `incident_links` and `incident_playbooks`.
- Between the migration and the switch to the new version, usually under a minute, the old version cannot read incidents. Going back to the old version also needs the downgrade.
- Downgrading maps `new` to `open` and the three other new stages to `investigating`, and deletes tasks, timelines, links and playbooks. Take a Neon snapshot first.
- New permissions `incidents:comment` and `incidents:approve`. **Viewers and auditors can no longer add notes.** No new environment variables or dependencies.

**Phase 4.8a migration `s4f9b3d1e6a8` (forensic cases):**
- Adds five `forensic_*` tables, one trigger function and triggers. Existing tables and rows are not changed.
- `forensic_custody_log` and `forensic_notes` refuse UPDATE, DELETE and TRUNCATE. A database restore is not affected.
- Downgrading deletes every case and custody log. Export the case reports first.

**Phase 4.7 migration `r3e8a2c9d4f7` (phishing details):**
- Adds one nullable column, `phishing_analyses.details_json`. Existing analyses are unchanged. Rolling back drops the stored details.
- No new environment variables. New Python dependency: `dkimpy`.
- The API now makes DNS lookups for sender domains, and requests links only when a user turns on "Follow redirects".

**Phase 4.6b migration `q2d7f1b8c3e6` (firewall syslog and NetFlow/IPFIX through collectors):**
- Adds `endpoint_devices.collector_syslog_port` (default 5514) and `collector_flow_port` (default 2055), and nullable `siem_events.dst_port` and `siem_events.protocol`. Creates `network_telemetry_sources`, `network_flow_buckets` and `network_flow_records`. Existing rows are unchanged. Tested upgrade → downgrade → upgrade on PostgreSQL 16 and SQLite. Downgrade drops the new tables (registered sources and flow history are lost) and the new columns; firewall lines already stored stay as SIEM events. Take a Neon snapshot first.
- **No new environment variables, and nothing to open on Render.** Firewalls and routers send to a collector agent inside the customer's network; the collector forwards over its existing outbound HTTPS connection.
- **Agents must be updated to 0.3.0** to receive syslog and flows. 0.2.0 collectors keep running monitors and discovery and simply ignore the new configuration (the Sources page flags them).
- On each collector machine, allow the listener ports **only from the registered senders**: syslog UDP and TCP 5514, flows UDP 2055 (changeable per collector under Network Monitoring → Collectors; 1024–65535 because the agent does not run as root). The Sources page shows ready-made `ufw` and `New-NetFirewallRule` commands. The collector also drops packets from unregistered senders before parsing them, but syslog has no authentication of its own, so the host firewall is the main protection.
- Plan limits: syslog and flow sources Free 2, Pro 50, Enterprise unlimited. Firewall lines count toward the SIEM daily ingest cap (Free 10,000 events/day); above it the server answers 429 and the source shows why. Flow summaries do not count toward that cap.
- Retention: flow summaries and records follow the network retention (Free 7 days, Pro 30, Enterprise 90). The hourly tick reports `purged_flow_records`. Firewall lines follow SIEM retention.
- Storage estimate: per flow exporter, 288 five-minute summaries a day, each with up to 100 stored conversations (about 120 bytes per row): at most about 3.5 MB a day, about 25 MB for Free's 7 days. Firewall lines are SIEM events (raw line ≤8 KB, typically 200–400 bytes).

**Phase 4.6a migration `p1c6e9a7b2d5` (network monitoring through collectors):**
- Adds `endpoint_devices.collector_enabled` (default false), adds `collector_id`, `started_at` and `completed_at` to `network_scans`, and the values `pending` and `running` to the PostgreSQL enum `networkscanstatus`. Creates `network_monitors`, `network_monitor_results`, `network_interfaces` and `network_interface_samples`. Existing scans are unchanged. Tested upgrade → downgrade → upgrade on PostgreSQL 16 (with an existing scan) and on SQLite. Downgrade drops the new tables and marks pending or running discovery jobs as failed (enum values stay; that is harmless). Take a Neon snapshot first.
- **No new environment variables.** `ALLOW_SERVER_SIDE_NETWORK_SCAN` stays unset on Render: discovery now runs on collectors inside the customer's network.
- **Agents must be updated to 0.2.0** to act as collectors. Older agents keep working for endpoint monitoring. Collector mode is off by default; turn it on per device under Network Monitoring → Collectors.
- Ping on Linux: the agent calls the system `ping`, and the systemd unit grants it no capabilities, so ping uses unprivileged ICMP sockets. Those need the service's group inside `net.ipv4.ping_group_range`. systemd 243+ (Ubuntu 20.04+, Debian 11+, RHEL 9) allows all groups by default. Tested with no capabilities and no-new-privileges: it works with the default range, and with the range disabled the monitor reports "ping is not permitted for the agent's account on this collector". In that case use TCP monitors, or run `sysctl -w net.ipv4.ping_group_range="0 2147483647"` (persist it in `/etc/sysctl.d/`).
- New permission `network:manage` (SOC manager; owners and admins have every permission) for monitors, collectors and interface alerting. Viewing still needs `network:read`; discovery needs `network:scan`.
- Plan limits: monitors Free 20, Pro 500, Enterprise unlimited. Result retention: Free 7 days, Pro 30, Enterprise 90. The hourly tick reports `stale_discovery` and `purged_network_results`.
- Storage estimate: one result row is about 100 bytes. 20 monitors at 60 s for 7 days is about 200,000 rows (~20 MB), which fits Neon's free tier. Shorter intervals and longer retention grow this linearly.

**Phase 4.5 migration `o9b5d8f6a1c4` (endpoint monitoring):**
- Creates `endpoint_enrollment_tokens`, `endpoint_devices` and `endpoint_software`, and adds a nullable `siem_events.device_id` (FK, `SET NULL`). Existing events are unchanged. Tested upgrade → downgrade → upgrade on PostgreSQL 16 (with an existing SIEM event) and on SQLite. Downgrade drops the new tables: enrolled devices would have to enrol again.
- **No new required environment variables.** `AGENT_DOWNLOAD_URL` is optional; it is the link shown next to new tokens and defaults to the repository's `agent/` folder.
- Agents connect to the **backend URL** shown in the install command, which is the frontend origin because Vercel rewrites `/api/*` to Render. They need HTTPS; plain HTTP is accepted only for `localhost`.
- The offline check runs in the existing hourly cron tick, so an "Endpoint stopped reporting" alert can arrive up to about an hour after the device's offline threshold.
- New permissions: `endpoints:read` (SOC manager, security analyst, auditor, incident responder) and `endpoints:manage` (SOC manager; owners and admins have every permission). Device limit: Free 10, Pro 250, Enterprise unlimited. Re-enrolling the same machine does not count again.

**Phase 4.4 migration `n8a4c7e5f0b3` (threat-intelligence providers and indicator store):**
- Adds `score`, `confidence` and `providers` to `threat_lookups` and creates `iocs`. Backfill: the latest lookup of each indicator in each organization that was rated malicious becomes an indicator (source "lookup"). Tested upgrade → downgrade → upgrade, with backfill, on PostgreSQL 16 and SQLite. Take a Neon snapshot first; downgrade drops `iocs` (analyst-added indicators are lost).
- **New optional environment variables on Render** (server only, never in Vercel). Each adds a provider; leave unset to skip it. The page shows which are configured, and an unconfigured provider is reported as such, never guessed:
  - `ABUSEIPDB_API_KEY`: free key at https://www.abuseipdb.com/account/api (IP reputation, 1,000 checks/day).
  - `OTX_API_KEY`: free key at https://otx.alienvault.com (Settings → API key).
  - `URLHAUS_AUTH_KEY`: free Auth-Key at https://auth.abuse.ch (URLhaus requires it).
  - `VIRUSTOTAL_API_KEY` is unchanged (free tier: 4 requests/min, 500/day).
- New permission `intel:manage` (SOC manager, security analyst, incident responder) to add, import, edit and delete indicators. Plan limit on stored indicators: Free 1,000, Pro 50,000, Enterprise unlimited.

**Phase 4.3 migration `m7f3b6d4e9a2` (SIEM log pipeline):**
- Creates `siem_ingest_keys`, `siem_events`, `siem_alerts` and `siem_rule_settings`. Existing tables and the CyberGuard sign-in monitoring (`login_events`, `security_alerts`) are unchanged. Tested upgrade → downgrade → upgrade on PostgreSQL 16 and SQLite. Downgrade drops the new tables (ingested logs and detections are lost).
- No new environment variables. Retention runs in the existing hourly cron tick (`purged_siem_events` in its output): Free 7 days, Pro 30, Enterprise 90. Daily ingest caps: Free 10,000 events, Pro 500,000, Enterprise 5,000,000; ingest keys: Free 3, Pro 25.
- `POST /siem/demo` is refused when `ENVIRONMENT=production`, so the live site never shows generated events. Keep `ENVIRONMENT=production` on Render.
- New permissions: `siem:triage` (SOC manager, security analyst, incident responder) and `siem:manage` (SOC manager; owners and admins have every permission).
- Storage: each event keeps its original record (≤8 KB). Neon's free tier is 0.5 GB, so watch storage if you ingest heavily.

**Phase 4.1/4.2 migration `l6e2a5c3d8f1` (jobs, schedules, vulnerabilities, KEV):**
- Creates `jobs`, `scan_schedules`, `vulnerabilities`, `vulnerability_events` and `kev_entries`. Adds `scans.technologies`, `scans.checks_run`, `scan_findings.check_id` and `scan_findings.cwe`, and the values `dns` and `fingerprint` to the PostgreSQL enum `findingcategory` (enum values are not removed on downgrade; that is harmless). Existing data is not changed. Tested upgrade → downgrade → upgrade on PostgreSQL 16 and SQLite.
- Take a Neon snapshot first. Downgrade drops the new tables (vulnerability history is lost on rollback).
- **Scheduled scans, the daily CISA KEV sync, reminders and clean-up run by themselves while the API is awake:** about a minute after it starts, then every `SCHEDULER_INTERVAL_MINUTES` (default 15, 0 switches it off). A free Render instance sleeps after 15 minutes without requests and then runs nothing, so set up the cron tick too, which wakes it. On an always-on plan the tick is only a backup. Both may run at the same time: a database lock lets only one of them work. Keep the interval at 15 minutes or more on Neon's free plan, whose database sleeps after 5 idle minutes and has a monthly limit of compute hours.
- **To set up the cron tick:**
  1. On Render, set `CRON_SECRET` to a random value of at least 24 characters (`openssl rand -hex 32`).
  2. On GitHub → repository → Settings → Secrets and variables → Actions, add `CYBERGUARD_CRON_URL` = `https://cyberguard-ai-mtey.onrender.com/api/v1/internal/cron/tick` and `CYBERGUARD_CRON_SECRET` = the same value.
  3. The workflow `.github/workflows/cron-tick.yml` then calls it hourly (Actions → "Scheduled maintenance" → Run workflow to test it now). Without these secrets everything else works, but schedules run only while somebody uses the app.
  - The workflow retries temporary errors (no answer, 408, 429, 5xx) every 30 seconds for about 10 minutes, because a sleeping Render free instance can refuse requests while it wakes. A wrong secret or a missing `CRON_SECRET` on Render fails at once.
  - **GitHub does not guarantee the schedule:** hourly runs are often delayed or skipped. If scheduled scans and offline alerts must run on time, have an external scheduler (e.g. cron-job.org) send `POST` to the same URL with the header `X-Cron-Secret: <CRON_SECRET>`; extra calls are safe. The secret is then stored with that service, so use a value you can rotate.
  - Each tick wakes the free Render instance for about 15 minutes, roughly 360 instance hours per month. That fits Render's 750 free hours for one service.
- Background jobs run in the web service (`JOB_WORKERS=2` threads). If Render restarts mid-scan, the job is marked failed ("Interrupted") at startup; run it again.

**Phase 3.3b migration `k5d1f4b2c9e7` (teams, plans):**
- Creates `teams` and `team_members`. Sets any unknown `organizations.plan` value to `free`.
- **Behaviour change:** every organization is on the **Free** plan (30 scans/month, 25 assets, 5 seats, 3 teams) until a platform admin changes it under Platform Administration → Organizations & plans. Limits only block *new* actions; nothing existing is deleted. Raise your own organization's plan right after deploying if you need more.
- Organizations whose setup is not finished see the setup guide on Overview (owners/admins only). "Hide for now" lasts for the browser session; "Finish setup" stores it on the organization.
- Downgrade drops `teams` and `team_members`.

**Phase 3.4 migration `j4c9e3a1b7d8` (Asset Intelligence):**
- Creates `assets`, `asset_verifications` and `asset_history`, and adds a nullable `scans.asset_id` (FK, `ON DELETE SET NULL`). Existing scans keep `asset_id = NULL` and remain visible.
- Adds the `dnspython` requirement (DNS TXT ownership checks). Render installs it from `requirements.txt`.
- **Behaviour change:** after deploy, a scan only runs against a verified asset. Users must add their domain under **Assets** and verify it (DNS TXT record `_cyberguard-verification.<host>` or file `/.well-known/cyberguard-verification.txt`) before scanning. Tell existing users before deploying.
- The backend must be able to make outbound DNS queries (Render can). Downgrade drops the asset tables and `scans.asset_id`.

Since Phase 2, `create_all()` runs **only** for SQLite local development. PostgreSQL schema changes happen exclusively through Alembic.

**Side effect:** users who registered but never verified must click "resend code". Their old plaintext codes are cleared because codes are now stored hashed.

## 3. Frontend (Vercel)

- `vercel.json` now sends a Content-Security-Policy. Its `connect-src` allows `'self'` and `https://cyberguard-ai-mtey.onrender.com`. **If the API URL changes, update `connect-src`**, or every API call will be blocked by the browser.
- The inline theme script moved to `public/theme-init.js`, so the CSP can forbid inline scripts.
- Deploy the frontend **together with or before** the backend. The new client keeps the rotated refresh token and serialises concurrent refreshes. An old client against the new backend works, but can log users out when two requests refresh at once.

## 4. Verify after deploy

```bash
curl -s https://<api>/api/v1/ready                     # {"status":"ready",...}
curl -sI https://<api>/api/docs | head -1              # 404 in production
curl -sI https://<api>/api/v1/health | grep -i x-frame # X-Frame-Options: DENY
curl -sI https://cyberguard-ai-steel.vercel.app | grep -i content-security
```

Then in the browser: sign in, open each module, and check the console for CSP violations.

## 5. Rollback

- **Frontend:** use "Promote previous deployment" in Vercel.
- **Backend:** redeploy the previous commit in Render. If the newer version added a migration, undo that migration first: the container runs `alembic upgrade head` when it starts, and stops when the database is at a revision the older code does not know. If you must downgrade: `alembic downgrade g1b2c3d4e5f6` (it keeps the reset columns the old code needs).

## 6. Backups

Neon provides point-in-time restore on paid plans (check the retention for your plan). Before applying any migration in production, take a branch or snapshot in the Neon console, or run `pg_dump "$DATABASE_URL" -Fc -f pre-migration.dump`. Restore with `pg_restore --clean --if-exists -d "$DATABASE_URL" pre-migration.dump`.

## Privacy policy and terms

The pages are at `/privacy` and `/terms` and can be read without signing in. In Vercel, set `VITE_LEGAL_OPERATOR` (your name or company), `VITE_LEGAL_EMAIL` (contact address for privacy requests) and `VITE_LEGAL_COUNTRY` (whose law applies), then redeploy. They are public. Without them, the defaults in `LegalPage.jsx` are shown.

The texts describe what the code does. Update `frontend/src/components/legal/LegalPage.jsx` when a feature stores new data, a retention time changes or a new outside service is added, and have a lawyer check them before you take customers.

## Two-factor sign-in

Migration `w8d4f1b7c5e3` adds two tables; take a Neon snapshot first. No new variables. Turning it on is up to each person, under Settings.

- **Do not change `SECRET_KEY` without need.** The authenticator secrets are encrypted with a key derived from it. After a change, people who use two-factor sign-in need a backup code, or an administrator must reset it for them.
- **Lost phone and no backup codes:** a platform admin can use Platform Admin → Users → "Reset two-factor". Make sure the request really comes from that person. The reset is in the audit log and the person gets an email.
- **The only admin is locked out:** in the Neon SQL editor, run `DELETE FROM two_factor WHERE user_id = (SELECT id FROM users WHERE email = '...');`.
- **Rollback of the backend:** the container runs `alembic upgrade head` when it starts, and older code does not know this migration, so it would not start. First run this in the Neon SQL editor, then redeploy the previous commit in Render. It turns two-factor sign-in off for everyone; they set it up again later.

  ```sql
  BEGIN;
  DROP TABLE two_factor_backup_codes;
  DROP TABLE two_factor;
  UPDATE alembic_version SET version_num = 'v7c3e9a6b4d2';
  COMMIT;
  ```

## Account deletion

Migration `x9e5a2c8d6f4` adds `users.deleted_at` and changes the database function that protects the custody log and case notes; take a Neon snapshot first. No new variables.

- **It cannot be undone in the app.** The only way back is a Neon snapshot or restore, for the whole database. Old snapshots still contain deleted people: delete snapshots you no longer need.
- **The custody log stays append-only.** The only exception is deleting a whole organization, named inside that transaction. The number of forensic cases deleted is written to the platform audit log.
- **New tables:** a table with `organization_id`, or with a foreign key to such a table, is included automatically. A new table with personal data must be added to `backend/app/services/account_deletion.py`.
- **Rollback of the backend:** run this in the Neon SQL editor, then redeploy the previous commit. Deleted accounts stay deleted.

  ```sql
  BEGIN;
  CREATE OR REPLACE FUNCTION forensic_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
  BEGIN RAISE EXCEPTION '% is append-only', TG_TABLE_NAME; END $$;
  ALTER TABLE users DROP COLUMN deleted_at;
  UPDATE alembic_version SET version_num = 'w8d4f1b7c5e3';
  COMMIT;
  ```
