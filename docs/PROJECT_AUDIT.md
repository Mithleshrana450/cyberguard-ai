# CyberGuard AI — Project Audit

**Audit date:** 2026-12-21 · **Commit audited:** `a14a639` (main) · **Scope:** full repository + read-only checks against the live deployment.

This audit records what the code *actually does*, not what the README claims. A module counts as working only when a real backend code path persists real data and the UI shows it. A page that loads does not count.

---

## 1. Repository inventory

| Area | Path | Notes |
|---|---|---|
| Backend API | `backend/app` | FastAPI 0.115, SQLAlchemy 2.0 (sync), Pydantic v2, Alembic. ~4.5k LOC. |
| Backend tests | `backend/tests` | 24 files, **198 tests, all passing** (run 2026-12-21, SQLite in-memory + fake Redis). |
| Migrations | `backend/alembic/versions` | 11 linear revisions; head `g1b2c3d4e5f6`. |
| **Active frontend** | `frontend/src/CyberGuardAI.jsx` + `frontend/src/api.js` | **One 2,970-line component** that holds auth, routing (a `activeNav` state switch), every module page and all state. |
| Dead frontend code (removed 25 December 2026) | `frontend/src/pages/*.tsx`, `components/layout/*`, `components/dashboard/*`, `components/scanner/*`, `context/AuthContext.tsx`, `components/ProtectedRoute.tsx`, `services/api.ts` | **Never imported.** `App.tsx` renders only `CyberGuardAI`. `react-router-dom` is installed but unused at runtime. This is a second, older version of the app (~3k LOC). |
| Orphaned Next.js landing (removed 25 December 2026) | `/app`, `/components`, `/eslint.config.mjs` (repo root) | No root `package.json`; nothing builds or deploys it. |
| Infra | `docker-compose.yml`, `backend/Dockerfile`, `frontend/Dockerfile`, `frontend/vercel.json` | Compose = Postgres + Redis + backend + Vite dev server. No worker service. No CI. |
| Docs | `docs/architecture.md`, `docs/api/module*.md` | Per-module API notes. Accurate for the endpoints that exist. |

### Live deployment (read-only checks, 2026-12-21)
- Frontend `https://cyberguard-ai-steel.vercel.app` → 200. Only HSTS is set. **No CSP, X-Frame-Options, X-Content-Type-Options or Referrer-Policy.** The bundle calls `https://cyberguard-ai-mtey.onrender.com/api/v1`.
- Backend `/api/v1/health` → `{"status":"ok"}`. This is a liveness check only: it does not check the DB or Redis.
- **Swagger UI `/api/docs` is publicly reachable in production.**

---

## 2. Architecture as built

```
Browser (Vercel, Vite SPA: CyberGuardAI.jsx)
   │  fetch + Bearer token (access + refresh tokens both in localStorage)
   ▼
FastAPI (Render, single process, uvicorn)
   ├─ all work runs synchronously inside the request (scans, port sweeps, VT, AI)
   ├─ PostgreSQL (Neon)  ← create_all() at startup + Alembic in Dockerfile CMD
   └─ Redis (optional)   ← silently falls back to an in-process dict if unreachable
External: VirusTotal v3, Groq (OpenAI-compatible), Cloudflare Turnstile, Brevo/Resend/SMTP
```

There are **no organizations or tenants.** Each row has a `user_id`, or no owner at all. The roles are global: `admin | analyst | viewer`. There are no background workers, no job queue and no scheduler.

---

## 3. Module-by-module status

Legend: ✅ Fully implemented & verified · 🟡 Partial · 🎨 UI only · 🧪 Mocked/simulated · ❌ Broken · ⛔ Missing

| # | Module | Status | What is real | What is missing or wrong |
|---|---|---|---|---|
| 1 | **Auth** (register, verify, login, refresh, logout, reset) | 🟡 | bcrypt hashing; Turnstile; 6-digit email OTP; hashed refresh tokens; reset revokes sessions; anti-enumeration on forgot-password. Tested. | No refresh-token **rotation** or reuse detection. **OTP verify/reset endpoints have no attempt limit** (6-digit codes can be brute-forced). The verification code is stored in plaintext. Logout needs a *valid access token*, so expired sessions are never revoked. Both tokens sit in `localStorage`. No account lockout. No MFA. `verify-email` returns 404 for unknown emails (enumeration). |
| 2 | **Dashboard / Overview** | 🟡 | `/dashboard/summary` uses real per-user scan data. | Only website-scan metrics. No time ranges, no drill-down, no org scope. "Active alerts" = count of *all scan findings ever*, not open alerts. |
| 3 | **Website Scanner** | 🟡 | Real HTTP fetch; security-header analysis; TLS certificate check; robots.txt; scoring; findings persisted. Pure logic is unit-tested. | **SSRF: no destination validation** (it can fetch `169.254.169.254`, `localhost` and internal hosts; redirects are followed). No ownership verification. Synchronous (it blocks a worker for up to ~24 s). No DNS, fingerprinting, CVE/CWE, dedup, scheduling, comparison, assignment or retest. |
| 4 | **Mini SIEM** | 🟡 | Real login events recorded; Redis brute-force counter → `SecurityAlert`; threshold set through admin settings. | Only *login events from this app*. No ingestion API, normalization, rules engine, correlation, retention or streaming. Alerts cannot be resolved (`is_resolved` exists, but no endpoint sets it). Behind Render's proxy `request.client.host` is the proxy IP, so **all users share one IP counter**. Detection only alerts; it never blocks. |
| 5 | **Threat Intelligence** | 🟡 | Real VirusTotal v3 lookups (IP, domain, URL, hash); 1 h Redis cache; clear 503 when no key is set; history persisted. | One provider only. **`value` is not validated**: it is inserted into the VT URL path, so a crafted value can reach other VT endpoints with the platform key. No AbuseIPDB/OTX/URLhaus/KEV, watchlists, tagging, ASN or confidence scoring. |
| 6 | **Digital Forensics** | 🟡 | MD5/SHA-1/SHA-256 hashing; EXIF/GPS metadata; size-capped in-memory upload; integrity re-check against the stored hash. | **Evidence is not stored**: the bytes are discarded, so there is no chain of custody. No investigations, custody log, access log, assignment, timeline or reports. |
| 7 | **Phishing Detection** | 🟡 | Real lexical URL heuristics and email header/body heuristics; risk score; optional AI explanation; history. | No SPF/DKIM/DMARC evaluation, live redirect analysis, lookalike/punycode scoring against an org's domains, or attachment handling. URL analysis is purely string-based. |
| 8 | **Network Monitoring** | 🟡 | Real TCP-connect sweep of private CIDRs (≤ /27, 18 ports), persisted. Analyst/admin only. | **The sweep runs from the API server**, so in production it probes the Render internal network and `127.0.0.1` of the backend container, not the customer's network. No SNMP/NetFlow/syslog, latency, bandwidth or device inventory. This is a port scanner, not monitoring. |
| 9 | **AI Assistant** | 🟡 | Real Groq/OpenAI-compatible calls through `ai_client.py`; the key stays server-side; per-user history; context summary built from the user's data. | Context mixes per-user and **platform-wide** data (all SIEM alerts). No structured output, fact/inference separation, tool layer, AI audit log or prompt-injection defence. History endpoint is unbounded. |
| 10 | **Incidents** | 🟡 | CRUD; notes; validated state machine (open → investigating → resolved → closed). | **Global, with no access scoping: any self-registered viewer can list and read every incident and add notes.** `assigned_to` is not validated. No timeline, tasks, playbooks, approvals, alert-to-incident link or the 8-state lifecycle. |
| 11 | **Reports** | 🟡 | Real CSV export (6 types) and a ReportLab PDF summary. | **`alerts` and `incidents` CSVs return platform-wide data to any role**, which bypasses the SIEM analyst-only restriction. No filters, date ranges, methodology section or JSON format. |
| 12 | **Admin** | 🟡 | List and update users (role, active); self-lockout guard; audit log for user/setting changes; platform settings. | Global only. Audit log covers only 2 actions. Deactivating a user does not revoke refresh tokens (an access-token check does block them). No invitations. |
| 13 | **Analytics** | 🟡 | Real daily trends and distributions across tables. | Platform-wide `.all()` loads (unbounded memory). No org scope. |
| 14 | Appearance / themes | ✅ | 7 themes, persisted in `localStorage`. | — |
| — | Multi-tenancy / orgs / departments / invitations | ⛔ | — | Entirely missing. |
| — | Asset inventory | ⛔ | — | Entirely missing. |
| — | Endpoint agent | ⛔ | — | Entirely missing. |
| — | Compliance center | ⛔ | — | Entirely missing. |
| — | Notifications (in-app, email, webhook) | ⛔ | — | Missing. The topbar bell shows recent alerts only. |
| — | Integrations management | ⛔ | — | Shown as static text listing env-var names. |
| — | Background workers / scheduling | ⛔ | — | Missing. |
| — | CI pipeline | ⛔ | — | Missing. |

**Good news:** the frontend has almost no fabricated data. A grep for `Math.random`, mock arrays and fake timers finds only the login-page particle animation and toast timers. Every module page calls a real endpoint and shows loading, empty and error states. Section 3 lists the problems: missing scope, missing depth and missing authorization, not fake numbers.

---

## 4. Non-functional or misleading UI

| Location | Issue |
|---|---|
| Settings → "External Integrations" | Static text listing env-var names. It does not show whether a key is actually configured. |
| Topbar notification bell | Shows recent SIEM alerts; there is no read/unread state and no notification model. |
| SIEM alerts | No "resolve" or "convert to incident" action, although the model has `is_resolved`. |
| Overview "Active Alerts" KPI | Counts every scan finding ever recorded, so the label is wrong. |
| README "Zero-Trust" badge, "Enterprise" claims | Not supported by the implementation: no tenant isolation, no MFA, no device trust. |

---

## 5. Frontend ↔ backend contract

- `api.js` strips `/api/v1` from the base URL and then re-adds it per call. Some auth calls use the duplicate `/api/auth/*` mount (`main.py` mounts `auth.router` twice).
- On a 401 the client tries `/auth/refresh` once. Because the backend does not rotate tokens, the same refresh token is valid for 7 days, even after it leaks.
- Most list endpoints take an unbounded `limit` query parameter, so `?limit=10000000` is accepted.

---

## 6. Data layer

- **Schema drift risk:** `main.py` runs `Base.metadata.create_all()` plus hand-written `ALTER TABLE`s at startup, and the Dockerfile also runs `alembic upgrade head`. A database created by `create_all` has no `alembic_version` row, so the next migration will fail with "table already exists".
- No `organization_id` on any table. `security_alerts`, `incidents`, `audit_logs` and `platform_settings` have no owner scope at all.
- **`users.reset_code` / `reset_expires_at` were never in a migration.** They exist only because of the startup `ALTER TABLE`, so a purely Alembic-managed database would break password reset. Fixed in Phase 2 (`h2a7c1e9d4b3`).
- Missing indexes on common filters: `scans.started_at`, `threat_lookups.created_at`, `incidents.status`.
- `ScanFinding`s are not deduplicated across scans, and there are no status or assignee columns.
- Sync SQLAlchemy with default pool settings. Neon needs `sslmode=require`, which must come from the URL (not enforced in code).

---

## 7. Duplicate code, dependencies, performance

- About 3k LOC of dead TSX pages and components duplicate the monolith. Root `/app` and `/components` are a dead Next.js prototype.
- `framer-motion` and `react-router-dom` are used only by dead code (check before removing).
- Network sweep: `ThreadPoolExecutor(50)` × inner pool of 18 threads gives up to 900 threads per request, inside the API process.
- Analytics loads full tables into Python.
- Website scans, VT lookups and AI calls block request workers for up to 30 s.

---

## 8. Test coverage snapshot (executed)

```
backend: 198 passed, 0 failed (pytest, Python 3.14 local, SQLite in-memory, fake Redis)
frontend: no tests exist (vitest is installed; 0 test files)
```

Gaps: no authorization-matrix tests, no cross-user or cross-tenant access tests, no SSRF tests, no OTP brute-force tests, no migration test against Postgres, no frontend or E2E tests.

> Note: `requirements.txt` pins (pydantic 2.9, psycopg2-binary 2.9.9) have no wheels for Python 3.13+. The production Dockerfile uses 3.12 and is fine; local dev on newer Python needs relaxed pins.

---

## 9. Summary verdict

CyberGuard AI is a well-structured **single-tenant learning project**. It has honest integrations (it shows "not configured" rather than inventing results), clean service separation and good unit tests for its pure logic. It is **not** an enterprise multi-tenant platform. The most urgent issues are security defects that are exploitable today by any self-registered user:

1. SSRF in the website scanner and TLS check.
2. Brute-forceable OTPs for password reset (account takeover).
3. Cross-user data exposure through incidents and report exports.
4. A default JWT secret with no production guard.

See `SECURITY_AUDIT.md` for details and `IMPLEMENTATION_ROADMAP.md` for the phased plan.
