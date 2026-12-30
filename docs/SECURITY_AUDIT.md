# CyberGuard AI — Security Audit

**Date:** 2026-12-21 · **Commit:** `a14a639` · **Method:** manual source review of every backend route, service and config file, plus the active frontend client. Live checks were read-only (`GET /`, `GET /api/v1/health`, `HEAD /api/docs`). No active testing against production.

Severity uses impact × exploitability for **any self-registered user**. Registration is open to anyone.

| ID | Severity | Title | Status |
|---|---|---|---|
| CG-01 | **Critical** | SSRF in website scanner and TLS check | Fixed in Phase 2 |
| CG-02 | **Critical** | OTP brute force on reset-password and verify-email (account takeover) | Fixed in Phase 2 |
| CG-03 | **High** | Cross-user data exposure: incidents and report exports are global | ✅ Fixed (Phase 3.1: tenant isolation + org RBAC) |
| CG-04 | **High** | Default JWT secret accepted in production | Fixed in Phase 2 |
| CG-05 | **High** | Refresh tokens never rotated; no reuse detection | Fixed in Phase 2 |
| CG-06 | **High** | Network sweep runs from the API host (internal network/loopback probing) | Mitigated in Phase 2 (loopback/link-local blocked, opt-in flag); full fix = collectors (Phase 4) |
| CG-07 | High | No API rate limiting | Partially fixed in Phase 2 (auth, scanner, threat-intel, AI chat); per-org quotas in Phase 3 |
| CG-08 | Medium | Tokens stored in `localStorage` | ✅ Fixed in Phase 2b: refresh token in an `HttpOnly` cookie, access token in memory only, CSRF token on refresh/logout |
| CG-09 | Medium | Client IP taken from the proxy hop, so brute-force detection is unreliable | Fixed in Phase 2 |
| CG-10 | Medium | Threat-intel value not validated (VT path manipulation with the platform key) | Fixed in Phase 2 |
| CG-11 | Medium | CORS regex trusts any `cyberguard-ai-*.vercel.app` | Fixed in Phase 2 |
| CG-12 | Medium | Swagger/OpenAPI public in production; `DEBUG=True` default | Fixed in Phase 2 |
| CG-13 | Medium | Missing security headers on API and frontend | Fixed in Phase 2 (API + `vercel.json`) |
| CG-14 | Medium | Unbounded `limit` query params (DoS / data scraping) | Fixed in Phase 2 |
| CG-15 | Medium | Schema managed by both `create_all` and Alembic | Fixed in Phase 2 (`create_all` only for SQLite dev) |
| CG-16 | Low | Email verification code stored in plaintext | Fixed in Phase 2 |
| CG-17 | Low | `verify-email` returns 404 for unknown emails (enumeration) | Fixed in Phase 2 |
| CG-18 | Low | Logout needs a valid access token, so expired sessions are never revoked | Fixed in Phase 2 |
| CG-19 | Low | Deactivation/role change does not revoke refresh tokens | Fixed in Phase 2 |
| CG-20 | Low | AI provider error bodies passed through to clients | Fixed in Phase 2 |
| CG-21 | Info | Audit log covers only 2 action types; no tenant scope | ✅ Tenant-scoped audit log for org, member, invitation, department and report-export events (Phase 3.1); module-level events in Phase 4 |
| CG-22 | Info | No dependency scanning / CI | CI added in Phase 2 (pytest, Postgres migration check, bandit, pip-audit, npm audit); audits are report-only. Backend pins upgraded on 2026-12-24 (see the review below) |
| CG-23 | Medium | `users.reset_code`/`reset_expires_at` existed only via a startup `ALTER TABLE`, never via a migration, so an Alembic-only Postgres would break password reset | Fixed in Phase 2 (migration `h2a7c1e9d4b3`) |
| CG-24 | High | Any member with `scans:run` could scan **any public host** (SSRF was blocked, but third-party targets were not), so the platform could be used to probe sites the organization does not own | ✅ Fixed in Phase 3.4: a scan needs a **verified, active asset** of the caller's organization (DNS TXT or HTTP-file proof, < 90 days old), the target host must be covered by it, and the user must tick an explicit authorization confirmation. Redirects to hosts outside the asset are not followed. Every scan start is audit-logged with the asset and confirmation. |

---

## CG-01 — SSRF in website scanner (Critical)

**Where:** `app/services/scanner_service.py::_validate_target_url`, `run_scan`; `app/services/tls_check.py`.

**Issue:** Any authenticated user (default role `viewer`) can `POST /api/v1/scanner/scans` with `http://169.254.169.254/...`, `http://127.0.0.1:6379`, `http://10.x.x.x` or any internal hostname. The server fetches it with `allow_redirects=True`, so a public URL that redirects internally also works. Response headers and status are reflected back as "findings". `check_tls_certificate` opens raw sockets to any hostname.

**Impact:** Internal network reconnaissance and cloud metadata access from the Render host. Reflected headers can leak internal service banners.

**Fix (implemented):** New `app/core/net_safety.py`:
- Resolve the hostname and reject any IP that is private, loopback, link-local, multicast, reserved, unspecified, CGNAT (100.64/10) or IPv6 ULA/site-local.
- Allow only ports 80/443 (and 8080/8443) unless the asset is explicitly allow-listed.
- Follow redirects manually (max 5), re-validating every hop.
- Cap the response body read, and apply connect and read timeouts.

The TLS check uses the same resolver. Ownership verification before active scanning arrives in Phase 3 (Assets).

## CG-02 — OTP brute force → account takeover (Critical)

**Where:** `auth_service.verify_email_code`, `auth_service.reset_password_with_code`; routes `/auth/verify-email` and `/auth/reset-password`.

**Issue:** 6-digit code (10⁶ space), valid for 15 minutes, **no per-account attempt counter and no rate limit**. An attacker who knows a victim's email can request a reset and then enumerate codes in parallel.

**Fix (implemented):** At most 5 failed attempts per code, counted per account in Redis. On the 5th failure the code is invalidated and the user must request a new one. Per-IP rate limit on these endpoints. Constant-time comparison is kept. Verification codes are now stored hashed (CG-16).

## CG-03 — Cross-user data exposure (High)

**Where:** `GET /incidents`, `GET /incidents/{id}`, `POST /incidents/{id}/notes` (any authenticated user). `GET /reports/csv/alerts`, `GET /reports/csv/incidents`, `GET /reports/summary`, `GET /reports/pdf` include **platform-wide** alerts and incidents for any role. `assistant_context` includes platform-wide alert counts.

**Impact:** A self-registered viewer reads every incident (titles, descriptions, notes) and every brute-force alert. Alert descriptions contain the targeted email addresses. This bypasses the analyst-only restriction on `/siem/*`.

**Fix (Phase 2, interim):** Incident read and note access and the alerts/incidents report data now require `analyst`/`admin`. Viewer report summaries include only the viewer's own data.

**Full fix (Phase 3.1, implemented):**
- Every tenant-owned table carries `organization_id` (NOT NULL on scans, threat lookups, forensics, phishing, network scans, chat messages and incidents; nullable on `security_alerts`/`audit_logs`, where NULL means a platform-level record).
- `core/tenancy.py` resolves the organization from `X-Organization-Id` **only** if the user has an ACTIVE membership in it (403 otherwise, with the same answer for unknown orgs). All list queries filter by `organization_id`, and by-id fetches use `get_owned_or_404` (404 for other tenants' records).
- Module access is decided by the member's organization role through `core/permissions.py` (`require_perm`). Reports, the AI context and analytics include only modules the role may read.
- Incident assignees must be active members of the same organization.
- `tests/test_tenancy.py` (47 tests) seeds one record of every tenant-owned type into org A and checks that org B cannot list, fetch, modify, annotate, verify, export or ask the AI about it, including with a forged header. It also tests the migration backfill.
- **Second layer:** PostgreSQL row rules (Stage 1, migration `c7e2a4f9d1b6`). Requests, device agents, log ingest keys and scan jobs work as the role `cyberguard_tenant`, which sees one organization only. It has no access to sessions and two-factor secrets, and cannot change users or the audit log. The rules catch a query that forgets the organization. They do not stop somebody who can run any SQL, because the app's own role can switch back. Sign-in, platform administration and maintenance are not limited by them.

## CG-04 — Default JWT secret (High)

**Where:** `core/config.py`: `SECRET_KEY = "change-me-in-env-file"`.

**Issue:** If neither `SECRET_KEY` nor `JWT_SECRET` is set, tokens are signed with a public constant, so anyone can forge an admin token.

**Fix (implemented):** At startup, when `ENVIRONMENT=production`, the app refuses to start if the secret is the default, a placeholder or shorter than 32 characters. `DEBUG` defaults to `False`.

## CG-05 — No refresh-token rotation (High)

**Where:** `auth_service.refresh_access_token` returns the same refresh token.

**Fix (implemented):** Each refresh revokes the presented token and issues a new one in the same *family*. Presenting a revoked token from a family revokes the whole family (reuse detection) and writes an audit event. Access-token TTL is reduced to 15 min (configurable).

## CG-06 — Network sweep from the API host (High)

**Where:** `network_analysis.check_target_authorized` allows `127.0.0.0/8` and all RFC 1918 ranges. The scan runs inside the API container.

**Impact:** In production this probes the backend's own loopback (Redis/Postgres ports) and the hosting provider's private network, not a customer network. It is also misleading: the results do not describe the user's environment.

**Fix (Phase 2):** Loopback, link-local and unspecified addresses are rejected. Server-side sweeps are disabled unless `ALLOW_SERVER_SIDE_NETWORK_SCAN=true` (default `false` in production), and the UI shows a clear "requires collector" state. **Phase 4:** sweeps move to an enrolled, org-owned collector/agent.

## CG-07 — No API rate limiting (High)

**Fix (Phase 2):** Redis fixed-window limiter dependency (`app/core/rate_limit.py`), applied per client IP to register (10/h), login (20/5 min), verify/reset (20/15 min), resend/forgot (10/15 min), refresh/logout (60/5 min), scanner (10/10 min), threat-intel (30/5 min) and AI chat (30/5 min). Not yet applied: forensics, phishing, incidents. **Phase 3:** per-org quotas.

## CG-08 — Tokens in localStorage (Medium)

An XSS gave full account takeover, refresh token included. **Fixed (Phase 2b):**
- The refresh token is set only as `cg_refresh`: `HttpOnly; Secure` (production); `SameSite=Lax`; `Path=/api/v1/auth`; 7 days. It never appears in a response body, and old tokens left in localStorage are deleted by the new frontend.
- The access token (15 min) is kept in memory only. A page load restores the session with one `/auth/refresh` call.
- `/auth/refresh` and `/auth/logout` require `X-CSRF-Token` = HMAC-SHA256(`SECRET_KEY`, refresh token), returned in the login/refresh body. It is bound to the session (cookie tossing does not help) and useless without the cookie. API calls still need the bearer token, so the cookie alone authorizes nothing else.
- To keep the cookie first-party (Safari and other browsers block third-party cookies), the browser calls the API on its own origin. A Vercel rewrite forwards `/api/*` to Render (120 s proxy timeout, which covers cold starts), and the Vite dev proxy mirrors it.
- Rotation and reuse detection are unchanged. Tabs serialize refreshes with a Web Lock, so two tabs never replay a rotated token.
- Residual: an XSS can still act while the page is open (it can call the API with the in-memory token), but it can no longer exfiltrate a long-lived session. The CSP (CG-13) remains the main XSS control.

## CG-09 — Client IP behind proxy (Medium)

Render/Cloudflare terminate TLS, so `request.client.host` is the proxy. **Fix:** `app/core/rate_limit.get_client_ip()` trusts proxy headers only when `TRUST_PROXY_HEADERS=true`. It prefers `CF-Connecting-IP`, otherwise it takes the **right-most** `X-Forwarded-For` hop (the one appended by the nearest trusted proxy). It never uses the client-controlled left-most entry.

**Phase 2b:** behind the Vercel `/api` rewrite the network peer is a shared Vercel egress IP. With `TRUST_VERCEL_FORWARDED_FOR=true` the client IP comes from `X-Vercel-Forwarded-For`, which Vercel overwrites. Because a direct caller could forge that header, every rate limit also counts the real network peer at `PROXY_NETWORK_LIMIT_MULTIPLIER` (default 10) × the limit.

## CG-10 — Threat-intel input validation (Medium)

`value` was interpolated into `https://www.virustotal.com/api/v3/<type>/<value>`. **Fix:** strict validators per type (IPv4/IPv6 via `ipaddress`, RFC 1123 domain, http(s) URL, 32/40/64-hex hash). Path segments are URL-quoted.

## CG-11 — CORS regex (Medium)

`https://cyberguard-ai(-[a-z0-9-]+)?\.vercel\.app` matches any Vercel project whose name starts with `cyberguard-ai-`, and anyone can register such a name. Risk is limited because auth is bearer-based, but it becomes serious once cookie auth lands (CG-08). **Fix:** the regex is removed. Preview origins must be listed explicitly in `CORS_ORIGINS`, or set with `CORS_ORIGIN_REGEX` (default empty).

## CG-12 — Public API docs, debug default (Medium)

**Fix:** `/api/docs`, `/api/redoc` and `/api/openapi.json` are disabled when `ENVIRONMENT=production`, unless `EXPOSE_API_DOCS=true`.

## CG-13 — Security headers (Medium)

**Fix:** API middleware adds `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cache-Control: no-store` on API responses, and a restrictive CSP for JSON. `frontend/vercel.json` adds CSP, XFO, nosniff, Referrer-Policy and Permissions-Policy for the SPA.

## CG-14 — Unbounded limits (Medium)

**Fix:** every `limit` parameter is bounded with `Query(ge=1, le=200)`. Assistant history is capped.

## CG-15 — Dual schema management (Medium)

**Fix:** `create_all` and the ad-hoc `ALTER TABLE` run only for SQLite local dev. Postgres is managed exclusively by Alembic (`alembic upgrade head` in the Dockerfile CMD). See `docs/DEPLOYMENT.md` for stamping an existing `create_all`-built database.

## CG-16 to CG-20 (Low)

- **CG-16:** verification codes are now SHA-256 hashed, like reset codes.
- **CG-17:** `verify-email` returns a generic 400 for unknown emails.
- **CG-18:** `/auth/logout` accepts only the refresh token; no valid access token is needed to revoke your own session.
- **CG-19:** deactivating a user or changing their role revokes all their refresh tokens.
- **CG-20:** AI provider errors are logged server-side. Clients get a generic message with the status code only.

---

## Controls already present (credit)

- bcrypt password hashing, with constant-time verify.
- Refresh tokens stored hashed (SHA-256).
- Anti-enumeration on login and forgot-password.
- Turnstile CAPTCHA, enforced in production when configured.
- Forensics upload size cap and in-memory-only processing (nothing written to disk, nothing executed).
- Network-scan authorization check (private-only, ≤ /27).
- Pydantic request validation everywhere. SQLAlchemy ORM only (no raw SQL with user input).
- Non-root Docker user.
- Generic 500 handler (no stack traces to clients).

## Out-of-scope / not verified

- Neon/Render dashboard configuration (env vars, backups, network rules): there is no access, so the owner must confirm.
- Dependency CVE status: CI now runs `pip-audit` and `npm audit`, but results need the owner's CI run.

---

## Phase 2 verification evidence (executed 2026-12-21)

- `backend/tests/test_security_phase2.py`: 43 regression tests, one or more per finding. **Against the original code, 38 fail**, which confirms each vulnerability was real and is detected. **Against the fixed code, all pass.**
- Full backend suite: **243 passed, 0 failed** (pytest, SQLite in-memory, fake Redis; local Python 3.14 with current library versions).
- Alembic: `upgrade head → downgrade -1 → upgrade head` succeeds on SQLite. **Not run on PostgreSQL locally** (Docker unavailable); CI runs it on Postgres 16.
- `bandit -r app -lll`: clean (MD5/SHA-1 forensic identifiers marked `usedforsecurity=False`).
- Browser smoke test (production build served with the `vercel.json` CSP against a local backend): login works with no CSP violations. The scanner shows the SSRF block message for `169.254.169.254`. The network page shows the disabled-collector message. With an expired access token, two parallel 401s produced **exactly one** refresh call and the session survived (rotation-race fix verified).
- **Not verified:** live Vercel/Render deployment (nothing was deployed), Turnstile under the new CSP (no site key in local dev), email delivery.

---

# Review of 24 December 2026

**Method:** source review of sign-in, sessions, tenant checks, the permission on every route, uploads, outbound requests, the AI assistant and exports; `pip-audit`, `npm audit`, bandit (medium and up), and a search of the git history for secrets. Tests ran on local copies only; nothing was tested against production. **This is an internal review, not an independent penetration test.**

| ID | Severity | Finding | Status |
|---|---|---|---|
| CG-25 | High | Outdated backend libraries with published vulnerabilities (Starlette, python-multipart, python-jose, requests, Pillow, dnspython, python-dotenv) | Fixed: upgraded; python-jose replaced by PyJWT |
| CG-26 | High | The request size limit relied on `Content-Length`; a chunked request without it was read into memory without a limit, also without signing in | Fixed: the bytes that arrive are counted |
| CG-27 | Medium | Website scanner and ownership check: DNS could change between the address check and the connection (DNS rebinding), leading to an internal host | Fixed: resolve, check and connect are one step |
| CG-28 | Medium | The same email in different capitals could be registered as a second account, which made verification and password reset pick the wrong one | Fixed: new addresses are stored in lower case and compared without regard to capitals |
| CG-29 | Low | Response time of sign-in and "Forgot password", and the answer of "Resend code", showed whether an email has an account | Fixed. Sign-up still says that an address is taken; it is behind the CAPTCHA and a rate limit |
| CG-30 | Low | `docker build` on a developer's computer copied `backend/.env` into the image | Fixed: `backend/.dockerignore` |

**Checked, no problem found:** every route needs a permission, a signed-in user or its own credential, except health, sign-in and the root page; tenant filters; CSRF on the session cookie; CSV formula escaping; no shell, `eval` or HTML injection in the app code; no secrets matching known key formats in the searched commits.

**Accepted or open:**
- Pillow 13.0.0 has one published vulnerability without a fixed version (CVE-2026-137940). Upgrade when one appears. Pillow reads image details in Digital Forensics.
- `react-router-dom` had published vulnerabilities. Only unused old pages imported it; both were removed on 25 December 2026, and CI now stops a pull request on a high finding in a package of the built site. The remaining `npm audit` findings are in development tools (Vitest and its parts).
- Members can delete their own account under Settings since PR #22.
- Sign-in records and the audit log have no automatic time limit.
- Alert channels (5.2) make the server send requests to addresses that owners and admins enter. Private addresses are refused when saving and at every connection, redirects are not followed, and a request ends after about 10 seconds. The links are stored encrypted, never shown again and never logged. The time limit starts once the connection is open; the name lookup before it depends on the operating system.
- Fixed with 5.5: the CSV exports under Reports did not neutralize text that a spreadsheet runs as a formula, such as an alert title taken from log data. Every CSV export does it now.
- AI assistant (5.3): replacing personal data before it is sent is automatic and can miss something, for example a name inside free text. Instructions hidden in log text can still make an answer wrong, but the AI has no tools: it cannot open other records, change anything or add links, and invented sources are removed.
- Fixed with 5.2: the shared request code downloaded the whole body of a redirect answer, of any size, although it did not need it (also in the website scanner).
- Two-factor sign-in is optional; an organization cannot require it yet. After it is turned on, other devices are signed out at their next refresh (within 15 minutes).

---

# Review of 25 December 2026 (Phase 6)

**Method:** a test that calls every route of the API, a speed test on a local PostgreSQL 16, a walk through every page in a browser (owner, viewer, new organization, phone, backend not reachable), bandit, `pip-audit`, `npm audit` and a search of the git history for secrets. On the live site only response headers and public pages were read. **This is an internal review, not an independent penetration test.**

| ID | Severity | Finding | Status |
|---|---|---|---|
| CG-31 | Low | Counters for rate limits and wrong two-factor codes set their end in a second step. If the server stopped in between, the person stayed blocked for good | Fixed: a counter over its limit repairs a missing end |
| CG-32 | Low | The sign-in page and README named "Zero-trust" and "SSO", which do not exist | Fixed: text now names what is there |
| CG-33 | Info | An error in one page left the whole site white | Fixed: a message is shown and the menu keeps working |
| CG-34 | Info | On phones the last tabs of Network Monitoring were cut off. Many fields and some buttons had no name for screen readers | Fixed |
| CG-35 | Info | The tests ran on SQLite only, and known flaws in packages did not stop a pull request | Fixed: CI also runs all tests on PostgreSQL; bandit from medium severity and `pip-audit` now stop a pull request |

**Access rules, no problem found.** `tests/test_access_matrix.py` finds the routes by itself, so new ones are covered too. It checks that:
- without signing in, only the public routes answer;
- each role gets 403 on every route it has no permission for;
- ids of another organization are "not found" on every route, and nothing changes;
- ids of another organization inside a request body are refused;
- no list shows another organization's records, also when the request names that organization.

**Speed, no problem found.** One organization with 150,000 log events, 15,000 alerts, 5,000 vulnerabilities, 3,000 incidents and 20,000 indicators: nearly every page's data came in under 0.13 seconds, a first search in vulnerabilities took 0.3 and the largest export 0.8. 30 people at once (120 requests) all got an answer, in 4.1 seconds together. Measured on a development computer; the free hosting is slower and needs time to wake up.

**Still open:** the points under "Accepted or open" above. The unused pages and their packages are removed, and `npm audit` now blocks a pull request. There are no automatic tests of the website in a browser.

---

# Review of 30 December 2026 (repairs)

**Method:** reading the code, and a test for each defect that failed before its repair (`tests/test_stage0_repairs.py`).

| ID | Severity | Finding | Status |
|---|---|---|---|
| CG-36 | High | Answers of scanned sites were downloaded and unpacked completely before they were cut to the size limit | Fixed: reading stops at the limit, also for compressed answers |
| CG-37 | High | A site that answers very slowly could hold a scan worker for a long time | Fixed: one time limit covers a request with its redirects and body, and each TLS handshake |
| CG-38 | High | A clean scan of one host marked the open issues of other hosts of the same asset as verified | Fixed: vulnerabilities belong to a host; the migration opens such rows again |
| CG-39 | Medium | A redirect from HTTP to HTTPS was reported as "not served over HTTPS" | Fixed: the page that answered is judged |
| CG-40 | Medium | The certificate check always used port 443 | Fixed: it uses the port of the scanned address |
| CG-41 | Medium | A starting server marked running jobs of other servers as failed | Fixed: only jobs without a sign of life for 5 minutes |
| CG-42 | Medium | Platform administrators could read an organization without a trace | Fixed: an entry in that organization's audit log, at most one per hour |
| CG-43 | Medium | Security headers were only checked for presence | Fixed: values that do not protect are reported; `frame-ancestors` counts as clickjacking protection |
| CG-44 | Medium | A running scan could not be stopped | Fixed: `POST /jobs/{id}/cancel` and a button |
| CG-45 | Low | The older scan route recorded no vulnerabilities | Fixed |
| CG-46 | Low | An expired certificate made the scan fail instead of being reported; a server that did not answer was reported as "no TLS 1.3" | Fixed |
| CG-47 | Low | Two simultaneous uses of one refresh token could both succeed | Fixed: the row is locked |
| CG-48 | Low | The audit log could be changed, and could not record what the system does by itself | Fixed: append-only in the database, apart from deleting an organization and removing a deleted person's name |

**Still open:** the hourly maintenance call is unreliable while the API runs on a hosting plan that sleeps. A scan looks at one page, and a vulnerability does not say which page of the host it was found on.
