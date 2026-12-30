# CyberGuard AI — System Architecture

This document has two parts. Part A describes the system **as built** (commit `a14a639` plus the Phase 2 hardening). Part B is the **target** architecture for the multi-tenant platform; the roadmap delivers it incrementally. The existing deployment (Vercel + Render + Neon + Redis) is kept: every target component can run on it.

---

## Part A — Current architecture

```
┌──────────────────────────┐        HTTPS, Bearer JWT         ┌──────────────────────────────┐
│ Vercel: Vite React SPA   │ ───────────────────────────────▶ │ Render: FastAPI (uvicorn)     │
│ src/CyberGuardAI.jsx     │                                   │ app/api/v1/* thin routers     │
│ src/api.js (fetch client)│ ◀─────────────────────────────── │ app/services/* business logic │
└──────────────────────────┘                                   │ app/core/* config/security    │
                                                               └──────┬───────────┬───────────┘
                                                                      │           │
                                                     SQLAlchemy (sync)│           │redis-py (fallback: in-proc)
                                                                      ▼           ▼
                                                             Neon PostgreSQL   Redis
External HTTPS: VirusTotal v3 · Groq (OpenAI-compatible) · Cloudflare Turnstile · Brevo/Resend/SMTP
```

**Layering (kept in the target):** `api/v1/<module>.py` (validation and auth deps only) → `services/<module>_service.py` (orchestration and DB) → `services/<module>_analysis.py` (pure, unit-tested logic). Models live in `app/models`, schemas in `app/schemas`.

**Request auth:** `core/deps.get_current_user` decodes an HS256 access JWT (`sub`, `role`, `type=access`) and loads the user. `require_role(*roles)` performs the global RBAC check.

**Limits of the current design:**
- There is no tenant boundary.
- All long-running work happens inside HTTP requests.
- The single process can only scale vertically.

---

## Part B — Target architecture

```
                    ┌────────────────────────── Vercel ───────────────────────────┐
                    │ React SPA (modular: routes/, features/<module>/, shared ui) │
                    └───────────────┬───────────────────────────────┬──────────────┘
                                    │ REST /api/v1 (JWT + X-Org-Id)  │ SSE /api/v1/stream
┌───────────────────────────────────▼───────────────────────────────▼──────────────────────┐
│ API service (FastAPI, stateless, N replicas)                                              │
│  middleware: request-id · security headers · rate limit · size limit · CORS allowlist     │
│  deps: get_current_user → get_tenant_context(org membership + role) → require_perm(p)    │
│  routers: auth, orgs, members, invitations, assets, vuln, scans, siem, intel, endpoints, │
│           network, phishing, forensics, incidents, copilot, compliance, reports, notify  │
└───────┬───────────────────────┬───────────────────────────┬──────────────────────────────┘
        │ enqueue jobs          │ SQL (org-scoped repos)    │ cache / rate / pubsub
        ▼                       ▼                           ▼
┌──────────────┐      ┌────────────────────┐       ┌───────────────┐
│ Redis        │◀────▶│ PostgreSQL (Neon)  │       │ Object storage│ (S3-compatible: evidence,
│ queue (RQ/   │      │ OLTP + partitioned │       │ evidence/,    │  reports; SSE-KMS; presigned)
│ arq), cache, │      │ siem_events by day │       │ reports/)     │
│ rate limits, │      └────────────────────┘       └───────────────┘
│ pub/sub      │               ▲
└──────┬───────┘               │
       ▼                       │
┌──────────────────────────────┴───────────────────────────────────────────────┐
│ Worker service(s) (same codebase, `python -m app.worker`)                      │
│  queues: scans (web/DNS/TLS/nuclei/zap adapters) · intel (provider adapters)   │
│          ingest (normalize → enrich → detect → alert) · reports · notify       │
│  scheduler: scheduled scans, feed refresh (KEV/OSV/URLhaus), retention purge   │
└───────────────────────────────────────────────────────────────────────────────┘
       ▲  mTLS / signed tokens
┌──────┴─────────────────────────┐   ┌──────────────────────────────┐
│ Ingestion service (optional)   │   │ Endpoint agent / collector   │
│ HTTPS log API, syslog relay    │◀──│ (Windows/Linux, org-enrolled)│
└────────────────────────────────┘   └──────────────────────────────┘
```

### B.1 Multi-tenancy model

- `organizations` (id, name, slug, industry, plan, settings JSONB, created_at).
- `organization_members` (org_id, user_id, role, department_id, status, unique(org_id, user_id)).
- `departments`, `teams`, `invitations` (token hash, email, role, expires_at, accepted_at).
- **Every tenant-owned table** gets `organization_id UUID NOT NULL REFERENCES organizations(id)` plus a composite index `(organization_id, created_at DESC)`.
- **Tenant context:** the client sends `X-Organization-Id`. `get_tenant_context()` loads the membership row for `(user, org)` and returns 403 if it is missing or inactive. It never trusts the header alone. Platform super-admins get explicit, audited cross-org access.
- **Query enforcement:** services take a `TenantContext` and use `scoped(query, Model, ctx)`, which adds `Model.organization_id == ctx.org_id`. Object fetches use `get_owned_or_404(Model, id, ctx)`, which returns 404 for cross-tenant IDs (no existence oracle).
- **Defence in depth (Postgres):** Row-Level Security policies for the role `cyberguard_tenant`. `app/core/tenant_barrier.py` switches to it, and names the organization, in every transaction of a request that belongs to one. A new table needs a policy in its migration; a test checks that.
- **Tests:** a parametrized cross-tenant suite creates org A and org B and asserts that every list, get, update and delete endpoint returns 404 or an empty result for the other org's IDs.

### B.2 RBAC

Roles are scoped per org membership, except `platform_super_admin`, which is a flag on `users`. Permissions are fine-grained strings (`assets:read`, `assets:write`, `scans:run`, `siem:read`, `incidents:manage`, `evidence:read`, `evidence:write`, `members:manage`, `billing:manage`, `audit:read`, `ai:use`, `response:approve` …). They map from roles in one table in code (`core/permissions.py`). `require_perm("scans:run")` is a dependency.

| Role | Highlights |
|---|---|
| Organization Owner | everything in the org + billing + delete org |
| Organization Administrator | members, integrations, settings, all modules |
| SOC Manager | all security modules, approve response actions, assign |
| Security Analyst | read all, triage alerts, run scans, manage incidents |
| Incident Responder | incidents, evidence, response actions (with approval) |
| Vulnerability Manager | assets, scans, findings, remediation |
| Auditor | read-only everything + audit log + compliance evidence |
| Read-only Viewer | dashboards and lists, no exports of raw evidence |

### B.3 Background processing

- **Queue:** RQ on Redis (simple, sync-compatible with the existing SQLAlchemy code), with queues `scans`, `intel`, `ingest`, `reports` and `notify`.
- **Job state:** a `jobs` table (org_id, type, status, progress 0–100, error, result_ref) gives the UI real progress through polling or SSE.
- **Scanner safety:** every scan job re-checks asset ownership verification and authorization. It applies the SSRF guard, per-org concurrency (Redis semaphore), per-target rate limit and a hard timeout.
- **Render deployment:** a second Render "Background Worker" service with the same image and the command `python -m app.worker`.

### B.4 SIEM data path

1. **Ingest:** `POST /api/v1/siem/ingest` (per-org API key, HMAC optional) or an agent/collector. The batch is size-limited and the schema validated.
2. **Normalize:** raw events are mapped to the normalized event schema (event_id, organization_id, source, host, event_type, severity, ts (UTC), src_ip, dst_ip, user, rule_id, raw JSONB, enrichment JSONB).
3. **Enrich:** GeoIP/ASN where configured, asset match, and the IOC watchlist.
4. **Detect:** stateless rules (field match/regex) and stateful threshold/sequence rules using Redis windows, which generate alerts with dedup keys.
5. **Store:** `siem_events` is **range-partitioned by day** in Postgres and dropped by the retention job according to the org policy. For volumes beyond ~50M events/day, add ClickHouse/OpenSearch behind a `EventStore` interface.
6. **Stream:** alerts are published on Redis pub/sub `org:{id}:alerts` and fanned out to SSE.

### B.5 Integration adapters

Each external provider implements a small interface:

```python
class IntelProvider(Protocol):
    name: str
    def is_configured(self) -> bool: ...
    def lookup(self, ioc: IOC) -> ProviderResult  # raises ProviderUnavailable / QuotaExceeded
```

The registry reports `configured | unconfigured | degraded`. Results are cached per `(provider, ioc)` with a TTL, and failures are recorded, never invented. Scanners (`nmap`, `nuclei`, `zap`) use the same pattern and run in the worker container with binaries pinned in a separate `Dockerfile.worker`.

### B.6 AI Copilot

- `ai/provider.py`: a provider-independent client (OpenAI-compatible today; Anthropic/others pluggable through env vars).
- **Context assembly** reads only tenant-scoped records the user may access. Untrusted text (logs, emails, intel) is wrapped in delimited `<untrusted_data>` blocks with an instruction hierarchy.
- **Structured output:** JSON schema (`facts[]`, `observations[]`, `inferences[]`, `recommendations[]`, `unknowns[]`, `proposed_actions[]`), validated with Pydantic. Invalid output is retried once, then returned as plain text marked unvalidated.
- **Tools:** read-only tools (`get_incident`, `search_events`, `get_asset`). Write actions are only emitted as `proposed_actions`, which a human must approve through the normal permission-checked endpoint.
- **Audit:** every request and response is logged to `ai_interactions` (org, user, prompt hash, context record IDs, output, tokens).

### B.7 Storage

- **Evidence:** object storage under the key `org/{org_id}/evidence/{evidence_id}/{sha256}`. The DB holds metadata, hashes and the custody chain. A hash chain (`prev_hash` + record digest) makes the custody log tamper-evident.
- **Reports:** generated asynchronously to object storage and downloaded through short-lived presigned URLs.
- **Local dev:** a filesystem backend behind the same `BlobStore` interface (MinIO in docker-compose).

### B.8 Observability and operations

- Structured JSON logs with request ID, org ID and user ID (never secrets or tokens).
- `/api/v1/health` (liveness) and `/api/v1/ready` (DB + Redis + migrations at head).
- Sentry (optional, `SENTRY_DSN`) for errors.
- Backups: Neon point-in-time restore plus a weekly logical dump to object storage (see `DEPLOYMENT.md`).

### B.9 Frontend target

The 2,970-line monolith is split incrementally, with no big-bang rewrite:

- `src/app/` (shell, router, auth/org providers)
- `src/features/<module>/` (page, hooks, API calls)
- `src/shared/ui/` (badges, tables, panels, empty/error/permission states)

Each step moves one module out of the monolith and keeps behaviour identical. The dead TSX pages are deleted once their replacements exist. The org switcher and permission-aware rendering come from `/api/v1/me` (memberships + permissions).
