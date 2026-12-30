<div align="center">

<a href="https://cyberguard-ai-steel.vercel.app"><img src="docs/assets/hero.svg" width="100%" alt="CyberGuard AI: security operations platform. Scan, detect, investigate, respond." /></a>

<br />

<a href="https://cyberguard-ai-steel.vercel.app"><img src="https://img.shields.io/badge/LIVE-cyberguard--ai--steel.vercel.app-64ffda?style=for-the-badge&labelColor=050a14" alt="Live site" /></a>
<a href="https://github.com/Mithleshrana450/cyberguard-ai/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Mithleshrana450/cyberguard-ai/ci.yml?branch=main&style=for-the-badge&label=CI&labelColor=050a14" alt="CI status" /></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/LICENSE-MIT-a78bfa?style=for-the-badge&labelColor=050a14" alt="MIT license" /></a>

<br />

<img src="https://img.shields.io/badge/React_18-050a14?style=flat-square&logo=react&logoColor=22d3ee" alt="React 18" />
<img src="https://img.shields.io/badge/Vite-050a14?style=flat-square&logo=vite&logoColor=a78bfa" alt="Vite" />
<img src="https://img.shields.io/badge/Tailwind-050a14?style=flat-square&logo=tailwindcss&logoColor=22d3ee" alt="Tailwind CSS" />
<img src="https://img.shields.io/badge/FastAPI-050a14?style=flat-square&logo=fastapi&logoColor=64ffda" alt="FastAPI" />
<img src="https://img.shields.io/badge/PostgreSQL-050a14?style=flat-square&logo=postgresql&logoColor=22d3ee" alt="PostgreSQL" />
<img src="https://img.shields.io/badge/Redis-050a14?style=flat-square&logo=redis&logoColor=fb7185" alt="Redis" />
<img src="https://img.shields.io/badge/Docker-050a14?style=flat-square&logo=docker&logoColor=22d3ee" alt="Docker" />

**[Modules](#modules) · [Interface](#interface) · [Architecture](#architecture) · [Quick start](#quick-start) · [Security](#security) · [Deploy](#deploy)**

</div>

```console
$ whoami
CyberGuard AI: one workspace for a security team. It checks your websites, collects logs,
raises alerts, and takes an incident from the first report to the signed-off closure.
Each organization sees only its own data.
```

<img src="docs/assets/divider.svg" width="100%" alt="" />

<h2 id="modules">⬢ Modules</h2>

<img src="docs/assets/modules.svg" width="100%" alt="Eight 3D blocks: scanner, SIEM, incidents, threat intel, endpoints, forensics, phishing, AI assistant" />

| | What it does |
| :--- | :--- |
| **Scanner** | Checks security headers, TLS and DNS of websites whose ownership you have proven. Runs on demand or on a schedule. Findings become tracked vulnerabilities. |
| **SIEM** | Takes in logs with per-source keys. 15 built-in detection rules, log search and alert triage. |
| **Incidents** | Playbooks, tasks, timeline and due dates. Response actions run only after a second person approves them. |
| **Threat intel** | Looks up addresses, domains, links and file hashes at VirusTotal, AbuseIPDB, OTX and URLhaus. Keeps your own watchlist. |
| **Endpoints** | A small [agent](agent/README.md) for Windows and Linux: health, installed software and sign-in events. |
| **Network** | Ping, TCP and SNMP checks, firewall syslog and NetFlow/IPFIX, collected inside your own network. |
| **Forensics** | Cases, evidence and a custody log in which every entry is chained to the one before, so changes show. |
| **Phishing** | Checks links and emails: SPF, DKIM, DMARC, lookalike domains, redirects and attachments. |
| **AI assistant** | Answers from your organization's own records and names its sources. It cannot change anything. |
| **Reports** | Nine reports with a chosen period, as PDF, CSV or JSON. |

Alerts also reach Slack, Microsoft Teams, signed webhooks and email.

<details>
<summary><b>⌗ The 15 detection rules</b></summary>

<br />

| Rule | Severity | Rule | Severity |
| :--- | :--- | :--- | :--- |
| `brute_force` | high | `flow_scan` | medium |
| `password_spray` | high | `large_outbound_transfer` | medium |
| `brute_force_success` | critical | `ioc_match` | high |
| `admin_granted` | high | `endpoint_offline` | medium |
| `user_created` | low | `network_monitor_down` | high |
| `log_cleared` | critical | `network_interface_down` | medium |
| `dga_domain` | medium | `port_scan` | medium |
| `internal_port_scan` | high | | |

</details>

<img src="docs/assets/divider.svg" width="100%" alt="" />

<h2 id="interface">⬢ Interface</h2>

<img src="docs/assets/overview.jpg" width="100%" alt="Overview with the vulnerabilities, alerts, incidents and devices that need attention" />

<table>
  <tr>
    <td width="50%"><img src="docs/assets/siem.jpg" alt="SIEM with detections marked as demo data" /><br /><sub><b>SIEM</b> · detections and log search</sub></td>
    <td width="50%"><img src="docs/assets/incident.jpg" alt="Incident with stages, tasks from a playbook and a timeline" /><br /><sub><b>Incident</b> · stages, playbook tasks, approvals</sub></td>
  </tr>
  <tr>
    <td><img src="docs/assets/vulnerabilities.jpg" alt="List of vulnerabilities by severity" /><br /><sub><b>Vulnerabilities</b> · tracked until a rescan confirms the fix</sub></td>
    <td><img src="docs/assets/reports.jpg" alt="Nine kinds of report with a preview" /><br /><sub><b>Reports</b> · preview first, then download</sub></td>
  </tr>
</table>

<sub>The screenshots show example data. Eight themes are included: Black and Gold, Dark, Light, System, Dim, High Contrast, Terminal and OLED Black.</sub>

<img src="docs/assets/divider.svg" width="100%" alt="" />

<h2 id="architecture">⬢ Architecture</h2>

<img src="docs/assets/architecture.svg" width="100%" alt="Four stacked 3D layers: website, API, engines and data" />

```mermaid
flowchart LR
    U([Team member]) --> W[Website<br/>React + Vite]
    W -->|/api| A[API<br/>FastAPI]
    G([Agents and<br/>collectors]) -->|own credential| A
    L([Log sources]) -->|ingest key| A
    A --> D[(PostgreSQL)]
    A --> R[(Redis)]
    A -.->|optional| X[Groq · VirusTotal · AbuseIPDB<br/>OTX · URLhaus · Email · Chat]
```

More detail: [system architecture](docs/SYSTEM_ARCHITECTURE.md) · [API](docs/API_DOCUMENTATION.md) · [roadmap](docs/IMPLEMENTATION_ROADMAP.md)

<img src="docs/assets/divider.svg" width="100%" alt="" />

<h2 id="quick-start">⬢ Quick start</h2>

<img src="docs/assets/terminal.svg" width="100%" alt="Terminal: clone the project, copy the settings file and start it with Docker" />

### With Docker

```bash
git clone https://github.com/Mithleshrana450/cyberguard-ai.git
cd cyberguard-ai
cp backend/.env.example .env
docker compose up --build
```

The first start takes a few minutes. When http://localhost:8000/api/v1/ready answers, open **http://localhost:5173** and create an account. No email service is set up yet, so no activation code is sent. On your own computer, activate the account in the database, then sign in:

```bash
docker compose exec db psql -U cyberguard -d cyberguard_ai -c "UPDATE users SET is_verified = true"
```

<details>
<summary><b>⌗ Without Docker</b> (Python 3.12, Node.js 20)</summary>

<br />

**Backend**

```bash
cd backend
python -m venv venv
source venv/bin/activate          # Windows: .\venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp .env.example .env
```

In `backend/.env`, use the light setup without PostgreSQL and Redis:

```env
DATABASE_URL=sqlite:///./cyberguard_local.db
REDIS_URL=memory://
```

```bash
uvicorn app.main:app --reload
```

The API documentation is at http://localhost:8000/api/docs.

**Website**, in a second terminal:

```bash
cd frontend
npm install
npm run dev
```

To activate your first account without an email service, run this in `backend`:

```bash
python -c "import sqlite3; c = sqlite3.connect('cyberguard_local.db'); c.execute('UPDATE users SET is_verified = 1'); c.commit()"
```

</details>

<details>
<summary><b>⌗ Optional integrations</b></summary>

<br />

Without a key, a feature says that it is not set up. It never shows made-up results. Every setting is explained in [`backend/.env.example`](backend/.env.example).

| Setting | Turns on |
| :--- | :--- |
| `AI_API_KEY` | AI assistant and phishing explanations (Groq by default) |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, `URLHAUS_AUTH_KEY` | Reputation lookups |
| `BREVO_API_KEY`, `RESEND_API_KEY` or `SMTP_*` | Emails |
| `TURNSTILE_SECRET_KEY` and `VITE_TURNSTILE_SITE_KEY` | CAPTCHA at sign-up and sign-in |

</details>

### Run the tests

```bash
cd backend
pip install pytest httpx
DATABASE_URL=sqlite:///:memory: REDIS_URL=memory:// pytest -q
```

Browser tests, with the same Python environment active:

```bash
cd frontend
npx playwright install chromium
npm run build
npm run test:e2e
```

<img src="docs/assets/divider.svg" width="100%" alt="" />

<h2 id="security">⬢ Security</h2>

| Layer | Protection |
| :--- | :--- |
| **Tenants** | Every query is limited to one organization. A test calls every API route with another organization's ids. |
| **Roles** | Eight roles, from owner to viewer. Each route names the permission it needs. |
| **Sign-in** | bcrypt, optional two-factor codes, short-lived tokens, refresh tokens in an `HttpOnly` cookie with rotation. |
| **Scanning** | Only verified assets. Internal addresses are blocked, also after redirects. No exploitation. |
| **Abuse** | Rate limits, request size limits and a CAPTCHA. |
| **AI** | Personal data is replaced before it is sent. An owner can switch the assistant off. |
| **Pipeline** | Tests on SQLite and PostgreSQL, bandit, `pip-audit` and `npm audit` on every pull request. |

> [!IMPORTANT]
> CyberGuard AI is **not** antivirus or EDR: it does not block or remove threats on devices. It has been reviewed internally ([findings](docs/SECURITY_AUDIT.md)), but not by an independent penetration tester. Scan only systems you own or may test.

<img src="docs/assets/divider.svg" width="100%" alt="" />

<h2 id="deploy">⬢ Deploy</h2>

| Part | Runs on | Needs at least |
| :--- | :--- | :--- |
| Website | Vercel, folder `frontend` | the backend address in `vercel.json` |
| API | Render, `backend/Dockerfile` (runs the migrations at start) | `DATABASE_URL`, `REDIS_URL`, `SECRET_KEY`, `ENVIRONMENT=production`, `DEBUG=false`, `FRONTEND_URL` |
| Database | Neon PostgreSQL | |

Step by step: [deployment guide](docs/DEPLOYMENT.md)

## ⬢ Contribute

Issues and pull requests are welcome. Fork the project, create a branch, add a test for your change and open a pull request. Please report security problems privately to [techmr236@gmail.com](mailto:techmr236@gmail.com), not in a public issue.

<div align="center">

<img src="docs/assets/divider.svg" width="100%" alt="" />

**Built by [Mithlesh Rana](https://mithleshrana450.github.io/mithleshrana-portfolio/)** · [Connect with me](https://mithleshrana450.github.io/mithleshrana-portfolio/) · [GitHub](https://github.com/Mithleshrana450) · [MIT License](LICENSE)

</div>
