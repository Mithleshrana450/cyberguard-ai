<div align="center">

<!-- HERO BANNER -->
<img src="https://capsule-render.vercel.app/api?type=waving&color=0:060A12,45:0B1120,100:06B6D4&height=210&section=header&text=CyberGuard%20AI&fontSize=56&fontColor=FFFFFF&fontAlignY=38&desc=Enterprise%20AI-Powered%20SOC%20%26%20Threat%20Intelligence%20Platform&descAlignY=62&descSize=17&animation=fadeIn" width="100%" alt="CyberGuard AI Banner" />

<!-- TYPING SVG -->
<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=18&duration=2800&pause=1000&color=06B6D4&center=true&vCenter=true&width=680&lines=Real-Time+Threat+Intelligence+%26+Mini+SIEM;Automated+OWASP+Vulnerability+Scanning;AI-Assisted+Incident+Response+%26+Forensics;Zero-Trust+Auth+with+Turnstile+%26+Email+OTP" alt="Typing SVG" />
</p>

<!-- STATUS & TECH BADGES -->
<p align="center">
  <a href="https://cyberguard-ai-steel.vercel.app"><img src="https://img.shields.io/badge/LIVE_DEMO-cyberguard--ai--steel.vercel.app-06B6D4?style=for-the-badge&logo=vercel&logoColor=white" alt="Live Demo" /></a>
  <img src="https://img.shields.io/badge/VERSION-2.0.0-10B981?style=for-the-badge&logo=semanticrelease&logoColor=white" alt="Version" />
  <img src="https://img.shields.io/badge/LICENSE-MIT-3B82F6?style=for-the-badge&logo=opensourceinitiative&logoColor=white" alt="License" />
  <img src="https://img.shields.io/badge/SECURITY-ZERO_TRUST-F43F5E?style=for-the-badge&logo=cloudflare&logoColor=white" alt="Security" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/React_18-20232A?style=flat-square&logo=react&logoColor=61DAFB" />
  <img src="https://img.shields.io/badge/Vite-646CFF?style=flat-square&logo=vite&logoColor=white" />
  <img src="https://img.shields.io/badge/Tailwind_CSS-0F172A?style=flat-square&logo=tailwindcss&logoColor=38BDF8" />
  <img src="https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white" />
  <img src="https://img.shields.io/badge/PostgreSQL-316192?style=flat-square&logo=postgresql&logoColor=white" />
  <img src="https://img.shields.io/badge/Redis-DC382D?style=flat-square&logo=redis&logoColor=white" />
  <img src="https://img.shields.io/badge/Groq_AI-F55036?style=flat-square&logo=lightning&logoColor=white" />
  <img src="https://img.shields.io/badge/VirusTotal-394EFF?style=flat-square&logo=virustotal&logoColor=white" />
</p>

<p align="center">
  <a href="#-platform-overview">Overview</a> •
  <a href="#-core-modules">Modules</a> •
  <a href="#-system-architecture">Architecture</a> •
  <a href="#-quick-start">Quick Start</a> •
  <a href="#-deployment">Deployment</a> •
  <a href="#-security-hardening">Security</a>
</p>

</div>

---

## 🌐 Platform Overview

**CyberGuard AI** is a full-stack, multi-theme **Security Operations Center (SOC) & Threat Intelligence SaaS Platform** built to unify vulnerability scanning, live event monitoring, IOC enrichment, digital forensics, phishing analysis, and AI-assisted incident triage inside one cohesive interface.

Designed with enterprise aesthetics inspired by **Linear, Vercel, CrowdStrike, and Grafana**, it replaces fragmented security scripts with a responsive, production-ready workspace featuring a **split-screen auth showcase**, **7 appearance modes**, **JWT authentication with Cloudflare Turnstile CAPTCHA**, **6-digit email OTP verification**, and **self-service password reset**.

> **Live Platform:** [https://cyberguard-ai-steel.vercel.app](https://cyberguard-ai-steel.vercel.app)

### ✨ Latest Platform Highlights

- **Groq-Powered AI Security Assistant:** Migrated to an OpenAI-compatible client driven by `AI_API_KEY`, `AI_BASE_URL` (`https://api.groq.com/openai/v1`), and `AI_MODEL` (`openai/gpt-oss-20b`) for fast triage, remediation guidance, and phishing analysis.
- **7 Appearance Modes:** Switch effortlessly from the top navbar or Settings between **Dark (default)**, **Light**, **System (Auto)**, **Dim**, **High Contrast**, **Terminal (CLI)**, and **OLED Black**—powered by semantic CSS custom properties (`data-theme`) with zero-flash `localStorage` persistence (`cyberguard-theme`).
- **Modern Typography:** Pairs **Inter** (with `tabular-nums` for crisp KPI alignment) with **JetBrains Mono** for raw logs, IP addresses, SHA-256 hashes, code blocks, and Terminal mode.
- **Split-Screen Auth Showcase:** Redesigned responsive login experience presenting the 6 core SOC modules alongside the sign-in form, protected by JWT auth, Cloudflare Turnstile CAPTCHA, and 6-digit SMTP email verification.
- **Self-Service Password Reset:** End-to-end 6-digit recovery code flow (`POST /api/auth/forgot-password` and `POST /api/auth/reset-password`) with anti-enumeration responses, hashed expiring codes (15 min), and automatic refresh-token revocation.

---

## 📸 Interface Preview

### Security Operations Overview
![Security Operations Overview](docs/screenshots/Overview.png)

<table>
  <tr>
    <td width="50%" align="center">
      <b>Website Vulnerability Scanner</b><br/>
      <img src="docs/screenshots/Security_Scanner.png" alt="Website Vulnerability Scanner" width="100%" />
    </td>
    <td width="50%" align="center">
      <b>Mini SIEM</b><br/>
      <img src="docs/screenshots/Mini_SIEM.png" alt="Mini SIEM" width="100%" />
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <b>Threat Intelligence</b><br/>
      <img src="docs/screenshots/Threat_Intelligence.png" alt="Threat Intelligence" width="100%" />
    </td>
    <td width="50%" align="center">
      <b>Digital Forensics Workspace</b><br/>
      <img src="docs/screenshots/Digital_Forensics.png" alt="Digital Forensics Workspace" width="100%" />
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <b>Phishing Detection</b><br/>
      <img src="docs/screenshots/Phising_Detection.png" alt="Phishing Detection" width="100%" />
    </td>
    <td width="50%" align="center">
      <b>Network Monitoring</b><br/>
      <img src="docs/screenshots/Network_monitoring.png" alt="Network Monitoring" width="100%" />
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <b>AI Security Assistant</b><br/>
      <img src="docs/screenshots/AI_Security_Scanner.png" alt="AI Security Assistant" width="100%" />
    </td>
    <td width="50%" align="center">
      <b>Incident Management</b><br/>
      <img src="docs/screenshots/Incident_Management.png" alt="Incident Management" width="100%" />
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <b>Security Reports</b><br/>
      <img src="docs/screenshots/Security_Report.png" alt="Security Reports" width="100%" />
    </td>
    <td width="50%" align="center">
      <b>Security Analytics</b><br/>
      <img src="docs/screenshots/Security_analyics.png" alt="Security Analytics" width="100%" />
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <b>Administration &amp; RBAC</b><br/>
      <img src="docs/screenshots/Administration_.png" alt="Administration and RBAC" width="100%" />
    </td>
    <td width="50%" align="center">
      <b>Platform Settings</b><br/>
      <img src="docs/screenshots/Platform_Settings.png" alt="Platform Settings" width="100%" />
    </td>
  </tr>
</table>

| Module | Capability |
| :--- | :--- |
| **Command Center** | Real-time security posture gauge, threat trend charts, KPIs (`tabular-nums`), and recent scan history |
| **Split-Screen Auth** | Enterprise two-column login showcasing 6 core modules with Cloudflare Turnstile, email OTP & password reset |
| **Theme Engine** | 7 appearance modes (`Dark`, `Light`, `System`, `Dim`, `High Contrast`, `Terminal`, `OLED Black`) |
| **Global Search** | Instant `Cmd / Ctrl + K` command palette to jump across modules and telemetry |

---

## 🧩 Core Modules

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>🛡️ Security Operations Dashboard</h3>
      <ul>
        <li>Interactive radial <b>Security Posture Score</b> gauge</li>
        <li>Time-range trend charts (<code>24H</code> / <code>7D</code> / <code>30D</code>)</li>
        <li>Threat distribution & active incident summaries</li>
        <li>Searchable scan history & one-click JSON/CSV exports</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>🔎 Website Vulnerability Scanner</h3>
      <ul>
        <li>Staged pipeline: DNS Recon, SSL/TLS, Headers, Fuzzing & CVE Match</li>
        <li>Severity classification (<code>Critical</code>, <code>High</code>, <code>Medium</code>, <code>Low</code>)</li>
        <li>Expandable findings with CVSS scores & remediation snippets</li>
        <li>Exportable security reports (JSON / CSV)</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>📡 Mini SIEM (Live Event Stream)</h3>
      <ul>
        <li>Real-time event monitoring with pause/resume toggle</li>
        <li>Severity chips (<code>All</code>, <code>Critical</code>, <code>Warning</code>, <code>Info</code>)</li>
        <li>Source IP & detection rule filtering</li>
        <li>Slide-over <b>Raw JSON Inspector Drawer</b> for deep triage</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>🌍 Threat Intelligence & IOC Lookup</h3>
      <ul>
        <li>IPv4, Domain, and SHA-256 hash reputation analysis</li>
        <li>VirusTotal multi-engine detection ratio visualization</li>
        <li>ASN, organization, and geolocation enrichment</li>
        <li>Active IOC threat feed table</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>🧬 Digital Forensics Workspace</h3>
      <ul>
        <li>Chain-of-custody evidence locker with SHA-256 hashes</li>
        <li>Artifact status tracking (<code>Verified</code>, <code>Analyzed</code>, <code>Quarantined</code>)</li>
        <li>Hex / binary payload inspection view</li>
        <li>Investigation records tied to user accounts</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>🎣 Phishing Detection</h3>
      <ul>
        <li>Dual-mode analysis for suspicious <b>URLs</b> and <b>Emails</b></li>
        <li>Automated phishing risk score radial gauge</li>
        <li>Flags SPF/DKIM mismatches, lookalike domains & urgency cues</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>🌐 Network Monitoring</h3>
      <ul>
        <li>Connected host inventory with IP, role, latency & status</li>
        <li>Live throughput area chart visualization</li>
        <li>Quick action controls for suspicious connections</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>🤖 AI Security Assistant (Groq)</h3>
      <ul>
        <li>OpenAI-compatible SOC copilot powered by <b>Groq</b> (<code>openai/gpt-oss-20b</code>)</li>
        <li>Configurable via <code>AI_API_KEY</code>, <code>AI_BASE_URL</code> &amp; <code>AI_MODEL</code></li>
        <li>Prompt chips for CVE analysis, UFW rules &amp; SSH triage</li>
        <li>Syntax-formatted code blocks with one-click copy</li>
      </ul>
    </td>
  </tr>
</table>

---

## 🏗️ System Architecture

```mermaid
flowchart LR
    A[User / SOC Analyst] --> B[React 18 + Vite Frontend\nVercel]
    B -->|JWT + Turnstile Token| C[FastAPI Backend\nRender]
    C --> D[(PostgreSQL\nNeon DB)]
    C --> E[(Redis Cache\n/ Memory Fallback)]
    C --> F[Cloudflare Turnstile\nSiteverify API]
    C --> G[SMTP / Email API\nOTP & Password Reset]
    C --> H[VirusTotal API\nIOC Enrichment]
    C --> I[Groq API\nAI Security Copilot]
```

---

## ⚡ Quick Start (Local Development)

### Prerequisites
* **Node.js** `>= 18.x` and **npm**
* **Python** `>= 3.10`
* *(Optional)* PostgreSQL & Redis (SQLite + in-memory fallback supported locally)

### 1. Clone the Repository
```bash
git clone https://github.com/Mithleshrana450/cyberguard-ai.git
cd cyberguard-ai
```

### 2. Backend Setup (`backend/`)
```bash
cd backend
python -m venv venv

# Windows (PowerShell)
.\venv\Scripts\Activate.ps1
# macOS / Linux
source venv/bin/activate

pip install -r requirements.txt
cp .env.example .env
```

Edit `backend/.env` with your keys (never commit `.env` to Git):
```env
DATABASE_URL=sqlite:///./cyberguard_local.db
REDIS_URL=memory://
SECRET_KEY=replace_with_a_strong_random_secret
ENVIRONMENT=development
DEBUG=true

# Integrations (Groq OpenAI-compatible AI & VirusTotal)
AI_API_KEY=your_groq_api_key
AI_BASE_URL=https://api.groq.com/openai/v1
AI_MODEL=openai/gpt-oss-20b
VIRUS_TOTAL_API_KEY=your_virustotal_api_key

# Cloudflare Turnstile & Email Verification / Password Reset
TURNSTILE_SECRET_KEY=your_cloudflare_turnstile_secret_key
SMTP_SERVER=smtp.gmail.com
SMTP_PORT=587
SMTP_SENDER=your.email@gmail.com
SMTP_PASSWORD=your_16_char_gmail_app_password
FRONTEND_URL=http://localhost:5173
```

Start the FastAPI server:
```bash
uvicorn main:app --reload
```
API Docs will be available at **`http://127.0.0.1:8000/docs`**.

### 3. Frontend Setup (`frontend/`)
Open a new terminal:
```bash
cd frontend
npm install
cp .env.example .env
```

Edit `frontend/.env`:
```env
# The dev server proxies /api to this backend (the browser stays on localhost:5173,
# so the httpOnly session cookie is first-party - same as production on Vercel).
VITE_API_URL=http://127.0.0.1:8000
VITE_TURNSTILE_SITE_KEY=your_cloudflare_turnstile_site_key
```

Start the Vite dev server:
```bash
npm run dev
```
Open **`http://localhost:5173`** in your browser.

---

## ☁️ Deployment

| Layer | Host | Key Environment Variables |
| :--- | :--- | :--- |
| **Frontend** | **Vercel** | `VITE_TURNSTILE_SITE_KEY` (the API is reached through the `/api` rewrite in `vercel.json`) |
| **Backend** | **Render** | `DATABASE_URL`, `REDIS_URL`, `SECRET_KEY`, `ENVIRONMENT=production`, `DEBUG=false`, `AI_API_KEY`, `AI_BASE_URL`, `AI_MODEL`, `VIRUS_TOTAL_API_KEY`, `TURNSTILE_SECRET_KEY`, `SMTP_SERVER`, `SMTP_PORT`, `SMTP_SENDER`, `SMTP_PASSWORD`, `FRONTEND_URL`, `TRUST_PROXY_HEADERS=true`, `TRUST_VERCEL_FORWARDED_FOR=true` |
| **Database** | **Neon (PostgreSQL)** | Pooled PostgreSQL connection string (`sslmode=require`) |

> **CORS Note:** Ensure your FastAPI `CORSMiddleware` allows both `http://localhost:5173` / `5174` and your live Vercel domain (`https://cyberguard-ai-steel.vercel.app`).

---

## 🔐 Security Hardening

* **Zero-Trust Auth:** Passwords hashed with `bcrypt`, short-lived JWT access tokens + refresh token rotation.
* **Bot Protection:** Server-side **Cloudflare Turnstile** verification enforced on login and signup.
* **Email Verification:** 6-digit expiring OTP codes sent via TLS SMTP (or Brevo/Resend HTTPS API) before activating new accounts.
* **Self-Service Password Reset:** Anti-enumeration `POST /api/auth/forgot-password` and `POST /api/auth/reset-password` flow using SHA-256-hashed 6-digit recovery codes (15-min expiry) that automatically revoke all existing refresh tokens on reset.
* **Secret Hygiene:** All API keys stay strictly on the backend and are excluded via `.gitignore`.

---

## 🤝 Contributing

Contributions, issues, and feature requests are welcome!
1. Fork the repository
2. Create a feature branch (`git checkout -b feature/your-feature`)
3. Commit your changes (`git commit -m "Add your feature"`)
4. Push to the branch (`git push origin feature/your-feature`)
5. Open a Pull Request

---

## 📄 License

Distributed under the **MIT License**. See `LICENSE` for more information.

<div align="center">

**Built with precision by [Mithlesh Rana](https://github.com/Mithleshrana450)**

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:06B6D4,55:0B1120,100:060A12&height=110&section=footer" width="100%" alt="Footer Banner" />

</div>