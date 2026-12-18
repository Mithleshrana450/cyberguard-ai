# 🛡️ CyberGuard AI

**An AI-Powered Cybersecurity & Threat Intelligence Platform** — built with clean full-stack architecture featuring JWT authentication with role-based access control (RBAC), passive vulnerability scanning, a Redis-backed brute-force detection SIEM, VirusTotal threat intelligence, digital forensics, phishing heuristics, private-network monitoring, incident management, PDF/CSV reporting, and a context-aware AI security assistant.

<p>
  <img src="https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black" alt="React 18" />
  <img src="https://img.shields.io/badge/Vite-5-646CFF?logo=vite&logoColor=white" alt="Vite" />
  <img src="https://img.shields.io/badge/Tailwind_CSS-3-06B6D4?logo=tailwindcss&logoColor=white" alt="Tailwind CSS" />
  <img src="https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white" alt="PostgreSQL" />
  <img src="https://img.shields.io/badge/Redis-7-DC382D?logo=redis&logoColor=white" alt="Redis" />
  <img src="https://img.shields.io/badge/License-MIT-green.svg" alt="MIT License" />
</p>

---

## 📋 Table of Contents

- [Overview & Modules](#-overview--modules)
- [Tech Stack](#-tech-stack)
- [Screenshots](#-screenshots)
- [Quick Start (Local Development)](#-quick-start-local-development)
- [Docker Compose Setup](#-docker-compose-setup)
- [Deployment (Vercel + Render)](#-deployment-vercel--render)
- [Testing](#-testing)
- [Project Structure](#-project-structure)
- [Security & Responsible Use](#-security--responsible-use)
- [License](#-license)

---

## ✨ Overview & Modules

CyberGuard AI separates thin FastAPI routes from pure, unit-testable security services and pairs them with a dark-mode React SOC workspace:

| Module | Description |
|---|---|
| 🔐 **Authentication & RBAC** | JWT access + refresh tokens (`POST /api/v1/auth/register`, `/login`, `/refresh`, `/logout`, `GET /me`), bcrypt hashing, persistent sessions, and `admin` / `analyst` / `viewer` roles |
| 📊 **Dashboard** | Security posture gauge, real-time threat metrics, trend charts, and recent scan activity |
| 🌐 **Vulnerability Scanner** | Passive security header inspection, TLS certificate checks, `robots.txt` audit, weighted 0–100 scoring, and scan history |
| 📋 **Mini SIEM** | Login event telemetry and Redis-backed brute-force detection with admin-configurable thresholds and deduplicated alerts |
| 🛰️ **Threat Intelligence** | IP, domain, URL, and file-hash reputation lookups via VirusTotal with caching |
| 🔍 **Digital Forensics** | MD5 / SHA-1 / SHA-256 hashing, EXIF metadata extraction (including GPS privacy warnings), and integrity verification |
| 🎣 **Phishing Detection** | Heuristic analysis of suspicious URLs and email indicators with weighted risk scoring and optional AI explanation |
| 🖥️ **Network Monitoring** | Private-IP-only (RFC1918 + loopback) TCP connect device/port discovery enforced server-side |
| 🧠 **AI Security Assistant** | Interactive security assistant grounded in live platform scan, alert, threat-intel, and network telemetry |
| 🚨 **Incidents & Reports** | State-machine incident workflow (`open` → `investigating` → `resolved` → `closed`), investigation notes, PDF audit reports (`reportlab`), and CSV exports |
| ⚙️ **Admin & Analytics** | User management with self-lockout protection, audit logs, configurable SIEM thresholds, and executive KPIs |

---

## 🧰 Tech Stack

- **Frontend:** React 18, Vite, Tailwind CSS, TypeScript / JSX, Lucide Icons, Framer Motion
- **Backend:** Python, FastAPI, SQLAlchemy, Alembic, Pydantic Settings
- **Database & Cache:** PostgreSQL 16 (with SQLite option for lightweight local dev), Redis 7 (with `memory://` fallback for local dev)
- **Auth & Security:** JWT (`python-jose`), bcrypt (`passlib`), strict CORS allowlist
- **Integrations:** VirusTotal API v3, OpenAI API, `reportlab` (PDF generation)
- **Testing & Infra:** `pytest`, FastAPI `TestClient`, Docker & Docker Compose

---

## 📸 Screenshots

> _Add your dashboard screenshots below (or store PNGs in `docs/screenshots/` and update the links):_

- **Login / SOC Authentication:** `![Login Screen](docs/screenshots/login.png)`
- **Security Operations Overview:** `![Dashboard](docs/screenshots/dashboard.png)`
- **Vulnerability Scanner & Mini SIEM:** `![Scanner and SIEM](docs/screenshots/scanner-siem.png)`

---

## 🚀 Quick Start (Local Development)

### Prerequisites
- **Python 3.11+**
- **Node.js 18+** & **npm**
- *(Optional)* PostgreSQL 16 & Redis 7 (or Docker), plus VirusTotal / OpenAI API keys

### 1. Clone the repository

```bash
git clone https://github.com/Mithleshrana450/cyberguard-ai.git
cd cyberguard-ai
```

### 2. Configure and start the Backend (`backend/`)

```bash
cd backend
python -m venv .venv

# Activate virtual environment:
# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements.txt
cp .env.example .env
```

Edit `backend/.env`:
- Set a strong `SECRET_KEY` (e.g. `openssl rand -hex 32`).
- Configure `DATABASE_URL` and `REDIS_URL` for PostgreSQL/Redis, **or** use the lightweight local defaults commented in `backend/.env.example`:
  ```env
  DATABASE_URL=sqlite:///./cyberguard_local.db
  REDIS_URL=memory://
  ```
- *(Optional)* Add `VIRUSTOTAL_API_KEY` and `OPENAI_API_KEY`.

Run database migrations (if using PostgreSQL) and start the API server:

```bash
# If using PostgreSQL:
# alembic upgrade head

uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Backend API & Swagger docs will be available at:
- **API:** http://127.0.0.1:8000
- **Swagger Docs:** http://127.0.0.1:8000/api/docs
- **Health Check:** http://127.0.0.1:8000/api/v1/health

### 3. Configure and start the Frontend (`frontend/`)

Open a new terminal from the project root:

```bash
cd frontend
npm install
cp .env.example .env
```

Ensure `frontend/.env` points to your running backend (`VITE_API_BASE_URL=http://127.0.0.1:8000`), then start Vite:

```bash
npm run dev
```

Open **http://localhost:5173** in your browser.

---

## 🐳 Docker Compose Setup

To run PostgreSQL, Redis, FastAPI, and Vite together via Docker:

```bash
cp backend/.env.example .env
# Edit .env with your SECRET_KEY and optional API keys
docker compose up --build
```

Run migrations on first launch:

```bash
docker compose exec backend alembic upgrade head
```

---

## ☁️ Deployment (Vercel + Render)

### Frontend → Vercel
1. Import the GitHub repository in **Vercel** and set the **Root Directory** to `frontend`.
2. Build command: `npm run build` | Output directory: `dist` (SPA routing is preconfigured via `frontend/vercel.json`).
3. Add environment variable:
   - `VITE_API_BASE_URL=https://your-backend-service.onrender.com`
4. Deploy (or redeploy after updating `VITE_*` variables, since Vite bakes them in at build time).

### Backend → Render
1. Create a **PostgreSQL** database and **Redis** instance on **Render** (or managed equivalents).
2. Create a **Web Service** pointing to `backend/` (using `backend/Dockerfile` or start command `alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port $PORT`).
3. Set environment variables:
   - `DATABASE_URL` (Render Postgres internal/external URL)
   - `REDIS_URL` (Render Redis URL)
   - `SECRET_KEY` (strong random secret)
   - `CORS_ORIGINS=https://your-vercel-app.vercel.app,http://localhost:5173`
   - `VIRUSTOTAL_API_KEY` and `OPENAI_API_KEY` *(optional)*

---

## 🧪 Testing

Run the backend test suite from `backend/`:

```bash
pytest tests/ -v
```

Run the frontend production build check from `frontend/`:

```bash
npm run build
```

---

## 📁 Project Structure

```text
cyberguard-ai/
├── backend/
│   ├── app/
│   │   ├── api/v1/          # FastAPI route handlers
│   │   ├── core/            # Settings, JWT/bcrypt security, Redis client, RBAC deps
│   │   ├── db/              # SQLAlchemy engine, session, base
│   │   ├── models/          # ORM models
│   │   ├── schemas/         # Pydantic request/response schemas
│   │   └── services/        # Business & security analysis logic
│   ├── alembic/             # Database migrations
│   ├── tests/               # pytest suite
│   ├── .env.example
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── api.js           # Fetch client with JWT bearer + 401/refresh handling
│   │   ├── CyberGuardAI.jsx # Unified SOC workspace & JWT auth UI
│   │   ├── components/      # Modular UI components
│   │   ├── context/         # AuthContext
│   │   ├── pages/           # Multi-page views
│   │   └── services/        # Axios API client
│   ├── .env.example
│   ├── Dockerfile
│   ├── package.json
│   └── vercel.json
├── docs/                    # Architecture & per-module API docs
├── docker-compose.yml
├── LICENSE
└── README.md
```

---

## 🔒 Security & Responsible Use

- Passive scanning & threat intelligence modules only inspect public headers, TLS certificates, `robots.txt`, and reputation feeds—no active exploitation.
- Network monitoring enforces a server-side private-IP-only boundary (RFC1918 + loopback) regardless of user role.
- Never commit real `.env` files or API secrets. Only test targets you own or have explicit authorization to assess.

---

## 📄 License

Licensed under the [MIT License](LICENSE) © 2026 Mithlesh Rana.
