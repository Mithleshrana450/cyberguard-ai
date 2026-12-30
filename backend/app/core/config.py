"""
Centralized application configuration.

Why this file exists:
Hardcoding values like database URLs or secret keys directly in code is a
security anti-pattern (OWASP A05:2021 - Security Misconfiguration). Instead,
we load everything from environment variables via a single Settings object.
This means:
  1. Secrets never get committed to Git.
  2. The same code runs in dev/staging/prod just by changing env vars.
  3. There is ONE place to see every config value the app depends on.
"""

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # --- App metadata ---
    APP_NAME: str = "CyberGuard AI"
    ENVIRONMENT: str = "development"
    DEBUG: bool = False
    FRONTEND_URL: str = "http://localhost:5173"

    # --- Database ---
    DATABASE_URL: str = "postgresql://cyberguard:cyberguard@db:5432/cyberguard_ai"

    # PostgreSQL hides the rows of other organizations from requests (app/core/tenant_barrier.py). Only switch this off
    # for a short time, to find a problem.
    DATABASE_TENANT_BARRIER: bool = True

    # --- Redis ---
    REDIS_URL: str = "redis://redis:6379/0"

    # --- Security (JWT Authentication) ---
    SECRET_KEY: str = "change-me-in-env-file"
    JWT_SECRET: str = ""
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    ADMIN_EMAIL: str = ""

    # --- Cloudflare Turnstile CAPTCHA ---
    TURNSTILE_SECRET_KEY: str = ""

    # --- Email Verification (HTTPS APIs for Render Free Tier + SMTP fallback) ---
    BREVO_API_KEY: str = ""
    RESEND_API_KEY: str = ""
    SMTP_SERVER: str = ""
    SMTP_PORT: int = 587
    SMTP_SENDER: str = ""
    SMTP_PASSWORD: str = ""

    # --- CORS ---
    # Set as a comma-separated string on cloud platforms (Render, Fly, Railway):
    #   CORS_ORIGINS=https://myapp.vercel.app,http://localhost:5173
    # pydantic-settings reads this as a plain str (no JSON parsing).
    # main.py splits it into a list before passing to CORSMiddleware.
    CORS_ORIGINS: str = "http://localhost:5173,http://localhost:5174,https://cyberguard-ai-steel.vercel.app"

    # --- Threat Intelligence (Module 5) ---
    # Free tier key from https://www.virustotal.com/gui/join-us - never
    # commit a real value here. Empty string means the feature will return
    # a clear "not configured" error instead of crashing.
    VIRUSTOTAL_API_KEY: str = ""
    # Phase 4.4: optional reputation providers (each is skipped, and reported as
    # "not configured", when its key is empty; results are never invented).
    ABUSEIPDB_API_KEY: str = ""
    OTX_API_KEY: str = ""
    URLHAUS_AUTH_KEY: str = ""
    # Endpoint agent (Phase 4.5): where users download the agent from (shown in the UI).
    AGENT_DOWNLOAD_URL: str = "https://github.com/Mithleshrana450/cyberguard-ai/tree/main/agent"

    # --- AI Security Assistant / Phishing Detection (Groq / OpenAI-compatible) ---
    # Uses Groq by default; falls back to OPENAI_API_KEY only if AI_API_KEY is unset.
    AI_API_KEY: str = ""
    AI_BASE_URL: str = "https://api.groq.com/openai/v1"
    AI_MODEL: str = "openai/gpt-oss-20b"
    OPENAI_API_KEY: str = ""
    # AI requests per organization and day (UTC). Groq's free plan allows 100 a day for the whole platform.
    AI_DAILY_LIMIT: int = 20

    # --- Session / token lifetimes ---
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # --- Refresh-token cookie (Phase 2b, CG-08) ---
    # The refresh token lives ONLY in an httpOnly cookie (never in JS-readable
    # storage). The production frontend reaches the API through a same-origin
    # Vercel rewrite (/api/* -> Render), so the cookie is first-party and
    # SameSite=Lax works in every browser. Use "none" only if the browser must
    # call the API cross-site (then Secure is forced and third-party cookie
    # blocking, e.g. Safari, will log users out).
    REFRESH_COOKIE_NAME: str = "cg_refresh"
    REFRESH_COOKIE_SAMESITE: str = "lax"
    # None = automatic: Secure in production or when SameSite=none.
    REFRESH_COOKIE_SECURE: bool | None = None
    # Sent only to the auth endpoints that need it (refresh / logout).
    REFRESH_COOKIE_PATH: str = "/api/v1/auth"

    # --- Hardening (Phase 2) ---
    # Expose Swagger/ReDoc/OpenAPI in production only when explicitly enabled.
    EXPOSE_API_DOCS: bool = False
    # Optional regex for extra CORS origins (e.g. Vercel previews for YOUR team
    # scope only). Empty by default - list origins explicitly in CORS_ORIGINS.
    CORS_ORIGIN_REGEX: str = ""
    # Trust X-Forwarded-For for the client IP. Enable only behind a proxy you
    # control (Render / Cloudflare), otherwise clients can spoof their IP.
    TRUST_PROXY_HEADERS: bool = False
    # Phase 2b: the production frontend proxies /api/* through Vercel, so the
    # network peer is a shared Vercel egress IP. Vercel overwrites
    # X-Vercel-Forwarded-For with the real client IP; enable this (together
    # with TRUST_PROXY_HEADERS) to key rate limits on it. A client calling the
    # API directly could forge the header, so a second, looser per-network
    # limit (x PROXY_NETWORK_LIMIT_MULTIPLIER) still applies to the real peer.
    TRUST_VERCEL_FORWARDED_FOR: bool = False

    # Phase 4.1 background jobs. Jobs run in an in-process thread pool (works
    # on a single free-tier Render web instance). JOBS_INLINE runs them
    # synchronously inside the request (tests only).
    JOB_WORKERS: int = 2
    JOBS_INLINE: bool = False
    MAX_ACTIVE_JOBS_PER_ORG: int = 5
    # Due scheduled scans, clean-up and reminders start by themselves this often while the API is awake. 0 = only the
    # cron endpoint below. A short interval keeps a database that sleeps when idle (Neon) awake.
    SCHEDULER_INTERVAL_MINUTES: int = 15
    # Shared secret for POST /api/v1/internal/cron/tick (scheduled scans, KEV
    # sync, cleanup). Empty = endpoint disabled. Call it from any scheduler,
    # e.g. the GitHub Actions workflow .github/workflows/cron-tick.yml.
    CRON_SECRET: str = ""
    KEV_FEED_URL: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    JOB_RETENTION_DAYS: int = 30
    PROXY_NETWORK_LIMIT_MULTIPLIER: int = 10
    # Server-side TCP sweeps probe the API host's own network, not the
    # customer's. Off by default; Phase 4 moves sweeps to enrolled collectors.
    ALLOW_SERVER_SIDE_NETWORK_SCAN: bool = False
    # Max failed OTP attempts (email verification / password reset) per code.
    OTP_MAX_ATTEMPTS: int = 5
    # Disable the Redis rate limiter (tests / local debugging only).
    RATE_LIMIT_ENABLED: bool = True

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT.strip().lower() == "production"

    @property
    def refresh_cookie_samesite(self) -> str:
        value = self.REFRESH_COOKIE_SAMESITE.strip().lower()
        return value if value in ("lax", "strict", "none") else "lax"

    @property
    def refresh_cookie_secure(self) -> bool:
        if self.refresh_cookie_samesite == "none":
            return True  # browsers reject SameSite=None without Secure
        if self.REFRESH_COOKIE_SECURE is not None:
            return self.REFRESH_COOKIE_SECURE
        return self.is_production

    @model_validator(mode="after")
    def _fallback_jwt_secret(self) -> "Settings":
        if self.SECRET_KEY == "change-me-in-env-file" and self.JWT_SECRET.strip():
            self.SECRET_KEY = self.JWT_SECRET.strip()
        return self


_PLACEHOLDER_SECRETS = {
    "change-me-in-env-file",
    "replace-with-a-strong-random-jwt-secret",
    "secret",
    "changeme",
}


def validate_production_settings(s: "Settings") -> list[str]:
    """Return a list of fatal misconfigurations for a production deployment.

    Called at startup; a non-empty list aborts boot in production so the
    service never runs with a forgeable JWT secret or debug enabled.
    """
    if not s.is_production:
        return []
    problems: list[str] = []
    secret = (s.SECRET_KEY or "").strip()
    if secret in _PLACEHOLDER_SECRETS or len(secret) < 32:
        problems.append("SECRET_KEY/JWT_SECRET must be set to a random value of at least 32 characters.")
    if s.DEBUG:
        problems.append("DEBUG must be false in production.")
    if s.DATABASE_URL.startswith("sqlite"):
        problems.append("SQLite is not supported in production; set DATABASE_URL to PostgreSQL.")
    return problems


# Instantiated once, imported everywhere else. This is the "Singleton" pattern -
# every module that needs config imports this same `settings` object instead of
# re-reading environment variables repeatedly.
settings = Settings()
