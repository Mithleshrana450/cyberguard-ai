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
    DEBUG: bool = True
    FRONTEND_URL: str = "http://localhost:5173"

    # --- Database ---
    DATABASE_URL: str = "postgresql://cyberguard:cyberguard@db:5432/cyberguard_ai"

    # --- Redis ---
    REDIS_URL: str = "redis://redis:6379/0"

    # --- Security (JWT Authentication) ---
    SECRET_KEY: str = "change-me-in-env-file"
    JWT_SECRET: str = ""
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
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

    # --- AI Security Assistant / Phishing Detection (Groq / OpenAI-compatible) ---
    # Uses Groq by default; falls back to OPENAI_API_KEY only if AI_API_KEY is unset.
    AI_API_KEY: str = ""
    AI_BASE_URL: str = "https://api.groq.com/openai/v1"
    AI_MODEL: str = "openai/gpt-oss-20b"
    OPENAI_API_KEY: str = ""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    @model_validator(mode="after")
    def _fallback_jwt_secret(self) -> "Settings":
        if self.SECRET_KEY == "change-me-in-env-file" and self.JWT_SECRET.strip():
            self.SECRET_KEY = self.JWT_SECRET.strip()
        return self


# Instantiated once, imported everywhere else. This is the "Singleton" pattern -
# every module that needs config imports this same `settings` object instead of
# re-reading environment variables repeatedly.
settings = Settings()
