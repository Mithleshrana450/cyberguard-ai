"""
FastAPI application entrypoint.

This file's ONLY job is to:
  1. Create the FastAPI app instance.
  2. Wire up middleware (CORS).
  3. Include routers from app/api/.

No business logic lives here - that's the "thin entrypoint" principle.
As we add modules (auth, scanner, SIEM, etc.), each gets its own router
file in app/api/v1/ and gets included below with one line.
"""

from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.core.config import settings
from app.api.v1 import health, auth, dashboard, scanner, siem, threat_intel, forensics, phishing, network, assistant, incidents, reports, admin, analytics

logger = logging.getLogger(__name__)


def _ensure_user_verification_columns(engine) -> None:
    """Safely add email-verification columns to existing SQLite/Postgres user tables."""
    from sqlalchemy import inspect, text

    inspector = inspect(engine)
    if "users" not in inspector.get_table_names():
        return

    existing_cols = {col["name"] for col in inspector.get_columns("users")}
    is_postgres = engine.dialect.name == "postgresql"
    ts_type = "TIMESTAMP WITH TIME ZONE" if is_postgres else "DATETIME"

    with engine.begin() as conn:
        if "is_verified" not in existing_cols:
            # Backfill pre-existing accounts as verified so upgrades never lock out current users.
            conn.execute(text("ALTER TABLE users ADD COLUMN is_verified BOOLEAN NOT NULL DEFAULT TRUE"))
        if "verification_code" not in existing_cols:
            conn.execute(text("ALTER TABLE users ADD COLUMN verification_code VARCHAR(64)"))
        if "verification_expires_at" not in existing_cols:
            conn.execute(text(f"ALTER TABLE users ADD COLUMN verification_expires_at {ts_type}"))
        if "reset_code" not in existing_cols:
            conn.execute(text("ALTER TABLE users ADD COLUMN reset_code VARCHAR(64)"))
        if "reset_expires_at" not in existing_cols:
            conn.execute(text(f"ALTER TABLE users ADD COLUMN reset_expires_at {ts_type}"))


@asynccontextmanager
async def lifespan(_app: FastAPI):
    try:
        import app.models as _models  # noqa: F401
        from app.db.base import Base
        from app.db.session import SessionLocal, engine
        from app.services.platform_settings import seed_default_settings

        Base.metadata.create_all(bind=engine)
        _ensure_user_verification_columns(engine)
        db = SessionLocal()
        try:
            seed_default_settings(db)
            if settings.ADMIN_EMAIL.strip():
                from sqlalchemy import func
                from app.models.user import User, UserRole

                admin_emails = [e.strip().lower() for e in settings.ADMIN_EMAIL.split(",") if e.strip()]
                users_to_promote = (
                    db.query(User)
                    .filter(func.lower(User.email).in_(admin_emails), User.role != UserRole.ADMIN)
                    .all()
                )
                for user in users_to_promote:
                    user.role = UserRole.ADMIN
                if users_to_promote:
                    db.commit()
        finally:
            db.close()
    except Exception as exc:
        logger.warning("Startup DB initialization skipped/failed: %s", exc)
    yield


app = FastAPI(
    title=settings.APP_NAME,
    description="AI-powered Cybersecurity Management Platform",
    version="0.1.0",
    docs_url="/api/docs",       # Swagger UI
    redoc_url="/api/redoc",     # ReDoc alternative UI
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
)

# CORS: without this, the React frontend (running on a different port/origin)
# would be blocked by the browser from calling this API. We restrict allowed
# origins via settings rather than using "*", which is an OWASP-flagged
# misconfiguration in production.
DEFAULT_ALLOWED_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:5174",
    "http://127.0.0.1:5174",
    "https://cyberguard-ai-steel.vercel.app",
]
configured_origins = [o.strip() for o in settings.CORS_ORIGINS.split(",") if o.strip()]
frontend_origin = settings.FRONTEND_URL.strip().rstrip("/")
allowed_origins = list(
    dict.fromkeys([*configured_origins, *DEFAULT_ALLOWED_ORIGINS, *([frontend_origin] if frontend_origin else [])])
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_origin_regex=r"https://cyberguard-ai(-[a-z0-9-]+)?\.vercel\.app",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Routers - each module we build gets one line here.
app.include_router(health.router, prefix="/api/v1")
app.include_router(auth.router, prefix="/api/v1")
app.include_router(auth.router, prefix="/api", include_in_schema=False)
app.include_router(dashboard.router, prefix="/api/v1")
app.include_router(scanner.router, prefix="/api/v1")
app.include_router(siem.router, prefix="/api/v1")
app.include_router(threat_intel.router, prefix="/api/v1")
app.include_router(forensics.router, prefix="/api/v1")
app.include_router(phishing.router, prefix="/api/v1")
app.include_router(network.router, prefix="/api/v1")
app.include_router(assistant.router, prefix="/api/v1")
app.include_router(incidents.router, prefix="/api/v1")
app.include_router(reports.router, prefix="/api/v1")
app.include_router(admin.router, prefix="/api/v1")
app.include_router(analytics.router, prefix="/api/v1")


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, exc: Exception):
    logger.exception("Unhandled server exception: %s", exc)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error. Please check server configuration and logs."},
    )


@app.get("/", tags=["Root"])
def root():
    return {"message": f"{settings.APP_NAME} API is running. See /api/docs for documentation."}
