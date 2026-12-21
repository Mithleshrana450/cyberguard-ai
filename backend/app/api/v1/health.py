"""
Health and readiness endpoints.

- /health  : liveness. The process is up. No dependencies touched, so a
             slow database never causes the orchestrator to kill the API.
- /ready   : readiness. Checks the database (and that migrations are at
             head on PostgreSQL) and Redis. Returns 503 when not ready.
             Exposes no versions, hostnames or error strings.
"""

import logging

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from sqlalchemy import text

logger = logging.getLogger(__name__)

router = APIRouter()


@router.get("/health", tags=["Health"])
def health_check():
    return {
        "status": "ok",
        "service": "CyberGuard AI Backend",
    }


def _check_database() -> tuple[bool, str]:
    from app.db.session import engine

    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            if engine.dialect.name == "postgresql":
                from alembic.config import Config
                from alembic.script import ScriptDirectory
                import os

                ini = os.path.join(os.path.dirname(__file__), "..", "..", "..", "alembic.ini")
                script = ScriptDirectory.from_config(Config(os.path.abspath(ini)))
                head = script.get_current_head()
                current = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
                if current != head:
                    return False, "migrations_pending"
        return True, "ok"
    except Exception as exc:  # noqa: BLE001
        logger.warning("Readiness: database check failed: %s", type(exc).__name__)
        return False, "unavailable"


def _check_redis() -> tuple[bool, str]:
    from app.core.redis_client import redis_client

    try:
        redis_client.ping()
        # _ResilientRedis silently falls back to memory; report that honestly.
        if getattr(redis_client, "_warned", False):
            return True, "degraded_in_memory_fallback"
        if type(redis_client).__name__ == "_InMemoryRedis":
            return True, "in_memory"
        return True, "ok"
    except Exception as exc:  # noqa: BLE001
        logger.warning("Readiness: redis check failed: %s", type(exc).__name__)
        return False, "unavailable"


@router.get("/ready", tags=["Health"])
def readiness_check():
    db_ok, db_state = _check_database()
    redis_ok, redis_state = _check_redis()
    ready = db_ok and redis_ok
    return JSONResponse(
        status_code=200 if ready else 503,
        content={"status": "ready" if ready else "not_ready", "checks": {"database": db_state, "redis": redis_state}},
    )
