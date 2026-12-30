"""The real API for the browser tests, on a new local database. Only the scanned website is a stand-in, so that no
test contacts an outside system. Never used by the deployed app."""
import os
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
os.environ.update(
    DATABASE_URL=f"sqlite:///{Path(folder.name, 'e2e.db').as_posix()}",
    REDIS_URL="memory://",
    ENVIRONMENT="development",
    JOBS_INLINE="false",
    SCHEDULER_INTERVAL_MINUTES="0",
    ADMIN_EMAIL="",
)
backend = Path(__file__).resolve().parents[2] / "backend"
sys.path.insert(0, str(backend))
os.chdir(backend)

import app.models  # noqa: E402,F401
from app.core import net_safety  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.session import SessionLocal, engine  # noqa: E402
from app.main import app as api  # noqa: E402
from app.models.asset import Asset  # noqa: E402
from app.models.user import User  # noqa: E402
from app.services import scanner_service  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from tests.conftest import FakeResponse  # noqa: E402

api.dependency_overrides.clear()


def slow_site(url, **_):
    time.sleep(3)
    return FakeResponse(200, {"Content-Type": "text/html"}, "<html>", url)


net_safety.fetch = slow_site
net_safety.assert_public_host = lambda host: ["93.184.215.14"]
scanner_service.check_tls_certificate = lambda *args, **kwargs: []
scanner_service.check_dns = lambda domain: []

Base.metadata.create_all(engine)
client = TestClient(api)
account = {"email": "e2e@e2e.example.com", "password": "Local-E2E-1234", "full_name": "E2E"}
client.post("/api/v1/auth/register", json=account).raise_for_status()
with SessionLocal() as db:
    db.query(User).update({"is_verified": True})
    db.commit()
login = client.post("/api/v1/auth/login", json=account)
login.raise_for_status()
headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
for path, body in (
    ("assets", {"asset_type": "domain", "identifier": "e2e.example.com", "name": "E2E site"}),
    ("incidents", {"title": "E2E incident", "description": "Made for the browser tests", "severity": "high"}),
):
    client.post(f"/api/v1/{path}", json=body, headers=headers).raise_for_status()
with SessionLocal() as db:
    db.query(Asset).update({
        "verification_status": "verified", "verification_method": "dns_txt", "verified_at": datetime.now(timezone.utc),
    })
    db.commit()

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(api, host="127.0.0.1", port=8124, log_level="warning")
