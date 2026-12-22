"""
CISA Known Exploited Vulnerabilities (KEV) catalog sync (Phase 4.2).

The catalog is public and free (no API key). It is downloaded at most once
a day by the cron tick (or on demand by a platform admin) into `kev_entries`,
then every vulnerability with a CVE id is re-flagged. If the download fails
the previous copy is kept and the error is reported - nothing is invented.
"""

from __future__ import annotations

import logging
from datetime import date, datetime, timedelta, timezone

import requests
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.vulnerability import KevEntry
from app.services.vuln_service import CVE_RE, refresh_kev_flags

logger = logging.getLogger(__name__)
MAX_BYTES = 30 * 1024 * 1024
SYNC_EVERY = timedelta(hours=24)


class KevSyncError(Exception):
    pass


def _date(raw) -> date | None:
    try:
        return date.fromisoformat(str(raw)[:10]) if raw else None
    except ValueError:
        return None


def fetch_catalog(url: str | None = None) -> dict:
    url = url or settings.KEV_FEED_URL
    if not url.startswith("https://"):
        raise KevSyncError("KEV_FEED_URL must be an https URL.")
    try:
        resp = requests.get(url, timeout=30, stream=True, headers={"User-Agent": "CyberGuard-AI/1.0 KEV sync"})
        resp.raise_for_status()
        chunks, size = [], 0
        for chunk in resp.iter_content(65536):
            size += len(chunk)
            if size > MAX_BYTES:
                raise KevSyncError("KEV catalog is larger than expected; refusing to load it.")
            chunks.append(chunk)
        import json

        return json.loads(b"".join(chunks).decode("utf-8"))
    except (requests.RequestException, ValueError) as exc:
        raise KevSyncError(f"Could not download the KEV catalog: {type(exc).__name__}") from exc


def apply_catalog(db: Session, catalog: dict) -> dict:
    items = catalog.get("vulnerabilities")
    if not isinstance(items, list) or not items:
        raise KevSyncError("KEV catalog has no vulnerabilities list.")
    now = datetime.now(timezone.utc)
    existing = {row.cve_id: row for row in db.query(KevEntry)}
    added = 0
    seen = set()
    for item in items:
        cve = str(item.get("cveID", "")).strip().upper()
        if not CVE_RE.match(cve) or cve in seen:
            continue
        seen.add(cve)
        row = existing.get(cve)
        if row is None:
            row = KevEntry(cve_id=cve)
            db.add(row)
            added += 1
        row.vendor = str(item.get("vendorProject", ""))[:200]
        row.product = str(item.get("product", ""))[:200]
        row.name = str(item.get("vulnerabilityName", ""))[:500]
        row.date_added = _date(item.get("dateAdded"))
        row.due_date = _date(item.get("dueDate"))
        row.ransomware_use = str(item.get("knownRansomwareCampaignUse", ""))[:20]
        row.synced_at = now
    removed = 0
    for cve, row in existing.items():
        if cve not in seen:
            db.delete(row)
            removed += 1
    db.commit()
    flagged = refresh_kev_flags(db)
    return {"entries": len(seen), "added": added, "removed": removed, "vulnerabilities_reflagged": flagged}


def last_synced(db: Session) -> datetime | None:
    value = db.query(func.max(KevEntry.synced_at)).scalar()
    if value is not None and value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value


def status_info(db: Session) -> dict:
    return {"entries": db.query(func.count(KevEntry.cve_id)).scalar(), "last_synced_at": last_synced(db),
            "source": settings.KEV_FEED_URL}


def sync(db: Session) -> dict:
    return apply_catalog(db, fetch_catalog())


def sync_if_due(db: Session) -> dict | None:
    last = last_synced(db)
    if last is not None and datetime.now(timezone.utc) - last < SYNC_EVERY:
        return None
    return sync(db)
