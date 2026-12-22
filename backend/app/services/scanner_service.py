"""
Scanner orchestration service.

This is the "glue" layer: it calls the network-fetching code, hands the
raw results to the pure analysis functions in scan_analysis.py and
tls_check.py, and persists everything to the database. Kept separate from
those analysis functions specifically so THIS function can stay untested-
by-unit-tests (it needs a real or heavily mocked network) while the actual
security LOGIC underneath it is fully unit tested.
"""

from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
from sqlalchemy.orm import Session

from app.core.net_safety import UnsafeDestinationError, read_text_capped, safe_get, validate_outbound_url
from app.models.scan import Scan, ScanFinding, ScanStatus
from app.services import scan_analysis
from app.services.tls_check import check_tls_certificate

REQUEST_TIMEOUT = 8  # seconds - a scan that hangs forever is a worse UX than one that fails fast
USER_AGENT = "CyberGuard-AI-Scanner/1.0 (+educational security scanner)"


def _validate_target_url(target_url: str) -> str:
    """Syntax + SSRF validation. Raises ValueError (mapped to 422 by the route)."""
    target_url = (target_url or "").strip()
    if len(target_url) > 2048:
        raise ValueError("URL is too long (max 2048 characters).")
    try:
        return validate_outbound_url(target_url)
    except UnsafeDestinationError as exc:
        raise ValueError(str(exc)) from exc


def run_scan(db: Session, user_id, target_url: str, organization_id=None, asset_id=None, host_allowed=None) -> Scan:
    """host_allowed: callable(hostname) -> bool; every request (redirects and
    robots.txt included) must stay on hosts the verified asset covers."""
    target_url = _validate_target_url(target_url)
    parsed = urlparse(target_url)

    scan = Scan(
        user_id=user_id,
        organization_id=organization_id,
        asset_id=asset_id,
        target_url=target_url,
        status=ScanStatus.RUNNING,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    all_findings: list[scan_analysis.Finding] = []

    try:
        # safe_get re-validates every redirect hop against the SSRF guard and
        # only opens the body as a stream - we need headers, not content.
        response, _redirects = safe_get(
            target_url, timeout=REQUEST_TIMEOUT, headers={"User-Agent": USER_AGENT}, host_allowed=host_allowed
        )
        all_findings.extend(scan_analysis.analyze_headers(dict(response.headers), target_url))

        if parsed.scheme == "https":
            all_findings.extend(check_tls_certificate(parsed.hostname))

        try:
            robots_response, _ = safe_get(
                f"{parsed.scheme}://{parsed.netloc}/robots.txt",
                timeout=REQUEST_TIMEOUT,
                headers={"User-Agent": USER_AGENT},
                host_allowed=host_allowed,
            )
            all_findings.extend(
                scan_analysis.analyze_robots_txt(read_text_capped(robots_response), robots_response.status_code)
            )
        except (requests.RequestException, UnsafeDestinationError):
            # robots.txt is optional/informational - a failure to fetch it
            # shouldn't fail the whole scan.
            pass

        scan.security_score = scan_analysis.compute_security_score(all_findings)
        scan.status = ScanStatus.COMPLETED

        for f in all_findings:
            db.add(
                ScanFinding(
                    scan_id=scan.id,
                    category=f.category,
                    severity=f.severity,
                    title=f.title,
                    description=f.description,
                    recommendation=f.recommendation,
                )
            )

    except UnsafeDestinationError as exc:
        scan.status = ScanStatus.FAILED
        scan.error_message = f"Blocked: {str(exc)[:480]}"
    except requests.RequestException as exc:
        scan.status = ScanStatus.FAILED
        scan.error_message = f"Could not reach target: {type(exc).__name__}"

    scan.completed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(scan)
    return scan
