"""
Scanner orchestration service.

This is the "glue" layer: it calls the network-fetching code, hands the
raw results to the pure analysis functions in scan_analysis.py and
tls_check.py, and persists everything to the database. Kept separate from
those analysis functions specifically so THIS function can stay untested-
by-unit-tests (it needs a real or heavily mocked network) while the actual
security LOGIC underneath it is fully unit tested.
"""

import json
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
from sqlalchemy.orm import Session

from app.core.net_safety import (
    UnsafeDestinationError, close_response, read_text_capped, safe_get, validate_outbound_url,
)
from app.models.scan import Scan, ScanFinding, ScanStatus
from app.services import scan_analysis
from app.services.dns_check import DnsUnavailable, check_dns
from app.services.tls_check import check_tls_certificate

REQUEST_TIMEOUT = 8  # seconds - a scan that hangs forever is a worse UX than one that fails fast
USER_AGENT = "CyberGuard-AI-Scanner/1.0 (+educational security scanner)"


class ScanCancelled(Exception):
    """Raised by a progress callback to stop the scan."""


def _validate_target_url(target_url: str) -> str:
    """Syntax + SSRF validation. Raises ValueError (mapped to 422 by the route)."""
    target_url = (target_url or "").strip()
    if len(target_url) > 2048:
        raise ValueError("URL is too long (max 2048 characters).")
    try:
        return validate_outbound_url(target_url)
    except UnsafeDestinationError as exc:
        raise ValueError(str(exc)) from exc


def _noop_progress(_pct: int, _msg: str) -> None:
    return None


def run_scan(db: Session, user_id, target_url: str, organization_id=None, asset_id=None, host_allowed=None,
             dns_domain: str | None = None, progress=None) -> Scan:
    """host_allowed: callable(hostname) -> bool; every request (redirects and
    robots.txt included) must stay on hosts the verified asset covers.
    dns_domain: verified domain whose DNS records (SPF/DMARC/CAA/DNSSEC) are checked.
    progress: callable(percent, message) for background jobs. It may raise ScanCancelled."""
    progress = progress or _noop_progress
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
    ran: set[str] = set()

    try:
        progress(10, "Fetching the page")
        # safe_get re-validates every redirect hop against the SSRF guard and
        # only opens the body as a stream.
        certificate_problems = None
        try:
            response, redirects = safe_get(
                target_url, timeout=REQUEST_TIMEOUT, headers={"User-Agent": USER_AGENT}, host_allowed=host_allowed
            )
        except requests.exceptions.SSLError:
            # A page behind a bad certificate is not opened, but the certificate itself is a result.
            certificate_problems = _check_tls(parsed, {}) if parsed.scheme == "https" else []
            if not certificate_problems:
                raise
            all_findings.extend(certificate_problems)
        else:
            headers = dict(response.headers)
            # After redirects the headers belong to the page that answered, not to the address that was entered.
            all_findings.extend(scan_analysis.analyze_headers(headers, response.url if redirects else target_url))
            ran.update({"headers", "https", "disclosure"})

            progress(25, "Detecting technologies")
            html = None
            if _is_html(headers):
                try:
                    html = read_text_capped(response)
                except requests.RequestException:
                    pass  # the page was not read: no evidence either way for checks on its text
            else:
                close_response(response)
                html = ""
            scan.technologies = json.dumps(scan_analysis.detect_technologies(headers, html or ""))
            if html is not None:
                all_findings.extend(scan_analysis.analyze_generator(html))
                ran.add("fingerprint")

        if certificate_problems is None and parsed.scheme == "https":
            progress(40, "Checking the TLS certificate and protocols")
            tls_status: dict = {}
            all_findings.extend(_check_tls(parsed, tls_status))
            ran.update(k for k, v in tls_status.items() if v)

        if dns_domain:
            progress(65, "Checking DNS records (SPF, DMARC, CAA, DNSSEC)")
            try:
                all_findings.extend(check_dns(dns_domain))
                ran.add("dns")
            except DnsUnavailable:
                pass

        progress(80, "Reading robots.txt")
        try:
            if certificate_problems:
                raise requests.exceptions.SSLError()  # it would fail in the same way
            robots_response, _ = safe_get(
                f"{parsed.scheme}://{parsed.netloc}/robots.txt",
                timeout=REQUEST_TIMEOUT,
                headers={"User-Agent": USER_AGENT},
                host_allowed=host_allowed,
            )
            all_findings.extend(
                scan_analysis.analyze_robots_txt(read_text_capped(robots_response), robots_response.status_code)
            )
            ran.add("robots")
        except (requests.RequestException, UnsafeDestinationError):
            # robots.txt is optional/informational - a failure to fetch it
            # shouldn't fail the whole scan.
            pass

        scan.security_score = scan_analysis.compute_security_score(all_findings)
        scan.status = ScanStatus.COMPLETED
        scan.checks_run = ",".join(sorted(ran))

        for f in all_findings:
            db.add(
                ScanFinding(
                    scan_id=scan.id,
                    category=f.category,
                    severity=f.severity,
                    title=f.title,
                    description=f.description,
                    recommendation=f.recommendation,
                    check_id=f.check_id or None,
                    cwe=f.cwe or None,
                )
            )

    except UnsafeDestinationError as exc:
        scan.status = ScanStatus.FAILED
        scan.error_message = f"Blocked: {str(exc)[:480]}"
    except requests.RequestException as exc:
        scan.status = ScanStatus.FAILED
        scan.error_message = f"Could not reach target: {type(exc).__name__}"

    except ScanCancelled:
        scan.status = ScanStatus.FAILED
        scan.error_message = "Cancelled"
        scan.completed_at = datetime.now(timezone.utc)
        db.commit()
        raise

    scan.completed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(scan)
    return scan


def _check_tls(parsed, status: dict) -> list[scan_analysis.Finding]:
    return check_tls_certificate(parsed.hostname, port=parsed.port or 443, status=status)


def _is_html(headers: dict) -> bool:
    ctype = next((str(v) for k, v in headers.items() if k.lower() == "content-type"), "")
    return not ctype or "html" in ctype.lower()
