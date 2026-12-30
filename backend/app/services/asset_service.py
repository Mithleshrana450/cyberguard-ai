"""
Asset Intelligence service: CRUD, CSV import, ownership verification, the
scanner authorization gate and risk recalculation.

Security rules (docs/SECURITY_AUDIT.md CG-24):
  * every query is tenant-scoped (organization_id from TenantContext);
  * active scans require an ACTIVE asset of the caller's organization whose
    ownership was verified within VERIFICATION_MAX_AGE_DAYS, plus an explicit
    authorization confirmation from the user - recorded in the audit log;
  * HTTP-file verification follows NO redirects (an open redirect on a
    third-party site must not let anyone verify that site), and both checks
    go through the SSRF guard / public DNS only.
"""

from __future__ import annotations

import csv
import io
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import requests
from fastapi import HTTPException, status
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.net_safety import UnsafeDestinationError, close_response, read_text_capped, safe_get
from app.core.tenancy import TenantContext, get_owned_or_404
from app.models.asset import (
    HOST_TYPES,
    VERIFIABLE_TYPES,
    Asset,
    AssetEnvironment,
    AssetHistory,
    AssetStatus,
    AssetType,
    AssetVerification,
    ChallengeStatus,
    VerificationMethod,
    VerificationStatus,
)
from app.models.organization import Department, MemberStatus, OrganizationMember
from app.models.scan import Scan, ScanFinding, ScanStatus
from app.services.asset_analysis import (
    InvalidAssetError,
    compute_asset_risk,
    host_is_covered,
    normalize_identifier,
    normalize_tags,
)
from app.services.audit_log import record_audit_log

VERIFICATION_MAX_AGE_DAYS = 90
CHALLENGE_TTL_DAYS = 7
MAX_CHECK_ATTEMPTS = 20
MAX_ASSETS_PER_ORG = 5000
CSV_MAX_BYTES = 256 * 1024
CSV_MAX_ROWS = 500
DNS_RECORD_PREFIX = "_cyberguard-verification"
TOKEN_PREFIX = "cyberguard-verification="
WELL_KNOWN_PATH = "/.well-known/cyberguard-verification.txt"
CHECK_TIMEOUT = 6
USER_AGENT = "CyberGuard-AI-Verifier/1.0"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def _history(db: Session, ctx: TenantContext, asset: Asset, event: str, details: str = "") -> None:
    db.add(AssetHistory(organization_id=ctx.org_id, asset_id=asset.id, actor_id=ctx.user_id, event=event,
                        details=details[:2000]))


def _audit(db: Session, ctx: TenantContext, action: str, details: str) -> None:
    record_audit_log(db, ctx.user_id, action, details=details[:2000], organization_id=ctx.org_id, commit=False)


def verification_is_current(asset: Asset) -> bool:
    verified_at = _aware(asset.verified_at)
    return (
        asset.verification_status == VerificationStatus.VERIFIED
        and verified_at is not None
        and verified_at > _now() - timedelta(days=VERIFICATION_MAX_AGE_DAYS)
    )


# --------------------------------------------------------------------------
# validation helpers
# --------------------------------------------------------------------------

def _check_department(db: Session, ctx: TenantContext, department_id) -> uuid.UUID | None:
    if department_id is None:
        return None
    dept = db.query(Department).filter(Department.id == department_id,
                                       Department.organization_id == ctx.org_id).first()
    if dept is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Department not found in this organization.")
    return dept.id


def _check_owner(db: Session, ctx: TenantContext, owner_user_id) -> uuid.UUID | None:
    if owner_user_id is None:
        return None
    member = (
        db.query(OrganizationMember)
        .filter(OrganizationMember.organization_id == ctx.org_id, OrganizationMember.user_id == owner_user_id,
                OrganizationMember.status == MemberStatus.ACTIVE)
        .first()
    )
    if member is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Asset owner must be an active member of this organization.")
    return owner_user_id


def _normalize_or_422(asset_type: AssetType, identifier: str) -> tuple[str, str | None]:
    try:
        return normalize_identifier(asset_type, identifier)
    except InvalidAssetError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))


def _tags_or_422(tags) -> str:
    try:
        return normalize_tags(tags)
    except InvalidAssetError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))


def _assert_capacity(db: Session, ctx: TenantContext, adding: int = 1) -> None:
    count = db.query(func.count(Asset.id)).filter(Asset.organization_id == ctx.org_id).scalar()
    if count + adding > MAX_ASSETS_PER_ORG:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"An organization can hold at most {MAX_ASSETS_PER_ORG} assets.")
    from app.services import plan_service  # local import: plan_service imports the Asset model

    plan_service.assert_can_add_assets(db, ctx.org_id, adding)


def _duplicate(db: Session, ctx: TenantContext, asset_type: AssetType, identifier: str, exclude_id=None):
    q = db.query(Asset).filter(Asset.organization_id == ctx.org_id, Asset.asset_type == asset_type,
                               Asset.identifier == identifier)
    if exclude_id is not None:
        q = q.filter(Asset.id != exclude_id)
    return q.first()


# --------------------------------------------------------------------------
# CRUD
# --------------------------------------------------------------------------

def list_assets(db: Session, ctx: TenantContext, *, asset_type=None, verification=None, status_=None,
                search: str | None = None, limit: int = 200) -> list[Asset]:
    q = db.query(Asset).filter(Asset.organization_id == ctx.org_id)
    if asset_type:
        q = q.filter(Asset.asset_type == asset_type)
    if verification:
        q = q.filter(Asset.verification_status == verification)
    if status_:
        q = q.filter(Asset.status == status_)
    if search:
        like = f"%{search.strip().lower()[:100]}%"
        q = q.filter(func.lower(Asset.name).like(like) | func.lower(Asset.identifier).like(like)
                     | func.lower(Asset.tags).like(like))
    return q.order_by(Asset.criticality.desc(), Asset.name.asc()).limit(limit).all()


def create_asset(db: Session, ctx: TenantContext, data: dict, *, commit: bool = True) -> Asset:
    asset_type = AssetType(data["asset_type"])
    identifier, hostname = _normalize_or_422(asset_type, data["identifier"])
    if _duplicate(db, ctx, asset_type, identifier):
        raise HTTPException(status.HTTP_409_CONFLICT, f"An asset of type {asset_type.value} '{identifier}' already exists.")
    _assert_capacity(db, ctx)

    asset = Asset(
        organization_id=ctx.org_id,
        name=(data.get("name") or identifier).strip()[:255],
        asset_type=asset_type,
        identifier=identifier,
        hostname=hostname,
        environment=AssetEnvironment(data.get("environment") or AssetEnvironment.PRODUCTION),
        criticality=int(data.get("criticality") or 3),
        status=AssetStatus(data.get("status") or AssetStatus.ACTIVE),
        tags=_tags_or_422(data.get("tags")),
        description=(data.get("description") or "")[:5000],
        department_id=_check_department(db, ctx, data.get("department_id")),
        owner_user_id=_check_owner(db, ctx, data.get("owner_user_id")),
        verification_status=VerificationStatus.UNVERIFIED,
        created_by=ctx.user_id,
    )
    db.add(asset)
    db.flush()
    _history(db, ctx, asset, "created", f"{asset_type.value} {identifier}")
    _audit(db, ctx, "asset.created", f"{asset_type.value} {identifier}")
    if commit:
        db.commit()
        db.refresh(asset)
    return asset


_IDENTITY_FIELDS = {"asset_type", "identifier"}


def update_asset(db: Session, ctx: TenantContext, asset_id, changes: dict) -> Asset:
    asset = get_owned_or_404(db, Asset, asset_id, ctx, "Asset")
    applied: list[str] = []

    if changes.get("identifier") is not None or changes.get("asset_type") is not None:
        new_type = AssetType(changes.get("asset_type") or asset.asset_type)
        identifier, hostname = _normalize_or_422(new_type, changes.get("identifier") or asset.identifier)
        if (new_type, identifier) != (asset.asset_type, asset.identifier):
            if _duplicate(db, ctx, new_type, identifier, exclude_id=asset.id):
                raise HTTPException(status.HTTP_409_CONFLICT, "Another asset already has this identifier.")
            applied.append(f"identifier: {asset.identifier} -> {identifier}")
            asset.asset_type, asset.identifier, asset.hostname = new_type, identifier, hostname
            # A changed identity invalidates any proof of ownership.
            if asset.verification_status != VerificationStatus.UNVERIFIED:
                asset.verification_status = VerificationStatus.UNVERIFIED
                asset.verification_method = None
                asset.verified_at = None
                applied.append("verification reset")
            _supersede_challenges(db, asset)

    simple = {
        "name": lambda v: v.strip()[:255],
        "environment": AssetEnvironment,
        "criticality": int,
        "status": AssetStatus,
        "description": lambda v: v[:5000],
    }
    for field, conv in simple.items():
        if field in changes and changes[field] is not None:
            value = conv(changes[field])
            if getattr(asset, field) != value:
                applied.append(f"{field}")
                setattr(asset, field, value)
    if "tags" in changes and changes["tags"] is not None:
        tags = _tags_or_422(changes["tags"])
        if tags != asset.tags:
            asset.tags = tags
            applied.append("tags")
    if changes.get("clear_department"):
        asset.department_id = None
        applied.append("department cleared")
    elif changes.get("department_id") is not None:
        asset.department_id = _check_department(db, ctx, changes["department_id"])
        applied.append("department")
    if changes.get("clear_owner"):
        asset.owner_user_id = None
        applied.append("owner cleared")
    elif changes.get("owner_user_id") is not None:
        asset.owner_user_id = _check_owner(db, ctx, changes["owner_user_id"])
        applied.append("owner")

    if applied:
        _recompute_risk(db, asset)
        _history(db, ctx, asset, "updated", "; ".join(applied))
        _audit(db, ctx, "asset.updated", f"{asset.identifier}: {'; '.join(applied)}")
    db.commit()
    db.refresh(asset)
    return asset


def delete_asset(db: Session, ctx: TenantContext, asset_id) -> None:
    asset = get_owned_or_404(db, Asset, asset_id, ctx, "Asset")
    _audit(db, ctx, "asset.deleted", f"{asset.asset_type.value} {asset.identifier}")
    db.query(Scan).filter(Scan.asset_id == asset.id).update({"asset_id": None}, synchronize_session=False)
    db.delete(asset)
    db.commit()


def asset_history(db: Session, ctx: TenantContext, asset_id, limit: int = 200) -> list[AssetHistory]:
    asset = get_owned_or_404(db, Asset, asset_id, ctx, "Asset")
    return (
        db.query(AssetHistory)
        .filter(AssetHistory.asset_id == asset.id, AssetHistory.organization_id == ctx.org_id)
        .order_by(AssetHistory.created_at.desc())
        .limit(limit)
        .all()
    )


# --------------------------------------------------------------------------
# CSV import
# --------------------------------------------------------------------------

CSV_COLUMNS = ("name", "asset_type", "identifier", "environment", "criticality", "tags", "description")


def import_csv(db: Session, ctx: TenantContext, raw: bytes, dry_run: bool = False) -> dict:
    if len(raw) > CSV_MAX_BYTES:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, f"CSV must be at most {CSV_MAX_BYTES // 1024} KB.")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "CSV must be UTF-8 encoded.")

    reader = csv.DictReader(io.StringIO(text))
    headers = [h.strip().lower() for h in (reader.fieldnames or [])]
    missing = [c for c in ("asset_type", "identifier") if c not in headers]
    if missing:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            f"CSV is missing required column(s): {', '.join(missing)}. "
                            f"Supported columns: {', '.join(CSV_COLUMNS)}.")

    created, errors, seen = [], [], set()
    rows = list(reader)
    if len(rows) > CSV_MAX_ROWS:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"CSV may contain at most {CSV_MAX_ROWS} rows.")
    valid: list[dict] = []

    for index, row in enumerate(rows, start=2):  # row 1 is the header
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items() if k}
        try:
            try:
                asset_type = AssetType(row.get("asset_type", "").lower())
            except ValueError:
                raise InvalidAssetError(f"Unknown asset_type '{row.get('asset_type')}'.")
            identifier, _ = normalize_identifier(asset_type, row.get("identifier", ""))
            env = row.get("environment", "").lower() or "production"
            if env not in {e.value for e in AssetEnvironment}:
                raise InvalidAssetError(f"Unknown environment '{env}'.")
            crit_raw = row.get("criticality") or "3"
            if not crit_raw.isdigit() or not 1 <= int(crit_raw) <= 5:
                raise InvalidAssetError("criticality must be a whole number from 1 to 5.")
            tags = normalize_tags(row.get("tags"))
            key = (asset_type, identifier)
            if key in seen or _duplicate(db, ctx, asset_type, identifier):
                raise InvalidAssetError(f"Duplicate asset {asset_type.value} '{identifier}'.")
            seen.add(key)
            data = {"name": row.get("name") or identifier, "asset_type": asset_type, "identifier": identifier,
                    "environment": env, "criticality": int(crit_raw), "tags": tags,
                    "description": row.get("description", "")}
            valid.append(data)
            created.append({"row": index, "identifier": identifier, "asset_type": asset_type.value})
        except (InvalidAssetError, HTTPException) as exc:
            errors.append({"row": index, "error": exc.detail if isinstance(exc, HTTPException) else str(exc)})

    # Capacity (hard cap + plan limit) is checked once, for the valid rows only.
    if created:
        _assert_capacity(db, ctx, adding=len(created))
    if not dry_run:
        for data in valid:
            create_asset(db, ctx, data, commit=False)
    if not dry_run and created:
        _audit(db, ctx, "asset.imported", f"{len(created)} asset(s) from CSV, {len(errors)} row error(s)")
        db.commit()
    else:
        db.rollback()
    return {"dry_run": dry_run, "created": len(created), "rows": created, "errors": errors}


# --------------------------------------------------------------------------
# ownership verification
# --------------------------------------------------------------------------

def _supersede_challenges(db: Session, asset: Asset) -> None:
    db.query(AssetVerification).filter(
        AssetVerification.asset_id == asset.id, AssetVerification.status == ChallengeStatus.PENDING
    ).update({"status": ChallengeStatus.SUPERSEDED}, synchronize_session=False)


def challenge_instructions(asset: Asset, challenge: AssetVerification) -> dict:
    value = f"{TOKEN_PREFIX}{challenge.token}"
    if challenge.method == VerificationMethod.DNS_TXT:
        return {
            "record_type": "TXT",
            "record_name": f"{DNS_RECORD_PREFIX}.{asset.hostname}",
            "record_value": value,
            "covers": f"{asset.hostname} and all of its subdomains" if asset.asset_type == AssetType.DOMAIN
            else asset.hostname,
        }
    return {
        "file_url": f"https://{asset.hostname}{WELL_KNOWN_PATH}",
        "file_contents": value,
        "covers": f"{asset.hostname} only",
        "note": "Served over HTTPS (HTTP is tried as a fallback). Redirects are not followed.",
    }


def start_verification(db: Session, ctx: TenantContext, asset_id, method: VerificationMethod):
    asset = get_owned_or_404(db, Asset, asset_id, ctx, "Asset")
    if asset.asset_type not in VERIFIABLE_TYPES or not asset.hostname:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            f"Ownership verification is not available for {asset.asset_type.value} assets. "
                            "They are tracked in the inventory but cannot be actively scanned.")
    if method == VerificationMethod.DNS_TXT and asset.asset_type not in HOST_TYPES:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "DNS verification needs a hostname. Use the HTTP file method.")
    if asset.status == AssetStatus.DECOMMISSIONED:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Decommissioned assets cannot be verified.")

    _supersede_challenges(db, asset)
    challenge = AssetVerification(
        organization_id=ctx.org_id, asset_id=asset.id, method=method, token=secrets.token_urlsafe(24),
        created_by=ctx.user_id, expires_at=_now() + timedelta(days=CHALLENGE_TTL_DAYS),
    )
    db.add(challenge)
    if asset.verification_status != VerificationStatus.VERIFIED:
        asset.verification_status = VerificationStatus.PENDING
    _history(db, ctx, asset, "verification.started", method.value)
    _audit(db, ctx, "asset.verification_started", f"{asset.identifier} via {method.value}")
    db.commit()
    db.refresh(challenge)
    db.refresh(asset)
    return asset, challenge


def _resolve_txt(name: str) -> list[str]:
    """TXT strings for a name via public DNS. Separate function so tests can
    replace it without touching the network."""
    import dns.exception
    import dns.resolver

    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=CHECK_TIMEOUT)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.resolver.NoNameservers, dns.exception.Timeout) as exc:
        raise LookupError(f"DNS lookup failed ({type(exc).__name__}). Try again in a few minutes.")
    values = []
    for rdata in answers:
        values.append(b"".join(rdata.strings).decode("utf-8", "replace").strip())
    return values


def _fetch_well_known(host: str) -> str:
    """Fetch the verification file; https first, then http. No redirects."""
    last_error = "The verification file was not found."
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}{WELL_KNOWN_PATH}"
        try:
            response, _ = safe_get(url, timeout=CHECK_TIMEOUT, headers={"User-Agent": USER_AGENT}, max_redirects=0,
                                   total=2 * CHECK_TIMEOUT)
            if response.status_code == 200:
                return read_text_capped(response, max_bytes=4096)
            close_response(response)
        except UnsafeDestinationError as exc:
            if "redirect" in str(exc).lower():
                last_error = f"{url} redirected. Redirects are not followed for verification; serve the file directly."
                continue
            raise LookupError(f"Blocked: {exc}")
        except requests.RequestException as exc:
            last_error = f"Could not reach {url} ({type(exc).__name__})."
            continue
        last_error = f"{url} returned HTTP {response.status_code}."
    raise LookupError(last_error)


def check_verification(db: Session, ctx: TenantContext, asset_id):
    asset = get_owned_or_404(db, Asset, asset_id, ctx, "Asset")
    challenge = (
        db.query(AssetVerification)
        .filter(AssetVerification.asset_id == asset.id, AssetVerification.organization_id == ctx.org_id,
                AssetVerification.status == ChallengeStatus.PENDING)
        .order_by(AssetVerification.created_at.desc())
        .first()
    )
    if challenge is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "No pending verification. Start a verification first.")
    if _aware(challenge.expires_at) < _now():
        challenge.status = ChallengeStatus.EXPIRED
        db.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "This verification challenge expired. Start a new one.")
    if challenge.attempts >= MAX_CHECK_ATTEMPTS:
        challenge.status = ChallengeStatus.FAILED
        db.commit()
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many checks for this challenge. Start a new one.")

    challenge.attempts += 1
    challenge.last_checked_at = _now()
    expected = f"{TOKEN_PREFIX}{challenge.token}"
    try:
        if challenge.method == VerificationMethod.DNS_TXT:
            found = expected in _resolve_txt(f"{DNS_RECORD_PREFIX}.{asset.hostname}")
            if not found:
                raise LookupError(f"TXT record {DNS_RECORD_PREFIX}.{asset.hostname} with the expected value was not "
                                  "found. DNS changes can take a few minutes to propagate.")
        else:
            body = _fetch_well_known(asset.hostname)
            lines = {line.strip() for line in body.splitlines()}
            if expected not in lines and challenge.token not in lines:
                raise LookupError("The verification file was found but does not contain the expected value.")
    except LookupError as exc:
        challenge.last_error = str(exc)[:1000]
        _history(db, ctx, asset, "verification.failed", challenge.last_error)
        db.commit()
        db.refresh(asset)
        return asset, challenge, False

    challenge.status = ChallengeStatus.VERIFIED
    challenge.verified_at = _now()
    challenge.last_error = None
    asset.verification_status = VerificationStatus.VERIFIED
    asset.verification_method = challenge.method
    asset.verified_at = challenge.verified_at
    _history(db, ctx, asset, "verification.succeeded", challenge.method.value)
    _audit(db, ctx, "asset.verified", f"{asset.identifier} via {challenge.method.value}")
    db.commit()
    db.refresh(asset)
    return asset, challenge, True


def revoke_verification(db: Session, ctx: TenantContext, asset_id) -> Asset:
    asset = get_owned_or_404(db, Asset, asset_id, ctx, "Asset")
    _supersede_challenges(db, asset)
    asset.verification_status = VerificationStatus.UNVERIFIED
    asset.verification_method = None
    asset.verified_at = None
    _history(db, ctx, asset, "verification.revoked", "")
    _audit(db, ctx, "asset.verification_revoked", asset.identifier)
    db.commit()
    db.refresh(asset)
    return asset


def pending_challenge(db: Session, ctx: TenantContext, asset: Asset) -> AssetVerification | None:
    return (
        db.query(AssetVerification)
        .filter(AssetVerification.asset_id == asset.id, AssetVerification.organization_id == ctx.org_id,
                AssetVerification.status == ChallengeStatus.PENDING)
        .order_by(AssetVerification.created_at.desc())
        .first()
    )


# --------------------------------------------------------------------------
# scanner gate + risk
# --------------------------------------------------------------------------

def authorize_scan_target(db: Session, ctx: TenantContext, target_url: str, asset_id,
                          authorization_confirmed: bool) -> Asset:
    """Raise unless target_url may be actively scanned by this organization."""
    if not authorization_confirmed:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "Confirm that you are authorized to perform security testing on this asset.")
    if asset_id is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "Choose a verified asset to scan. Add and verify assets under Assets first.")
    asset = get_owned_or_404(db, Asset, asset_id, ctx, "Asset")
    if asset.status != AssetStatus.ACTIVE:
        raise HTTPException(status.HTTP_403_FORBIDDEN, f"Asset '{asset.name}' is {asset.status.value}; only active assets can be scanned.")
    if asset.verification_status != VerificationStatus.VERIFIED:
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            f"Asset '{asset.name}' is not verified. Verify ownership before scanning it.")
    if not verification_is_current(asset):
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            f"Ownership verification for '{asset.name}' is older than {VERIFICATION_MAX_AGE_DAYS} days. "
                            "Re-verify the asset before scanning.")
    host = (urlparse(target_url).hostname or "").lower()
    if not host_is_covered(host, asset.hostname, asset.asset_type, asset.verification_method):
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            f"Target host '{host}' is not covered by the verified asset '{asset.identifier}'.")
    return asset


def _recompute_risk(db: Session, asset: Asset) -> None:
    latest = (
        db.query(Scan)
        .filter(Scan.asset_id == asset.id, Scan.organization_id == asset.organization_id,
                Scan.status == ScanStatus.COMPLETED)
        .order_by(Scan.completed_at.desc())
        .first()
    )
    if latest is None:
        asset.risk_score = None
        return
    severities = [f.severity.value for f in db.query(ScanFinding.severity).filter(ScanFinding.scan_id == latest.id)]
    asset.risk_score = compute_asset_risk(severities, asset.criticality, asset.environment)
    asset.last_scanned_at = latest.completed_at


def record_scan_result(db: Session, ctx: TenantContext, asset: Asset, scan: Scan) -> None:
    _recompute_risk(db, asset)
    if scan.status != ScanStatus.COMPLETED:
        asset.last_scanned_at = scan.completed_at or _now()
    _history(db, ctx, asset, "scan.completed" if scan.status == ScanStatus.COMPLETED else "scan.failed",
             f"scan {scan.id} score={scan.security_score}")
    db.commit()
