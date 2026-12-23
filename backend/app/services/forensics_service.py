"""
Forensics orchestration service.

Security note on file handling: we NEVER write the uploaded file to disk
and never execute or "open" it with anything beyond Pillow's image
decoder (itself only invoked for files whose extension claims to be an
image). The raw bytes are held in memory only long enough to hash and
extract metadata, then discarded - only the computed results (hashes,
metadata, size) are persisted to the database. This avoids the platform
ever becoming a place attacker-controlled files sit on disk.
"""

import json

from fastapi import HTTPException, UploadFile, status
from sqlalchemy.orm import Session

from app.core.tenancy import TenantContext
from app.models.forensics import ForensicEvidence, ForensicsRecord
from app.models.threat_intel import LookupType
from app.services import case_service
from app.services import forensics_analysis as fa
from app.services.audit_log import record_audit_log

MAX_UPLOAD_SIZE_BYTES = 25 * 1024 * 1024  # 25 MB


def read_upload(file: UploadFile) -> bytes:
    """Whole file, refusing (413) anything over the limit without reading further, and (422) empty files."""
    data = file.file.read(MAX_UPLOAD_SIZE_BYTES + 1)
    if len(data) > MAX_UPLOAD_SIZE_BYTES:
        raise HTTPException(
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            f"File exceeds the {MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)}MB upload limit.",
        )
    if not data:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Uploaded file is empty.")
    return data


def _check_threat_intel(db: Session, redis_client, user_id, sha256_hash: str, organization_id=None):
    """
    Best-effort cross-check against Module 5's threat-intel infrastructure.
    Deliberately swallows failures (missing API key, VirusTotal down,
    rate limited) rather than failing the whole forensics analysis - a
    file's hashes and metadata are still valuable even if we can't reach
    an external reputation service right now.
    """
    try:
        from app.services.threat_intel_service import run_lookup

        lookup = run_lookup(db, redis_client, user_id, LookupType.HASH, sha256_hash, organization_id=organization_id)
        return lookup.verdict
    except HTTPException:
        return None


def build_record(db: Session, redis_client, ctx: TenantContext, filename: str, data: bytes) -> ForensicsRecord:
    """An unsaved record of the file's hashes and metadata."""
    filename = filename.replace("\x00", "")[:512] or "unknown"
    result = fa.analyze_file(filename, data)
    verdict = _check_threat_intel(db, redis_client, ctx.user_id, result.sha256_hash, organization_id=ctx.org_id)
    return ForensicsRecord(
        user_id=ctx.user_id,
        organization_id=ctx.org_id,
        filename=filename,
        file_size_bytes=result.file_size_bytes,
        mime_type=result.mime_type,
        md5_hash=result.md5_hash,
        sha1_hash=result.sha1_hash,
        sha256_hash=result.sha256_hash,
        has_gps_data=result.has_gps_data,
        metadata_json=json.dumps(result.metadata),
        threat_verdict=verdict,
    )


def analyze_upload(db: Session, redis_client, ctx: TenantContext, file: UploadFile) -> ForensicsRecord:
    record = build_record(db, redis_client, ctx, file.filename or "unknown", read_upload(file))
    db.add(record)
    record_audit_log(db, ctx.user_id, "forensics.file_analyzed", details=f"SHA-256 {record.sha256_hash}",
                     organization_id=ctx.org_id, commit=False)
    db.commit()
    db.refresh(record)
    return record


def verify_integrity(db: Session, ctx: TenantContext, record_id, file: UploadFile) -> dict:
    record = case_service.visible_records(db, ctx).filter(ForensicsRecord.id == record_id).first()
    if not record:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Forensics record not found.")
    data = read_upload(file)
    evidence = db.query(ForensicEvidence).filter(ForensicEvidence.record_id == record.id).first()
    if evidence:  # a check of evidence belongs in its custody log
        uploaded = case_service.check_evidence(db, ctx, evidence.case_id, evidence.id, data)["uploaded_sha256"]
    else:
        uploaded = fa.compute_hashes(data)["sha256"]
        record_audit_log(db, ctx.user_id, "forensics.file_checked", organization_id=ctx.org_id,
                         details=f"SHA-256 {record.sha256_hash}: {'match' if uploaded == record.sha256_hash else 'MISMATCH'}")
    return {
        "original_filename": record.filename,
        "original_sha256": record.sha256_hash,
        "uploaded_sha256": uploaded,
        "is_match": uploaded == record.sha256_hash,
    }
