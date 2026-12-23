"""
Tamper-evident custody log of a forensic case (Phase 4.8a).

Every entry stores the hash of the entry before it, so changing, removing or
reordering one breaks every later link. The case row holds the length and last
hash, which reveals a removed end. Evidence details and notes are covered by a
digest inside the entry that added them.

This makes tampering visible, not impossible: someone who can rewrite the whole
database can also rebuild the log. The last hash printed in an exported report
is what such a rebuilt log would no longer match.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.core.tenancy import TenantContext
from app.models.forensics import CustodyEntry, ForensicCase, ForensicEvidence, ForensicNote, ForensicsRecord

GENESIS = "0" * 64


def utc_iso(value: datetime | None) -> str | None:
    """The same text for the same moment, whether the database returned a timezone or not."""
    if value is None:
        return None
    value = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    return value.isoformat(timespec="microseconds")


def _digest(data) -> str:
    text = json.dumps(data, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def evidence_digest(ev: ForensicEvidence, record: ForensicsRecord) -> str:
    return _digest([ev.number, record.filename, record.file_size_bytes, record.md5_hash, record.sha1_hash,
                    record.sha256_hash, record.metadata_json, ev.description, ev.source, ev.collected_by,
                    utc_iso(ev.collected_at)])


def note_digest(note: ForensicNote) -> str:
    return _digest([note.content, utc_iso(note.event_time), utc_iso(note.created_at), str(note.author_id)])


def _entry_hash(e: CustodyEntry) -> str:
    return _digest({
        "v": 1, "case": str(e.case_id), "seq": e.seq, "evidence": str(e.evidence_id) if e.evidence_id else None,
        "actor_id": str(e.actor_id), "actor": e.actor, "action": e.action, "details": e.details_json,
        "at": utc_iso(e.occurred_at), "prev": e.prev_hash,
    })


def lock_case(db: Session, case: ForensicCase) -> ForensicCase:
    """Re-read the case and hold its row until commit, so entries are added one at a time."""
    return (db.query(ForensicCase).filter(ForensicCase.id == case.id)
            .with_for_update().populate_existing().one())


def append(db: Session, ctx: TenantContext, case: ForensicCase, action: str,
           evidence: ForensicEvidence | None = None, **details) -> CustodyEntry:
    """Add an entry. `case` must come from lock_case(); the caller commits."""
    actor = f"{ctx.user.full_name or ''} <{ctx.user.email}>".strip()
    if ctx.via_platform_admin:
        actor += " (platform administrator)"
    entry = CustodyEntry(
        organization_id=case.organization_id, case_id=case.id, seq=case.custody_count + 1,
        evidence_id=evidence.id if evidence else None, actor_id=ctx.user_id, actor=actor[:600], action=action,
        details_json=json.dumps(details, sort_keys=True), occurred_at=datetime.now(timezone.utc),
        prev_hash=case.custody_head,
    )
    entry.entry_hash = _entry_hash(entry)
    db.add(entry)
    case.custody_count, case.custody_head = entry.seq, entry.entry_hash
    return entry


def verify(db: Session, case: ForensicCase) -> dict:
    """{ok, entries, head, problems}: recomputes the whole log, evidence and notes."""
    problems: list[str] = []
    prev, expected = GENESIS, 1
    evidence_seen: dict[str, str] = {}
    notes_seen: dict[str, str] = {}
    entries = db.query(CustodyEntry).filter(CustodyEntry.case_id == case.id).order_by(CustodyEntry.seq)
    count = 0
    for e in entries.yield_per(500):
        count += 1
        if e.seq != expected:
            problems.append(f"Entries are missing before number {e.seq}.")
        elif e.prev_hash != prev:
            problems.append(f"Entry {e.seq} does not follow the entry before it.")
        if _entry_hash(e) != e.entry_hash:
            problems.append(f"Entry {e.seq} was changed.")
        prev, expected = e.entry_hash, e.seq + 1
        try:
            details = json.loads(e.details_json)
        except ValueError:
            details = {}
        if e.action == "evidence.added":
            evidence_seen[str(e.evidence_id)] = details.get("digest", "")
        elif e.action == "note.added":
            notes_seen[details.get("note", "")] = details.get("digest", "")
    if (count, prev) != (case.custody_count, case.custody_head):
        problems.append("The end of the log does not match the case record: entries were removed or added.")

    for ev, record in db.query(ForensicEvidence, ForensicsRecord).join(
            ForensicsRecord, ForensicsRecord.id == ForensicEvidence.record_id).filter(
            ForensicEvidence.case_id == case.id):
        logged = evidence_seen.pop(str(ev.id), None)
        if logged is None:
            problems.append(f"Evidence E-{ev.number} has no entry in the log.")
        elif logged != evidence_digest(ev, record):
            problems.append(f"The details of evidence E-{ev.number} were changed after it was added.")
    for note in db.query(ForensicNote).filter(ForensicNote.case_id == case.id):
        logged = notes_seen.pop(str(note.id), None)
        if logged is None:
            problems.append("A note has no entry in the log.")
        elif logged != note_digest(note):
            problems.append(f"The note of {utc_iso(note.created_at)[:16]} UTC was changed.")
    if evidence_seen:
        problems.append(f"{len(evidence_seen)} evidence item(s) in the log no longer exist.")
    if notes_seen:
        problems.append(f"{len(notes_seen)} note(s) in the log no longer exist.")
    return {"ok": not problems, "entries": count, "head": case.custody_head, "problems": problems[:50]}
