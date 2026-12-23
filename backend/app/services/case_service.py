"""
Forensic investigations (Phase 4.8a).

Who can do what:
* see a case: its members, forensics:manage (owner, admin, SOC manager), and auditors (read-only);
* add evidence, notes and transfers: those who can see it and hold forensics:write (never auditors);
* change status, lead, members, and close or reopen: forensics:manage or the case lead.
A case someone may not see is reported as "not found". A closed case is read-only,
except that evidence can still be viewed, checked and exported (each is logged).
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core import permissions as P
from app.core.tenancy import TenantContext, get_owned_or_404
from app.models.forensics import (CaseStatus, CustodyEntry, ForensicCase, ForensicCaseMember, ForensicEvidence,
                                  ForensicNote, ForensicsRecord)
from app.models.incident import Incident
from app.models.organization import MemberStatus, Organization, OrganizationMember
from app.models.user import User
from app.services import custody_log, forensics_analysis, plan_service
from app.services.audit_log import record_audit_log

VIEW_LOG_INTERVAL = timedelta(hours=1)
MAX_EVIDENCE_PER_CASE = 500
MAX_MEMBERS = 50
TIMELINE_LIMIT = 500
_HIDDEN_FROM_TIMELINE = ("case.viewed", "evidence.viewed", "note.added")


def _bad(detail: str, code: int = status.HTTP_422_UNPROCESSABLE_ENTITY) -> HTTPException:
    return HTTPException(code, detail)


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _past(value: datetime, what: str) -> datetime:
    value = _utc(value)
    if value > datetime.now(timezone.utc) + timedelta(minutes=5):
        raise _bad(f"{what} cannot be in the future.")
    if value.year < 1970:
        raise _bad(f"{what} is not a valid date.")
    return value


# --------------------------------------------------------------------------
# access
# --------------------------------------------------------------------------

def _sees_all(ctx: TenantContext) -> bool:
    return ctx.has(P.FORENSICS_MANAGE) or ctx.has(P.AUDIT_READ)


def _visible_case_ids(ctx: TenantContext):
    """Subquery of the ids of the cases this user may open."""
    query = select(ForensicCase.id).where(ForensicCase.organization_id == ctx.org_id)
    if not _sees_all(ctx):
        query = query.where(ForensicCase.id.in_(
            select(ForensicCaseMember.case_id).where(ForensicCaseMember.user_id == ctx.user_id)))
    return query


def visible_records(db: Session, ctx: TenantContext):
    """File records not in a case, or in a case this user may open."""
    hidden = select(ForensicEvidence.record_id).where(
        ForensicEvidence.organization_id == ctx.org_id, ForensicEvidence.case_id.not_in(_visible_case_ids(ctx)))
    return db.query(ForensicsRecord).filter(
        ForensicsRecord.organization_id == ctx.org_id, ForensicsRecord.id.not_in(hidden))


def get_case(db: Session, ctx: TenantContext, case_id) -> ForensicCase:
    case = get_owned_or_404(db, ForensicCase, case_id, ctx, "Case")
    if db.query(ForensicCase.id).filter(ForensicCase.id == case.id, ForensicCase.id.in_(_visible_case_ids(ctx))
                                        ).first() is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Case not found.")
    return case


def can_write(ctx: TenantContext) -> bool:
    return ctx.has(P.FORENSICS_WRITE)


def can_manage(ctx: TenantContext, case: ForensicCase) -> bool:
    return ctx.has(P.FORENSICS_MANAGE) or (can_write(ctx) and case.lead_user_id == ctx.user_id)


def _open_locked(db: Session, ctx: TenantContext, case_id, manage: bool = False) -> ForensicCase:
    """The case, locked for a change. Checks run again on the locked row."""
    case = get_case(db, ctx, case_id)
    if manage and not can_manage(ctx, case):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only the case lead or a forensics manager can do this.")
    case = custody_log.lock_case(db, case)
    if case.status == CaseStatus.CLOSED:
        raise HTTPException(status.HTTP_409_CONFLICT, "This case is closed. Reopen it to make changes.")
    return case


def _assignees(db: Session, ctx: TenantContext):
    allowed = [role for role, perms in P.ROLE_PERMISSIONS.items() if P.FORENSICS_WRITE in perms]
    return db.query(User, OrganizationMember.role).join(
        OrganizationMember, OrganizationMember.user_id == User.id).filter(
        OrganizationMember.organization_id == ctx.org_id, OrganizationMember.status == MemberStatus.ACTIVE,
        OrganizationMember.role.in_(allowed), User.is_active.is_(True))


def list_assignees(db: Session, ctx: TenantContext) -> list[dict]:
    return [{"user_id": u.id, "name": u.full_name, "email": u.email, "role": role.value}
            for u, role in _assignees(db, ctx).order_by(User.full_name).limit(500)]


def _assignee(db: Session, ctx: TenantContext, user_id) -> User:
    row = _assignees(db, ctx).filter(User.id == user_id).first()
    if row is None:
        raise _bad("Choose an active member of this organization whose role can work on forensics.")
    return row[0]


def _label(user: User) -> str:
    return f"{user.full_name} <{user.email}>"


def _add_member(db: Session, case: ForensicCase, user_id) -> bool:
    query = db.query(ForensicCaseMember).filter(ForensicCaseMember.case_id == case.id)
    if query.filter(ForensicCaseMember.user_id == user_id).first():
        return False
    if query.count() >= MAX_MEMBERS:
        raise _bad(f"A case can have at most {MAX_MEMBERS} members.", status.HTTP_409_CONFLICT)
    db.add(ForensicCaseMember(organization_id=case.organization_id, case_id=case.id, user_id=user_id))
    db.flush()
    return True


def _audit(db: Session, ctx: TenantContext, action: str, case: ForensicCase, extra: str = "") -> None:
    record_audit_log(db, ctx.user_id, action, details=f"case {case.number}{': ' + extra if extra else ''}"[:1000],
                     organization_id=ctx.org_id, commit=False)


# --------------------------------------------------------------------------
# cases
# --------------------------------------------------------------------------

def create_case(db: Session, ctx: TenantContext, payload) -> ForensicCase:
    lead = _assignee(db, ctx, payload.lead_user_id) if payload.lead_user_id else ctx.user
    incident = _incident(db, ctx, payload.incident_id)
    # One creation at a time per organization: keeps numbers unique and the plan limit exact.
    db.query(Organization.id).filter(Organization.id == ctx.org_id).with_for_update().one()
    plan_service.assert_can_open_case(db, ctx.org_id)
    number = (db.query(func.max(ForensicCase.number)).filter(ForensicCase.organization_id == ctx.org_id).scalar()
              or 0) + 1
    case = ForensicCase(organization_id=ctx.org_id, number=number, title=payload.title,
                        description=payload.description.strip(), lead_user_id=lead.id, created_by=ctx.user_id,
                        incident_id=incident.id if incident else None, status=CaseStatus.OPEN, closing_summary="",
                        custody_count=0, custody_head=custody_log.GENESIS)
    db.add(case)
    db.flush()
    for user_id in {lead.id, ctx.user_id}:
        _add_member(db, case, user_id)
    custody_log.append(db, ctx, case, "case.created", title=case.title, lead=_label(lead),
                       **({"incident": incident.title} if incident else {}))
    _audit(db, ctx, "forensics.case_created", case)
    db.commit()
    return case


def _incident(db: Session, ctx: TenantContext, incident_id) -> Incident | None:
    if incident_id is None:
        return None
    if not ctx.has(P.INCIDENTS_READ):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Incident not found.")
    return get_owned_or_404(db, Incident, incident_id, ctx, "Incident")


def update_case(db: Session, ctx: TenantContext, case_id, changes: dict) -> ForensicCase:
    case = _open_locked(db, ctx, case_id, manage=True)
    log: dict = {}
    if changes.get("title") and changes["title"] != case.title:
        log["title"] = [case.title, changes["title"]]
        case.title = changes["title"]
    if changes.get("description") is not None and changes["description"].strip() != case.description:
        log["description"] = [case.description, changes["description"].strip()]
        case.description = changes["description"].strip()
    if changes.get("status") and changes["status"] != case.status.value:
        log["status"] = [case.status.value, changes["status"]]
        case.status = CaseStatus(changes["status"])
    if changes.get("lead_user_id") and changes["lead_user_id"] != case.lead_user_id:
        lead = _assignee(db, ctx, changes["lead_user_id"])
        log["lead"] = [_label(db.get(User, case.lead_user_id)), _label(lead)]
        case.lead_user_id = lead.id
        _add_member(db, case, lead.id)
    if "incident_id" in changes and changes["incident_id"] != case.incident_id:
        incident = _incident(db, ctx, changes["incident_id"])
        log["incident"] = [str(case.incident_id or ""), str(incident.id) if incident else ""]
        case.incident_id = incident.id if incident else None
    if log:
        custody_log.append(db, ctx, case, "case.updated", changes=log)
        _audit(db, ctx, "forensics.case_updated", case, ", ".join(log))
    db.commit()
    return case


def close_case(db: Session, ctx: TenantContext, case_id, summary: str) -> ForensicCase:
    case = _open_locked(db, ctx, case_id, manage=True)
    case.status, case.closed_at, case.closing_summary = CaseStatus.CLOSED, datetime.now(timezone.utc), summary
    custody_log.append(db, ctx, case, "case.closed", summary=summary)
    _audit(db, ctx, "forensics.case_closed", case)
    db.commit()
    return case


def reopen_case(db: Session, ctx: TenantContext, case_id, reason: str) -> ForensicCase:
    case = get_case(db, ctx, case_id)
    if not can_manage(ctx, case):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only the case lead or a forensics manager can do this.")
    db.query(Organization.id).filter(Organization.id == ctx.org_id).with_for_update().one()
    case = custody_log.lock_case(db, case)
    if case.status != CaseStatus.CLOSED:
        raise HTTPException(status.HTTP_409_CONFLICT, "This case is not closed.")
    plan_service.assert_can_open_case(db, ctx.org_id)
    # The earlier closing summary stays in the log.
    case.status, case.closed_at, case.closing_summary = CaseStatus.OPEN, None, ""
    custody_log.append(db, ctx, case, "case.reopened", reason=reason)
    _audit(db, ctx, "forensics.case_reopened", case)
    db.commit()
    return case


def add_member(db: Session, ctx: TenantContext, case_id, user_id) -> ForensicCase:
    case = _open_locked(db, ctx, case_id, manage=True)
    user = _assignee(db, ctx, user_id)
    if _add_member(db, case, user.id):
        custody_log.append(db, ctx, case, "member.added", member=_label(user))
        _audit(db, ctx, "forensics.member_added", case, user.email)
    db.commit()
    return case


def remove_member(db: Session, ctx: TenantContext, case_id, user_id) -> ForensicCase:
    case = _open_locked(db, ctx, case_id, manage=True)
    try:
        user_id = uuid.UUID(str(user_id))
    except ValueError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Member not found.")
    member = db.query(ForensicCaseMember).filter(ForensicCaseMember.case_id == case.id,
                                                 ForensicCaseMember.user_id == user_id).first()
    if member is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Member not found.")
    if user_id == case.lead_user_id:
        raise HTTPException(status.HTTP_409_CONFLICT, "Choose another case lead first.")
    if db.query(ForensicEvidence.id).filter(ForensicEvidence.case_id == case.id,
                                            ForensicEvidence.custodian_id == user_id).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "This person holds evidence. Transfer it first.")
    user = db.get(User, user_id)
    db.delete(member)
    custody_log.append(db, ctx, case, "member.removed", member=_label(user))
    _audit(db, ctx, "forensics.member_removed", case, user.email)
    db.commit()
    return case


# --------------------------------------------------------------------------
# evidence and notes
# --------------------------------------------------------------------------

def _attach(db: Session, ctx: TenantContext, case: ForensicCase, record: ForensicsRecord, *, source: str,
            collected_by: str, collected_at: datetime, description: str, how: str) -> ForensicEvidence:
    """Put a flushed record into a locked case and commit."""
    duplicate = db.query(ForensicEvidence.number).join(
        ForensicsRecord, ForensicsRecord.id == ForensicEvidence.record_id).filter(
        ForensicEvidence.case_id == case.id, ForensicsRecord.sha256_hash == record.sha256_hash).first()
    if duplicate:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, f"An identical file is already in this case as E-{duplicate[0]}.")
    last = db.query(func.max(ForensicEvidence.number)).filter(ForensicEvidence.case_id == case.id).scalar() or 0
    if last >= MAX_EVIDENCE_PER_CASE:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, f"A case can hold at most {MAX_EVIDENCE_PER_CASE} files.")
    evidence = ForensicEvidence(
        organization_id=ctx.org_id, case_id=case.id, record_id=record.id, number=last + 1, source=source,
        description=description.strip(), collected_by=collected_by, collected_at=collected_at,
        custodian_id=ctx.user_id, added_by=ctx.user_id)
    db.add(evidence)
    _add_member(db, case, ctx.user_id)  # the custodian must be able to open the case
    db.flush()
    custody_log.append(db, ctx, case, "evidence.added", evidence, file=record.filename, sha256=record.sha256_hash,
                       size=record.file_size_bytes, source=source, collected_by=collected_by,
                       collected_at=custody_log.utc_iso(collected_at), method=how,
                       digest=custody_log.evidence_digest(evidence, record))
    _audit(db, ctx, "forensics.evidence_added", case, f"E-{evidence.number}")
    db.commit()
    return evidence


def add_evidence_file(db: Session, ctx: TenantContext, case_id, filename: str, data: bytes, redis_client, *,
                      collected_at: datetime, **fields) -> ForensicEvidence:
    from app.services import forensics_service

    collected_at = _past(collected_at, "The collection time")
    if get_case(db, ctx, case_id).status == CaseStatus.CLOSED:
        raise HTTPException(status.HTTP_409_CONFLICT, "This case is closed. Reopen it to make changes.")
    # Built (including the outside hash lookup) before the lock, saved together with the evidence.
    record = forensics_service.build_record(db, redis_client, ctx, filename, data)
    case = _open_locked(db, ctx, case_id)
    db.add(record)
    db.flush()
    return _attach(db, ctx, case, record, collected_at=collected_at, how="uploaded", **fields)


def add_evidence_record(db: Session, ctx: TenantContext, case_id, record_id, *, collected_at: datetime,
                        **fields) -> ForensicEvidence:
    collected_at = _past(collected_at, "The collection time")
    case = _open_locked(db, ctx, case_id)
    record = visible_records(db, ctx).filter(ForensicsRecord.id == record_id).with_for_update().first()
    if record is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "File record not found.")
    if db.query(ForensicEvidence.id).filter(ForensicEvidence.record_id == record.id).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "This file is already evidence in a case.")
    return _attach(db, ctx, case, record, collected_at=collected_at, how="existing file record", **fields)


def _evidence(db: Session, case: ForensicCase, evidence_id) -> tuple[ForensicEvidence, ForensicsRecord]:
    try:
        evidence_id = uuid.UUID(str(evidence_id))
    except ValueError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Evidence not found.")
    row = db.query(ForensicEvidence, ForensicsRecord).join(
        ForensicsRecord, ForensicsRecord.id == ForensicEvidence.record_id).filter(
        ForensicEvidence.id == evidence_id, ForensicEvidence.case_id == case.id).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Evidence not found.")
    return row


def view_evidence(db: Session, ctx: TenantContext, case_id, evidence_id) -> dict:
    case = custody_log.lock_case(db, get_case(db, ctx, case_id))
    evidence, record = _evidence(db, case, evidence_id)
    custody_log.append(db, ctx, case, "evidence.viewed", evidence)
    db.commit()
    return _evidence_out(evidence, record, _people(db, {evidence.custodian_id, evidence.added_by}))


def check_evidence(db: Session, ctx: TenantContext, case_id, evidence_id, data: bytes) -> dict:
    """Compare an uploaded copy with the recorded hash. Every check is logged, whatever the result."""
    uploaded = forensics_analysis.compute_hashes(data)["sha256"]
    case = custody_log.lock_case(db, get_case(db, ctx, case_id))
    evidence, record = _evidence(db, case, evidence_id)
    match = uploaded == record.sha256_hash
    custody_log.append(db, ctx, case, "evidence.checked", evidence, match=match, uploaded_sha256=uploaded)
    db.commit()
    return {"is_match": match, "expected_sha256": record.sha256_hash, "uploaded_sha256": uploaded}


def transfer_evidence(db: Session, ctx: TenantContext, case_id, evidence_id, to_user_id, reason: str) -> None:
    case = _open_locked(db, ctx, case_id)
    evidence, _ = _evidence(db, case, evidence_id)
    if evidence.custodian_id != ctx.user_id and not can_manage(ctx, case):
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            "Only the current custodian, the case lead or a forensics manager can transfer evidence.")
    if to_user_id == evidence.custodian_id:
        raise _bad("This person already holds the evidence.", status.HTTP_409_CONFLICT)
    target = _assignee(db, ctx, to_user_id)
    if not db.query(ForensicCaseMember.id).filter(ForensicCaseMember.case_id == case.id,
                                                  ForensicCaseMember.user_id == target.id).first():
        raise _bad("Add this person to the case first.", status.HTTP_409_CONFLICT)
    previous = db.get(User, evidence.custodian_id)
    evidence.custodian_id = target.id
    custody_log.append(db, ctx, case, "evidence.transferred", evidence, reason=reason,
                       **{"from": _label(previous), "to": _label(target)})
    _audit(db, ctx, "forensics.evidence_transferred", case, f"E-{evidence.number} to {target.email}")
    db.commit()


def add_note(db: Session, ctx: TenantContext, case_id, content: str, event_time: datetime | None) -> ForensicNote:
    event_time = _past(event_time, "The event time") if event_time else None
    case = _open_locked(db, ctx, case_id)
    note = ForensicNote(organization_id=ctx.org_id, case_id=case.id, author_id=ctx.user_id, content=content,
                        event_time=event_time, created_at=datetime.now(timezone.utc))
    db.add(note)
    db.flush()
    custody_log.append(db, ctx, case, "note.added", note=str(note.id), digest=custody_log.note_digest(note))
    db.commit()
    return note


# --------------------------------------------------------------------------
# reading
# --------------------------------------------------------------------------

def _people(db: Session, ids) -> dict:
    return {u.id: {"user_id": u.id, "name": u.full_name, "email": u.email}
            for u in db.query(User).filter(User.id.in_(set(ids)))}


def _evidence_out(ev: ForensicEvidence, record: ForensicsRecord, people: dict) -> dict:
    return {"id": ev.id, "number": ev.number, "description": ev.description, "source": ev.source,
            "collected_by": ev.collected_by, "collected_at": ev.collected_at, "added_at": ev.added_at,
            "custodian": people[ev.custodian_id], "added_by": people[ev.added_by], "record": record}


def list_cases(db: Session, ctx: TenantContext, state: str | None, q: str | None, limit: int, offset: int) -> list[dict]:
    query = db.query(ForensicCase).filter(ForensicCase.id.in_(_visible_case_ids(ctx)))
    if state == "active":
        query = query.filter(ForensicCase.status != CaseStatus.CLOSED)
    elif state:
        query = query.filter(ForensicCase.status == CaseStatus(state))
    if q and q.strip():
        term = q.strip()
        match = ForensicCase.title.ilike("%" + term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%",
                                         escape="\\")
        digits = term.lstrip("#")
        query = query.filter(or_(match, ForensicCase.number == int(digits)) if digits.isascii() and digits.isdigit()
                             and len(digits) < 9 else match)
    cases = query.order_by(ForensicCase.number.desc()).offset(offset).limit(limit).all()
    counts = dict(db.query(ForensicEvidence.case_id, func.count(ForensicEvidence.id)).filter(
        ForensicEvidence.case_id.in_([c.id for c in cases])).group_by(ForensicEvidence.case_id).all())
    people = _people(db, (c.lead_user_id for c in cases))
    return [_summary(c, people, counts.get(c.id, 0)) for c in cases]


def _summary(c: ForensicCase, people: dict, evidence_count: int) -> dict:
    return {"id": c.id, "number": c.number, "title": c.title, "status": c.status, "lead": people[c.lead_user_id],
            "evidence_count": evidence_count, "created_at": c.created_at, "updated_at": c.updated_at,
            "closed_at": c.closed_at}


def open_case(db: Session, ctx: TenantContext, case_id) -> dict:
    """Case detail for the page. Logs the view, at most once an hour per person."""
    case = get_case(db, ctx, case_id)
    recent = db.query(CustodyEntry.id).filter(
        CustodyEntry.case_id == case.id, CustodyEntry.actor_id == ctx.user_id,
        CustodyEntry.occurred_at > datetime.now(timezone.utc) - VIEW_LOG_INTERVAL).first()
    if recent is None:
        case = custody_log.lock_case(db, case)
        custody_log.append(db, ctx, case, "case.viewed")
        db.commit()
    return case_detail(db, ctx, case)


def describe(action: str, d: dict) -> str:
    """Plain-language details of a log entry."""
    if action == "evidence.transferred":
        return f"From {d.get('from')} to {d.get('to')}. Reason: {d.get('reason')}"
    if action == "evidence.checked":
        return "The copy matches the original." if d.get("match") else \
            f"The copy does NOT match. SHA-256 of the copy: {d.get('uploaded_sha256')}"
    if action == "evidence.added":
        return (f"{d.get('file')} ({d.get('size')} bytes), SHA-256 {d.get('sha256')}. Collected by "
                f"{d.get('collected_by')} from {d.get('source')}.")
    if action == "case.updated":
        parts = []
        for field, (old, new) in d.get("changes", {}).items():
            parts.append(f"{field} changed" if field in ("description", "incident") else
                         f"{field} changed from '{old}' to '{new}'")
        return "; ".join(parts)
    return str(d.get("summary") or d.get("reason") or d.get("member") or
               (f"{d['title']}. Lead: {d.get('lead')}" if "title" in d else ""))


def timeline(db: Session, case: ForensicCase, limit: int | None = TIMELINE_LIMIT) -> tuple[list[dict], bool]:
    """Newest first: log entries (without views), notes and events, by the time each happened."""
    numbers = dict(db.query(ForensicEvidence.id, ForensicEvidence.number).filter(ForensicEvidence.case_id == case.id).all())
    log = db.query(CustodyEntry).filter(
        CustodyEntry.case_id == case.id, CustodyEntry.action.not_in(_HIDDEN_FROM_TIMELINE)
    ).order_by(CustodyEntry.seq.desc())
    notes = db.query(ForensicNote).filter(ForensicNote.case_id == case.id).order_by(
        func.coalesce(ForensicNote.event_time, ForensicNote.created_at).desc())
    if limit:
        log, notes = log.limit(limit + 1), notes.limit(limit + 1)
    notes = notes.all()
    people = _people(db, (n.author_id for n in notes))
    items = [{"time": _utc(e.occurred_at), "kind": "log", "actor": e.actor, "action": e.action,
              "evidence_number": numbers.get(e.evidence_id), "text": describe(e.action, json.loads(e.details_json))}
             for e in log]
    items += [{"time": _utc(n.event_time or n.created_at), "kind": "event" if n.event_time else "note",
               "actor": f"{people[n.author_id]['name']} <{people[n.author_id]['email']}>", "text": n.content}
              for n in notes]
    items.sort(key=lambda i: i["time"], reverse=True)
    return (items[:limit], len(items) > limit) if limit else (items, False)


def case_detail(db: Session, ctx: TenantContext, case: ForensicCase) -> dict:
    rows = db.query(ForensicEvidence, ForensicsRecord).join(
        ForensicsRecord, ForensicsRecord.id == ForensicEvidence.record_id).filter(
        ForensicEvidence.case_id == case.id).order_by(ForensicEvidence.number).all()
    member_ids = [m for (m,) in db.query(ForensicCaseMember.user_id).filter(ForensicCaseMember.case_id == case.id)]
    people = _people(db, [case.lead_user_id, *member_ids, *(e.custodian_id for e, _ in rows),
                          *(e.added_by for e, _ in rows)])
    incident = None
    if case.incident_id and ctx.has(P.INCIDENTS_READ):
        incident = db.query(Incident).filter(Incident.id == case.incident_id,
                                             Incident.organization_id == ctx.org_id).first()
    items, truncated = timeline(db, case)
    return {
        **_summary(case, people, len(rows)), "description": case.description, "closing_summary": case.closing_summary,
        "incident": {"id": incident.id, "title": incident.title} if incident else None,
        "members": sorted((people[m] for m in member_ids), key=lambda p: p["name"].lower()),
        "evidence": [_evidence_out(e, r, people) for e, r in rows],
        "timeline": items, "timeline_truncated": truncated,
        "can_write": can_write(ctx), "can_manage": can_manage(ctx, case),
    }


def custody_entries(db: Session, case: ForensicCase, limit: int, offset: int) -> dict:
    numbers = dict(db.query(ForensicEvidence.id, ForensicEvidence.number).filter(ForensicEvidence.case_id == case.id).all())
    query = db.query(CustodyEntry).filter(CustodyEntry.case_id == case.id)
    return {"total": query.count(), "entries": [
        {"seq": e.seq, "occurred_at": e.occurred_at, "actor": e.actor, "action": e.action,
         "evidence_number": numbers.get(e.evidence_id), "details": json.loads(e.details_json),
         "prev_hash": e.prev_hash, "entry_hash": e.entry_hash}
        for e in query.order_by(CustodyEntry.seq.desc()).offset(offset).limit(limit)]}


def export_report(db: Session, ctx: TenantContext, case_id) -> tuple[ForensicCase, bytes]:
    from app.services.case_report import MAX_LOG_ROWS, build_case_report

    case = custody_log.lock_case(db, get_case(db, ctx, case_id))
    custody_log.append(db, ctx, case, "report.exported")
    _audit(db, ctx, "forensics.report_exported", case)
    db.flush()
    # Read and checked while the case is locked: an entry added meanwhile would look like tampering.
    detail = case_detail(db, ctx, case)
    detail["timeline"], _ = timeline(db, case, limit=None)
    log = custody_entries(db, case, MAX_LOG_ROWS, 0)
    check = custody_log.verify(db, case)
    db.commit()
    return case, build_case_report(ctx.organization.name, ctx.user.email, detail, log, check)
