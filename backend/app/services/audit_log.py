from sqlalchemy.orm import Session

from app.models.admin import AuditLog


def record_audit_log(
    db: Session,
    actor_id,
    action: str,
    target_user_id=None,
    details: str = "",
    organization_id=None,
    commit: bool = True,
) -> AuditLog:
    """Append an audit record. organization_id=None means a platform-level event,
    actor_id=None something the system did by itself."""
    entry = AuditLog(
        actor_id=actor_id,
        action=action[:64],
        target_user_id=target_user_id,
        details=details,
        organization_id=organization_id,
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    return entry
