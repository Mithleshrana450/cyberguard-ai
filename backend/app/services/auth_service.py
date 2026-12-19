"""
Auth service - all authentication business logic lives here, not in routes.

Why: app/api/v1/auth.py (the routes) stays a thin layer that just parses
requests and calls these functions. This means:
  - We can unit test registration/login logic without spinning up HTTP.
  - If we later add a CLI command to create an admin user, it calls
    register_user() directly instead of duplicating this logic.
"""

import hashlib
import logging
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import create_access_token, hash_password, verify_password
from app.models.refresh_token import RefreshToken
from app.models.user import User, UserRole
from app.services.email_service import send_password_reset_email, send_verification_email

logger = logging.getLogger(__name__)

VERIFICATION_CODE_TTL_MINUTES = 15
RESET_CODE_TTL_MINUTES = 15
RESEND_COOLDOWN_SECONDS = 60
RESEND_MAX_PER_WINDOW = 5
RESEND_WINDOW_SECONDS = 900


def _generate_verification_code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def _hash_code(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def _normalize_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def _is_configured_admin_email(email: str) -> bool:
    configured = {e.strip().lower() for e in settings.ADMIN_EMAIL.split(",") if e.strip()}
    return email.strip().lower() in configured


def register_user(db: Session, email: str, password: str, full_name: str) -> User:
    existing = db.query(User).filter(User.email == email).first()
    if existing:
        # 409 Conflict is the correct status code for "resource already
        # exists" - not 400, which is for malformed requests.
        raise HTTPException(status.HTTP_409_CONFLICT, "An account with this email already exists.")

    code = _generate_verification_code()
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=VERIFICATION_CODE_TTL_MINUTES)
    role = UserRole.ADMIN if _is_configured_admin_email(email) else UserRole.VIEWER

    user = User(
        email=email,
        hashed_password=hash_password(password),
        full_name=full_name,
        role=role,
        is_verified=False,
        verification_code=code,
        verification_expires_at=expires_at,
    )
    db.add(user)
    db.flush()
    try:
        send_verification_email(user.email, user.full_name, code)
    except Exception:
        db.rollback()
        raise
    db.commit()
    db.refresh(user)
    return user


def _generate_refresh_token() -> tuple[str, str]:
    """
    Returns (raw_token, token_hash).
    The raw token is sent to the client ONCE and never stored.
    Only the hash is persisted, so a database leak alone can't be used to
    log in as anyone - same principle as password hashing.
    secrets.token_urlsafe() is cryptographically secure random generation
    (unlike Python's default `random` module, which is NOT safe for
    security-sensitive tokens).
    """
    raw_token = secrets.token_urlsafe(48)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    return raw_token, token_hash


def authenticate_and_issue_tokens(
    db: Session, email: str, password: str, ip_address: str, redis_client
) -> dict:
    from app.services import siem_service  # local import avoids a circular import with siem_service

    user = db.query(User).filter(User.email == email).first()

    # Deliberately vague error message: "Incorrect email or password" for
    # BOTH "email doesn't exist" and "password is wrong" cases. Returning a
    # different message for each (e.g. "no account with that email") lets
    # an attacker enumerate which emails are registered - a real OWASP
    # concern (user enumeration).
    if not user or not verify_password(password, user.hashed_password):
        siem_service.record_login_attempt(
            db, redis_client, email, ip_address, success=False, user_id=user.id if user else None
        )
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Incorrect email or password.")

    if not user.is_active:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "This account has been disabled.")

    if not user.is_verified:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Please verify your email first")

    siem_service.record_login_attempt(db, redis_client, email, ip_address, success=True, user_id=user.id)

    access_token = create_access_token(subject=str(user.id), role=user.role.value)

    raw_refresh_token, token_hash = _generate_refresh_token()
    refresh_token_row = RefreshToken(
        user_id=user.id,
        token_hash=token_hash,
        expires_at=datetime.now(timezone.utc) + timedelta(days=7),
    )
    db.add(refresh_token_row)
    db.commit()

    return {
        "access_token": access_token,
        "refresh_token": raw_refresh_token,
        "token_type": "bearer",
    }


def refresh_access_token(db: Session, raw_refresh_token: str) -> dict:
    token_hash = hashlib.sha256(raw_refresh_token.encode()).hexdigest()
    token_row = db.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()

    if not token_row or token_row.revoked:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token is invalid or expired.")

    # Some database drivers don't round-trip timezone info on read, which
    # would otherwise crash this comparison (naive vs aware datetime).
    # Normalizing defensively here means we NEVER accidentally skip the
    # expiry check due to a comparison error - fail closed, not open.
    expires_at = token_row.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    if expires_at < datetime.now(timezone.utc):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token is invalid or expired.")

    user = db.query(User).filter(User.id == token_row.user_id).first()
    if not user or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "User account is no longer valid.")

    new_access_token = create_access_token(subject=str(user.id), role=user.role.value)
    return {"access_token": new_access_token, "refresh_token": raw_refresh_token, "token_type": "bearer"}


def revoke_refresh_token(db: Session, raw_refresh_token: str) -> None:
    token_hash = hashlib.sha256(raw_refresh_token.encode()).hexdigest()
    token_row = db.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()
    if token_row:
        token_row.revoked = True
        db.commit()


def get_user_by_id(db: Session, user_id: str) -> User | None:
    try:
        return db.query(User).filter(User.id == uuid.UUID(user_id)).first()
    except ValueError:
        return None


def verify_email_code(db: Session, email: str, code: str) -> User:
    user = db.query(User).filter(User.email == email.strip()).first()
    if not user:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User account not found.")

    if user.is_verified:
        return user

    if not user.verification_code or not user.verification_expires_at:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "No active verification code found. Please request a new code.",
        )

    if _normalize_utc(user.verification_expires_at) < datetime.now(timezone.utc):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "Verification code has expired. Please request a new code.",
        )

    if not secrets.compare_digest(user.verification_code, code.strip()):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid verification code.")

    user.is_verified = True
    user.verification_code = None
    user.verification_expires_at = None
    db.commit()
    db.refresh(user)
    return user


def resend_verification_code(db: Session, redis_client, email: str) -> None:
    normalized = email.strip().lower()
    cooldown_key = f"verify_resend_cd:{normalized}"
    if redis_client.get(cooldown_key):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Please wait 60 seconds before requesting another verification code.",
        )

    window_key = f"verify_resend_cnt:{normalized}"
    count = redis_client.incr(window_key)
    if count == 1:
        redis_client.expire(window_key, RESEND_WINDOW_SECONDS)
    if count > RESEND_MAX_PER_WINDOW:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Too many verification email requests. Please try again later.",
        )

    redis_client.setex(cooldown_key, RESEND_COOLDOWN_SECONDS, "1")

    user = db.query(User).filter(User.email == email.strip()).first()
    if not user:
        return
    if user.is_verified:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Email is already verified.")

    code = _generate_verification_code()
    user.verification_code = code
    user.verification_expires_at = datetime.now(timezone.utc) + timedelta(minutes=VERIFICATION_CODE_TTL_MINUTES)
    db.commit()
    send_verification_email(user.email, user.full_name, code)


def request_password_reset(db: Session, email: str) -> None:
    """
    Generate and email a 6-digit password reset code if the account exists.
    Never raises for missing accounts so callers cannot enumerate users.
    """
    normalized = email.strip().lower()
    user = db.query(User).filter(func.lower(User.email) == normalized).first()
    if not user or not user.is_active:
        return

    code = _generate_verification_code()
    user.reset_code = _hash_code(code)
    user.reset_expires_at = datetime.now(timezone.utc) + timedelta(minutes=RESET_CODE_TTL_MINUTES)
    db.commit()

    try:
        send_password_reset_email(user.email, user.full_name, code)
    except Exception as exc:
        logger.warning("Failed to deliver password reset email to %s: %s", user.email, exc)


def reset_password_with_code(db: Session, email: str, code: str, new_password: str) -> None:
    """Verify the 6-digit reset code, update the password, and revoke existing sessions."""
    normalized = email.strip().lower()
    user = db.query(User).filter(func.lower(User.email) == normalized).first()
    if not user or not user.is_active:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid or expired reset code.")

    if not user.reset_code or not user.reset_expires_at:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid or expired reset code.")

    if _normalize_utc(user.reset_expires_at) < datetime.now(timezone.utc):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "Reset code has expired. Please request a new code.",
        )

    if not secrets.compare_digest(user.reset_code, _hash_code(code.strip())):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid or expired reset code.")

    user.hashed_password = hash_password(new_password)
    user.reset_code = None
    user.reset_expires_at = None

    # Revoke all active refresh tokens for this user so old sessions cannot be reused.
    db.query(RefreshToken).filter(
        RefreshToken.user_id == user.id,
        RefreshToken.revoked.is_(False),
    ).update({"revoked": True}, synchronize_session=False)

    db.commit()
