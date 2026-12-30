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
from functools import lru_cache

from fastapi import HTTPException, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.redis_client import count_hit
from app.core.security import create_access_token, hash_password, verify_password
from app.models.refresh_token import RefreshToken
from app.models.user import User, UserRole
from app.services import two_factor
from app.services.email_service import EmailDeliveryError, send_password_reset_email, send_verification_email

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


@lru_cache
def _dummy_hash() -> str:
    return hash_password(secrets.token_urlsafe(16))


def _normalize_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def _is_configured_admin_email(email: str) -> bool:
    configured = {e.strip().lower() for e in settings.ADMIN_EMAIL.split(",") if e.strip()}
    return email.strip().lower() in configured


def find_user(db: Session, email: str) -> User | None:
    """Capitals do not matter. If older accounts differ only in capitals, the exact spelling wins."""
    email = email.strip()
    rows = db.query(User).filter(func.lower(User.email) == email.lower()).order_by(User.created_at).all()
    return next((u for u in rows if u.email == email), rows[0] if rows else None)


def register_user(
    db: Session, email: str, password: str, full_name: str, organization_name: str | None = None
) -> User:
    email = email.strip().lower()
    existing = find_user(db, email)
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
        # Stored hashed (like reset codes) so a DB read can't be used to verify accounts.
        verification_code=_hash_code(code),
        verification_expires_at=expires_at,
        verification_attempts=0,
    )
    db.add(user)
    db.flush()

    # Every account starts as OWNER of its own organization (tenant). Invited
    # users additionally join the inviting organization after verifying.
    from app.services.organization_service import create_organization  # local: avoids import cycle

    create_organization(
        db, user, (organization_name or "").strip() or f"{full_name.strip() or email.split('@')[0]}'s Organization",
        commit=False,
    )
    try:
        send_verification_email(user.email, user.full_name, code)
    except EmailDeliveryError as exc:
        db.rollback()
        raise HTTPException(exc.status_code, (
            "We couldn't send your code right now. Your account was not created. Please try again in a few minutes."
            if exc.temporary else
            "We couldn't send a code to this address. Your account was not created. Check the address, or contact "
            "the site's administrator if it is correct.")) from exc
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

    user = find_user(db, email)
    # Checked against a dummy without an account, so the answer takes equally long either way.
    password_ok = verify_password(password, user.hashed_password if user else _dummy_hash())

    # Deliberately vague error message: "Incorrect email or password" for
    # BOTH "email doesn't exist" and "password is wrong" cases. Returning a
    # different message for each (e.g. "no account with that email") lets
    # an attacker enumerate which emails are registered - a real OWASP
    # concern (user enumeration).
    if not user or not password_ok:
        siem_service.record_login_attempt(
            db, redis_client, email, ip_address, success=False, user_id=user.id if user else None
        )
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Incorrect email or password.")

    if not user.is_active:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "This account has been disabled.")

    if not user.is_verified:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Please verify your email first")

    if two_factor.is_enabled(db, user.id):
        return {"ticket": two_factor.issue_ticket(user)}  # recorded as a sign-in only after the second step
    return _start_session(db, redis_client, user, ip_address)


def _start_session(db: Session, redis_client, user: User, ip_address: str) -> dict:
    from app.services import siem_service

    siem_service.record_login_attempt(db, redis_client, user.email, ip_address, success=True, user_id=user.id)
    return _issue_token_pair(db, user, family_id=uuid.uuid4())


def finish_two_factor_sign_in(db: Session, redis_client, ticket: str, code: str, ip_address: str) -> dict:
    user = two_factor.finish_sign_in(db, redis_client, ticket, code, ip_address)
    return _start_session(db, redis_client, user, ip_address)


def _issue_token_pair(db: Session, user: User, family_id: uuid.UUID) -> dict:
    access_token = create_access_token(subject=str(user.id), role=user.role.value)
    raw_refresh_token, token_hash = _generate_refresh_token()
    db.add(
        RefreshToken(
            user_id=user.id,
            token_hash=token_hash,
            family_id=family_id,
            expires_at=datetime.now(timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        )
    )
    db.commit()
    return {"access_token": access_token, "refresh_token": raw_refresh_token, "token_type": "bearer"}


def _revoke_family(db: Session, token_row: RefreshToken) -> None:
    now = datetime.now(timezone.utc)
    query = db.query(RefreshToken).filter(RefreshToken.revoked.is_(False))
    if token_row.family_id is not None:
        query = query.filter(RefreshToken.family_id == token_row.family_id)
    else:
        # Legacy token without a family: revoke all of the user's sessions.
        query = query.filter(RefreshToken.user_id == token_row.user_id)
    query.update({"revoked": True, "revoked_at": now}, synchronize_session=False)


def revoke_all_user_tokens(db: Session, user_id) -> int:
    """Revoke every active refresh token for a user (deactivation, role change, reset)."""
    count = (
        db.query(RefreshToken)
        .filter(RefreshToken.user_id == user_id, RefreshToken.revoked.is_(False))
        .update({"revoked": True, "revoked_at": datetime.now(timezone.utc)}, synchronize_session=False)
    )
    db.commit()
    return count


def refresh_access_token(db: Session, raw_refresh_token: str) -> dict:
    token_hash = hashlib.sha256(raw_refresh_token.encode()).hexdigest()
    # Locked, so that of two simultaneous uses the second one sees that the token was already used.
    token_row = db.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).with_for_update().first()

    if not token_row:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token is invalid or expired.")

    if token_row.revoked:
        # A rotated-out token was presented again: either the client replayed
        # an old token or it was stolen. Fail closed - kill the whole family.
        logger.warning("Refresh token reuse detected for user %s; revoking token family.", token_row.user_id)
        _revoke_family(db, token_row)
        db.commit()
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

    # Rotation: retire the presented token, issue a new one in the same family.
    token_row.revoked = True
    token_row.revoked_at = datetime.now(timezone.utc)
    return _issue_token_pair(db, user, family_id=token_row.family_id or uuid.uuid4())


def revoke_refresh_token(db: Session, raw_refresh_token: str) -> None:
    token_hash = hashlib.sha256(raw_refresh_token.encode()).hexdigest()
    token_row = db.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()
    if token_row:
        # Logging out ends the whole session family (this device's lineage).
        _revoke_family(db, token_row)
        db.commit()


def get_user_by_id(db: Session, user_id: str) -> User | None:
    try:
        return db.query(User).filter(User.id == uuid.UUID(user_id)).first()
    except ValueError:
        return None


def verify_email_code(db: Session, email: str, code: str) -> User:
    user = find_user(db, email)
    if not user:
        # Same response as a wrong code - don't reveal whether the account exists.
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid verification code.")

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

    if not secrets.compare_digest(user.verification_code, _hash_code(code.strip())):
        user.verification_attempts = (user.verification_attempts or 0) + 1
        if user.verification_attempts >= settings.OTP_MAX_ATTEMPTS:
            user.verification_code = None
            user.verification_expires_at = None
            db.commit()
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "Too many incorrect attempts. This code has been invalidated - please request a new code.",
            )
        db.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid verification code.")

    user.is_verified = True
    user.verification_code = None
    user.verification_expires_at = None
    user.verification_attempts = 0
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
    if count_hit(redis_client, window_key, RESEND_WINDOW_SECONDS, RESEND_MAX_PER_WINDOW) > RESEND_MAX_PER_WINDOW:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Too many verification email requests. Please try again later.",
        )

    redis_client.setex(cooldown_key, RESEND_COOLDOWN_SECONDS, "1")

    user = find_user(db, email)
    if not user or user.is_verified:
        return  # the caller gets the same answer, so it does not show which addresses have accounts

    code = _generate_verification_code()
    user.verification_code = _hash_code(code)
    user.verification_expires_at = datetime.now(timezone.utc) + timedelta(minutes=VERIFICATION_CODE_TTL_MINUTES)
    user.verification_attempts = 0
    db.commit()
    send_verification_email(user.email, user.full_name, code)


def request_password_reset(db: Session, email: str):
    """
    Create a 6-digit password reset code if the account exists. Returns a function that emails it, or None.
    The route calls it after answering, so the time taken does not show whether the account exists.
    """
    user = find_user(db, email)
    if not user or not user.is_active:
        return None

    code = _generate_verification_code()
    user.reset_code = _hash_code(code)
    user.reset_expires_at = datetime.now(timezone.utc) + timedelta(minutes=RESET_CODE_TTL_MINUTES)
    user.reset_attempts = 0
    db.commit()

    address, name = user.email, user.full_name
    return lambda: _email_reset_code(address, name, code)


def _email_reset_code(address: str, name: str, code: str) -> None:
    try:
        send_password_reset_email(address, name, code)
    except Exception as exc:  # noqa: BLE001 - nobody is waiting for this answer
        logger.warning("Failed to deliver password reset email: %s", getattr(exc, "detail", None) or type(exc).__name__)


def reset_password_with_code(db: Session, email: str, code: str, new_password: str) -> None:
    """Verify the 6-digit reset code, update the password, and revoke existing sessions."""
    user = find_user(db, email)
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
        user.reset_attempts = (user.reset_attempts or 0) + 1
        if user.reset_attempts >= settings.OTP_MAX_ATTEMPTS:
            # Burn the code: the attacker's remaining search space is gone and
            # the real owner simply requests a new one.
            user.reset_code = None
            user.reset_expires_at = None
        db.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid or expired reset code.")

    user.hashed_password = hash_password(new_password)
    user.reset_code = None
    user.reset_expires_at = None
    user.reset_attempts = 0

    # Revoke all active refresh tokens for this user so old sessions cannot be reused.
    db.query(RefreshToken).filter(
        RefreshToken.user_id == user.id,
        RefreshToken.revoked.is_(False),
    ).update({"revoked": True, "revoked_at": datetime.now(timezone.utc)}, synchronize_session=False)

    db.commit()
