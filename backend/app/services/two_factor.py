"""
Two-factor sign-in.

* The code comes from an authenticator app (TOTP: SHA-1, 6 digits, 30 seconds). A code works once.
* The app's secret is stored encrypted with a key derived from SECRET_KEY. If SECRET_KEY changes, the
  stored secrets cannot be read any more: people then sign in with a backup code and set it up again.
* Backup codes are random (50 bits), stored as hashes and work once.
* After a correct password the server returns a signed ticket instead of a session. It is valid for
  five minutes, only for the second step, and stops working when the password changes.
* Wrong codes are counted per account, across sign-in and settings.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets
import struct
import time
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import jwt
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fastapi import HTTPException, status
from reportlab.graphics.barcode.qrencoder import QRCode, QRErrorCorrectLevel
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import decode_token, verify_password
from app.models.refresh_token import RefreshToken
from app.models.two_factor import BackupCode, TwoFactor
from app.models.user import User
from app.services import email_service
from app.services.audit_log import record_audit_log

logger = logging.getLogger(__name__)

STEP_SECONDS = 30
TICKET_MINUTES = 5
BACKUP_CODES = 10
MAX_WRONG = 5
WRONG_WINDOW = 15 * 60
_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # without characters that look alike


def _now() -> datetime:
    return datetime.now(timezone.utc)


# --------------------------------------------------------------------------
# secrets and codes
# --------------------------------------------------------------------------

def _fernet() -> Fernet:
    key = HKDF(algorithm=SHA256(), length=32, salt=None, info=b"cyberguard two-factor secret").derive(
        settings.SECRET_KEY.encode())
    return Fernet(base64.urlsafe_b64encode(key))


def code_at(secret: str, step: int) -> str:
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    at = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[at:at + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def _matching_step(row: TwoFactor, code: str) -> int | None:
    """The time step a code belongs to: now, or one before or after for clocks that differ a little."""
    try:
        secret = _fernet().decrypt(row.secret_encrypted.encode()).decode()
    except InvalidToken:
        logger.error("A two-factor secret cannot be decrypted. Was SECRET_KEY changed?")
        return None
    current = int(time.time()) // STEP_SECONDS
    found = None
    for step in (current - 1, current, current + 1):
        if hmac.compare_digest(code_at(secret, step), code) and step > row.last_step:
            found = step
    return found


def _hash(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def _use_code(db: Session, user: User, code: str) -> bool:
    """Accept a code and mark it as used, in one conditional update, so it cannot be used twice at once."""
    code = "".join(c for c in code.upper() if c.isalnum())
    row = db.get(TwoFactor, user.id, populate_existing=True)
    if row is None:
        return False
    if len(code) == 6 and code.isascii() and code.isdigit():
        step = _matching_step(row, code)
        return step is not None and db.query(TwoFactor).filter(
            TwoFactor.user_id == user.id, TwoFactor.last_step < step,
        ).update({"last_step": step}, synchronize_session=False) == 1
    return db.query(BackupCode).filter(
        BackupCode.user_id == user.id, BackupCode.code_hash == _hash(code), BackupCode.used_at.is_(None),
    ).update({"used_at": _now()}, synchronize_session=False) == 1


def _check_code(db: Session, redis_client, user: User, code: str) -> None:
    """Raises unless the code is right. The attempt is counted before looking, so parallel guesses count too."""
    key = f"two_factor_wrong:{user.id}"
    tries = redis_client.incr(key)
    if tries == 1:
        redis_client.expire(key, WRONG_WINDOW)
    if tries > MAX_WRONG:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                            "Too many wrong codes. Please wait 15 minutes and try again.")
    if not _use_code(db, user, code):
        db.rollback()
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "This code is wrong or was already used. Wait for the next code and try again.")
    redis_client.delete(key)


def _check_password(redis_client, user: User, password: str) -> None:
    key = f"two_factor_password:{user.id}"
    tries = redis_client.incr(key)
    if tries == 1:
        redis_client.expire(key, WRONG_WINDOW)
    if tries > MAX_WRONG:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                            "Too many wrong passwords. Please wait 15 minutes and try again.")
    if not verify_password(password, user.hashed_password):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "The password is wrong.")
    redis_client.delete(key)


def confirm_identity(db: Session, redis_client, user: User, password: str, code: str) -> None:
    """Before something that cannot be undone: the password, and a code when two-factor sign-in is on."""
    _check_password(redis_client, user, password)
    if is_enabled(db, user.id):
        _check_code(db, redis_client, user, code)


# --------------------------------------------------------------------------
# sign-in
# --------------------------------------------------------------------------

def is_enabled(db: Session, user_id) -> bool:
    return db.query(TwoFactor.user_id).filter(TwoFactor.user_id == user_id,
                                              TwoFactor.enabled_at.is_not(None)).first() is not None


def _password_mark(user: User) -> str:
    return hmac.new(settings.SECRET_KEY.encode(), f"two-factor:{user.hashed_password}".encode(),
                    hashlib.sha256).hexdigest()[:32]


def issue_ticket(user: User) -> str:
    # Another `type` than access tokens, so it opens nothing but the second step.
    return jwt.encode({"sub": str(user.id), "type": "two_factor", "pw": _password_mark(user),
                       "exp": _now() + timedelta(minutes=TICKET_MINUTES)}, settings.SECRET_KEY, settings.ALGORITHM)


def user_for_ticket(db: Session, ticket: str) -> User:
    claims = decode_token(ticket) or {}
    user = db.get(User, uuid.UUID(claims["sub"])) if claims.get("type") == "two_factor" else None
    if (user is None or not user.is_active or not is_enabled(db, user.id)
            or not hmac.compare_digest(str(claims.get("pw")), _password_mark(user))):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "This sign-in took too long. Please start again.")
    return user


def finish_sign_in(db: Session, redis_client, ticket: str, code: str, ip_address: str) -> User:
    from app.services import siem_service

    user = user_for_ticket(db, ticket)
    try:
        _check_code(db, redis_client, user, code)
    except HTTPException:
        siem_service.record_login_attempt(db, redis_client, user.email, ip_address, success=False, user_id=user.id)
        raise
    db.commit()
    return user


# --------------------------------------------------------------------------
# settings
# --------------------------------------------------------------------------

def get_status(db: Session, user: User) -> dict:
    row = db.get(TwoFactor, user.id)
    on = row is not None and row.enabled_at is not None
    left = db.query(BackupCode).filter(BackupCode.user_id == user.id, BackupCode.used_at.is_(None)).count() if on else 0
    return {"enabled": on, "enabled_at": row.enabled_at if on else None, "backup_codes_left": left}


def _refuse_if_on(db: Session, user: User) -> None:
    if is_enabled(db, user.id):
        raise HTTPException(status.HTTP_409_CONFLICT, "Two-factor sign-in is already on.")


def begin(db: Session, redis_client, user: User, password: str) -> dict:
    """A new secret, not active until a first code confirms that the app has it."""
    _refuse_if_on(db, user)
    _check_password(redis_client, user, password)
    secret = base64.b32encode(secrets.token_bytes(20)).decode()
    db.merge(TwoFactor(user_id=user.id, secret_encrypted=_fernet().encrypt(secret.encode()).decode(), enabled_at=None,
                       last_step=0, created_at=_now()))
    db.commit()
    issuer = quote(settings.APP_NAME)
    uri = f"otpauth://totp/{issuer}:{quote(user.email)}?secret={secret}&issuer={issuer}"
    qr = QRCode(None, QRErrorCorrectLevel.M)
    qr.addData(uri)
    qr.make()
    size = range(qr.getModuleCount())
    return {"secret": secret, "uri": uri, "qr": ["".join("1" if qr.isDark(y, x) else "0" for x in size) for y in size]}


def _new_backup_codes(db: Session, user: User) -> list[str]:
    db.query(BackupCode).filter(BackupCode.user_id == user.id).delete(synchronize_session=False)
    codes = ["".join(secrets.choice(_ALPHABET) for _ in range(10)) for _ in range(BACKUP_CODES)]
    db.add_all(BackupCode(user_id=user.id, code_hash=_hash(c)) for c in codes)
    return [f"{c[:5]}-{c[5:]}" for c in codes]


def enable(db: Session, redis_client, user: User, code: str, current_refresh_token: str | None) -> list[str]:
    """Turn it on. Other devices are signed out, because they signed in with only the password."""
    _refuse_if_on(db, user)
    if db.get(TwoFactor, user.id) is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Start the set-up first.")
    # Old backup codes do not exist here, so only a code from the app can pass.
    _check_code(db, redis_client, user, code)
    changed = db.query(TwoFactor).filter(TwoFactor.user_id == user.id, TwoFactor.enabled_at.is_(None)).update(
        {"enabled_at": _now()}, synchronize_session=False)
    if not changed:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Two-factor sign-in is already on.")
    codes = _new_backup_codes(db, user)
    sessions = db.query(RefreshToken).filter(RefreshToken.user_id == user.id, RefreshToken.revoked.is_(False))
    if current_refresh_token:
        mine = db.query(RefreshToken.family_id).filter(
            RefreshToken.user_id == user.id, RefreshToken.revoked.is_(False),
            RefreshToken.token_hash == _hash(current_refresh_token)).scalar()
        if mine is not None:
            sessions = sessions.filter(RefreshToken.family_id.is_distinct_from(mine))
    sessions.update({"revoked": True, "revoked_at": _now()}, synchronize_session=False)
    record_audit_log(db, user.id, "two_factor.enabled", target_user_id=user.id, commit=False)
    db.commit()
    return codes


def _require_on(db: Session, user: User) -> None:
    if not is_enabled(db, user.id):
        raise HTTPException(status.HTTP_409_CONFLICT, "Two-factor sign-in is not on.")


def replace_backup_codes(db: Session, redis_client, user: User, password: str, code: str) -> list[str]:
    _require_on(db, user)
    _check_password(redis_client, user, password)
    _check_code(db, redis_client, user, code)
    codes = _new_backup_codes(db, user)
    record_audit_log(db, user.id, "two_factor.new_codes", target_user_id=user.id, commit=False)
    db.commit()
    return codes


def _remove(db: Session, user_id) -> None:
    db.query(BackupCode).filter(BackupCode.user_id == user_id).delete(synchronize_session=False)
    db.query(TwoFactor).filter(TwoFactor.user_id == user_id).delete(synchronize_session=False)


def disable(db: Session, redis_client, user: User, password: str, code: str) -> None:
    _require_on(db, user)
    _check_password(redis_client, user, password)
    _check_code(db, redis_client, user, code)
    _remove(db, user.id)
    record_audit_log(db, user.id, "two_factor.disabled", target_user_id=user.id, commit=False)
    db.commit()


def reset_by_admin(db: Session, actor: User, target_id) -> User:
    """For someone who lost the phone and the backup codes. Not for yourself: that needs a code."""
    target = db.get(User, target_id)
    if target is None or target.deleted_at is not None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found.")
    if target.id == actor.id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Turn off your own two-factor sign-in under Settings.")
    _require_on(db, target)
    _remove(db, target.id)
    db.query(RefreshToken).filter(RefreshToken.user_id == target.id, RefreshToken.revoked.is_(False)).update(
        {"revoked": True, "revoked_at": _now()}, synchronize_session=False)
    record_audit_log(db, actor.id, "two_factor.reset", target_user_id=target.id, commit=False)
    db.commit()
    return target


def tell_owner(address: str, what: str, advice: str | None = None) -> None:
    """Run after the answer. A failed email must not undo the change."""
    if not email_service.is_email_configured():
        return
    try:
        email_service.send_security_email(address, what, advice)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Account email failed: %s", getattr(exc, "detail", None) or type(exc).__name__)
