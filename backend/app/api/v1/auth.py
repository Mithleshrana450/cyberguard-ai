"""
Auth routes.

Notice how thin these are - each route is basically:
  1. Take validated input (Pydantic schema does the validation)
  2. Call a service function
  3. Return the result

All the actual logic (password checks, token generation, error handling)
lives in app/services/auth_service.py. This is the "thin routes, fat
services" pattern mentioned in the architecture doc.
"""

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.deps import get_current_user
from app.core.rate_limit import get_client_ip, rate_limit
from app.core.redis_client import get_redis
from app.core.session_cookie import (
    clear_refresh_cookie,
    csrf_token_for,
    read_refresh_cookie,
    require_csrf,
    set_refresh_cookie,
)
from app.core.turnstile import verify_turnstile_token
from app.db.session import get_db
from app.models.user import User
from app.schemas.auth import (
    ForgotPasswordRequest,
    MessageResponse,
    ResendVerificationRequest,
    ResetPasswordRequest,
    TokenResponse,
    UserCreate,
    UserLogin,
    UserResponse,
    VerifyEmailRequest,
)
from app.services import auth_service

router = APIRouter(prefix="/auth", tags=["Authentication"])

# Per-client-IP limits. OTP endpoints are additionally protected by a
# per-code attempt counter in auth_service (OTP_MAX_ATTEMPTS).
_RL_REGISTER = Depends(rate_limit("register", 10, 3600))
_RL_LOGIN = Depends(rate_limit("login", 20, 300))
_RL_OTP = Depends(rate_limit("otp", 20, 900))
_RL_EMAIL = Depends(rate_limit("email", 10, 900))
_RL_REFRESH = Depends(rate_limit("refresh", 60, 300))


@router.post(
    "/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED, dependencies=[_RL_REGISTER]
)
def register(payload: UserCreate, request: Request, db: Session = Depends(get_db)):
    ip_address = get_client_ip(request)
    verify_turnstile_token(payload.turnstile_token, ip_address)
    user = auth_service.register_user(
        db, payload.email, payload.password, payload.full_name, organization_name=payload.organization_name
    )
    return user


@router.post("/verify-email", response_model=MessageResponse, dependencies=[_RL_OTP])
def verify_email(payload: VerifyEmailRequest, db: Session = Depends(get_db)):
    auth_service.verify_email_code(db, payload.email, payload.code)
    return MessageResponse(message="Email verified successfully. You may now sign in.")


@router.post("/resend-verification", response_model=MessageResponse, dependencies=[_RL_EMAIL])
def resend_verification(
    payload: ResendVerificationRequest,
    db: Session = Depends(get_db),
    redis_client=Depends(get_redis),
):
    auth_service.resend_verification_code(db, redis_client, payload.email)
    return MessageResponse(message="If the account exists and is unverified, a new verification code has been sent.")


@router.post("/forgot-password", response_model=MessageResponse, dependencies=[_RL_EMAIL])
def forgot_password(payload: ForgotPasswordRequest, background: BackgroundTasks, db: Session = Depends(get_db)):
    send = auth_service.request_password_reset(db, payload.email)
    if send:
        background.add_task(send)
    return MessageResponse(message="If an account exists for that email, a reset code has been sent.")


@router.post("/reset-password", response_model=MessageResponse, dependencies=[_RL_OTP])
def reset_password(payload: ResetPasswordRequest, db: Session = Depends(get_db)):
    auth_service.reset_password_with_code(db, payload.email, payload.code, payload.new_password)
    return MessageResponse(message="Password updated successfully. You may now sign in.")


def _session_response(response: Response, tokens: dict) -> TokenResponse:
    """Move the refresh token into the httpOnly cookie; the body never carries it."""
    raw_refresh = tokens["refresh_token"]
    set_refresh_cookie(response, raw_refresh)
    response.headers["Cache-Control"] = "no-store"
    return TokenResponse(
        access_token=tokens["access_token"],
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        csrf_token=csrf_token_for(raw_refresh),
    )


@router.post("/login", response_model=TokenResponse, dependencies=[_RL_LOGIN])
def login(
    payload: UserLogin,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    redis_client=Depends(get_redis),
):
    # Behind Render/Cloudflare set TRUST_PROXY_HEADERS=true so the real
    # client IP (not the proxy's) feeds brute-force detection.
    ip_address = get_client_ip(request)
    verify_turnstile_token(payload.turnstile_token, ip_address)
    tokens = auth_service.authenticate_and_issue_tokens(
        db, payload.email, payload.password, ip_address, redis_client
    )
    return _session_response(response, tokens)


@router.post("/refresh", response_model=TokenResponse, dependencies=[_RL_REFRESH])
def refresh(request: Request, response: Response, db: Session = Depends(get_db)):
    raw = read_refresh_cookie(request)
    if raw is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "No active session.")
    require_csrf(request, raw)
    try:
        tokens = auth_service.refresh_access_token(db, raw)
    except HTTPException as exc:
        if exc.status_code == status.HTTP_401_UNAUTHORIZED:
            # Return the error WITH a cookie deletion so a dead token is not resent forever.
            clear_refresh_cookie(response)
            raise HTTPException(exc.status_code, exc.detail, headers={"set-cookie": response.headers["set-cookie"]})
        raise
    return _session_response(response, tokens)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT, dependencies=[_RL_REFRESH])
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    # The cookie (plus its CSRF token) is sufficient proof to revoke the session,
    # even when the access token has already expired.
    raw = read_refresh_cookie(request)
    if raw is not None:
        require_csrf(request, raw)
        auth_service.revoke_refresh_token(db, raw)
    clear_refresh_cookie(response)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user)):
    return current_user
