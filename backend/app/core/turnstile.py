"""Cloudflare Turnstile CAPTCHA verification helper."""

import logging

import requests
from fastapi import HTTPException, status

from app.core.config import settings

logger = logging.getLogger(__name__)

TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"


def verify_turnstile_token(token: str | None, remote_ip: str | None = None) -> None:
    """
    Verifies a Cloudflare Turnstile response token against Cloudflare's siteverify API.
    If TURNSTILE_SECRET_KEY is configured, missing or invalid tokens fail with 400 Bad Request.
    """
    secret = settings.TURNSTILE_SECRET_KEY.strip()
    if not secret:
        if settings.ENVIRONMENT.lower() == "production":
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "CAPTCHA verification is not configured on the server.",
            )
        return

    if not token or not token.strip():
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "CAPTCHA verification is required.")

    payload = {"secret": secret, "response": token.strip()}
    if remote_ip and remote_ip != "unknown":
        payload["remoteip"] = remote_ip

    try:
        resp = requests.post(TURNSTILE_VERIFY_URL, data=payload, timeout=10)
        resp.raise_for_status()
        result = resp.json()
    except requests.RequestException as exc:
        logger.warning("Turnstile siteverify request failed: %s", exc)
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "CAPTCHA verification failed. Please try again.",
        )

    if not result.get("success"):
        logger.info("Turnstile rejected token: %s", result.get("error-codes"))
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "Invalid CAPTCHA token. Please complete the challenge again.",
        )
