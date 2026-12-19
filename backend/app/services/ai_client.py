"""Shared OpenAI-compatible chat completion client (configured for Groq by default)."""

import logging

import requests
from fastapi import HTTPException, status

from app.core.config import settings

logger = logging.getLogger(__name__)

DEFAULT_AI_BASE_URL = "https://api.groq.com/openai/v1"
DEFAULT_AI_MODEL = "openai/gpt-oss-20b"


def _extract_error_message(response: requests.Response) -> str:
    try:
        payload = response.json()
        err = payload.get("error")
        if isinstance(err, dict) and err.get("message"):
            return str(err["message"])
        if isinstance(payload.get("detail"), str):
            return payload["detail"]
    except ValueError:
        pass
    text = (response.text or "").strip()
    return text[:300] if text else f"HTTP {response.status_code}"


def request_chat_completion(
    messages: list[dict],
    *,
    max_tokens: int = 500,
    temperature: float = 0.4,
    timeout: int = 30,
) -> str:
    """
    Calls `{AI_BASE_URL}/chat/completions` using `AI_API_KEY` (falling back to
    `OPENAI_API_KEY` only if `AI_API_KEY` is unset).
    """
    api_key = (settings.AI_API_KEY or settings.OPENAI_API_KEY or "").strip()
    if not api_key:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "The AI assistant is not configured. Set AI_API_KEY in the environment.",
        )

    base_url = (settings.AI_BASE_URL or DEFAULT_AI_BASE_URL).strip().rstrip("/")
    model = (settings.AI_MODEL or DEFAULT_AI_MODEL).strip()
    url = f"{base_url}/chat/completions"

    try:
        response = requests.post(
            url,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": model,
                "messages": messages,
                "max_tokens": max_tokens,
                "temperature": temperature,
            },
            timeout=timeout,
        )
    except requests.exceptions.Timeout:
        logger.warning("AI provider request timed out (%s, model=%s).", url, model)
        raise HTTPException(status.HTTP_504_GATEWAY_TIMEOUT, "The AI assistant took too long to respond.")
    except requests.RequestException as exc:
        logger.exception("AI provider connection failed (%s): %s", url, exc)
        raise HTTPException(
            status.HTTP_502_BAD_GATEWAY,
            f"Could not reach AI provider ({base_url}). Please try again.",
        )

    if response.status_code != 200:
        logger.error(
            "AI provider returned non-200 status %s from %s (model=%s): %s",
            response.status_code,
            url,
            model,
            response.text,
        )
        detail = _extract_error_message(response)
        raise HTTPException(
            status.HTTP_502_BAD_GATEWAY,
            f"AI provider error ({response.status_code}): {detail}",
        )

    try:
        data = response.json()
        return data["choices"][0]["message"]["content"].strip()
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        logger.error("Unexpected AI provider response shape from %s: %s", url, response.text)
        raise HTTPException(
            status.HTTP_502_BAD_GATEWAY,
            f"AI provider returned an unexpected response format: {exc}",
        )
