"""
AI assistant chat call.

Unlike Module 7's generate_explanation() (best-effort, returns None on
failure), this function RAISES on failure - the assistant IS the feature
here, there's no meaningful fallback response to give instead.
"""

from app.services.ai_client import request_chat_completion

REQUEST_TIMEOUT = 30

SYSTEM_PROMPT = (
    "You are the CyberGuard AI Security Assistant, embedded in a cybersecurity platform. "
    "You help users understand vulnerabilities, recommend mitigations, summarize their "
    "security alerts, and answer general security questions. Be concise, practical, and "
    "avoid unnecessary jargon. When the user's current security context is provided, ground "
    "your answers in it rather than speaking generically. Never provide instructions for "
    "actually carrying out an attack, even if framed as educational - explain concepts and "
    "defenses instead."
)


def generate_assistant_reply(context_summary: str, conversation: list[dict]) -> str:
    messages = [
        {"role": "system", "content": f"{SYSTEM_PROMPT}\n\n{context_summary}"},
        *conversation,
    ]
    return request_chat_completion(
        messages,
        max_tokens=500,
        temperature=0.4,
        timeout=REQUEST_TIMEOUT,
    )
