"""Email delivery helper for account verification (HTTPS APIs + SMTP fallback)."""

from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import html
import logging
import smtplib
import ssl

from fastapi import HTTPException, status
import requests

from app.core.config import settings

logger = logging.getLogger(__name__)

BREVO_API_URL = "https://api.brevo.com/v3/smtp/email"
RESEND_API_URL = "https://api.resend.com/emails"


def _build_verification_html(full_name: str, code: str) -> str:
    safe_name = html.escape(full_name or "Analyst")
    safe_code = html.escape(code)
    safe_url = html.escape(settings.FRONTEND_URL.rstrip("/"))
    return f"""\
<!doctype html>
<html>
  <body style="margin:0;padding:0;background-color:#060A12;font-family:Inter,Arial,sans-serif;color:#E2E8F0;">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="padding:32px 16px;">
      <tr>
        <td align="center">
          <table role="presentation" width="100%" style="max-width:480px;background-color:#0B1120;border:1px solid #1E293B;border-radius:16px;padding:28px;">
            <tr>
              <td>
                <div style="font-size:18px;font-weight:700;color:#FFFFFF;margin-bottom:6px;">
                  CyberGuard <span style="color:#06B6D4;">AI</span>
                </div>
                <p style="font-size:13px;color:#94A3B8;margin:0 0 20px;">
                  Enterprise Threat Intelligence &amp; SOC Platform
                </p>
                <p style="font-size:14px;line-height:1.6;margin:0 0 16px;">
                  Hello {safe_name},
                </p>
                <p style="font-size:14px;line-height:1.6;color:#CBD5E1;margin:0 0 20px;">
                  Use the 6-digit verification code below to verify your email address and activate your CyberGuard AI account. This code expires in <strong>15 minutes</strong>.
                </p>
                <div style="background-color:#060A12;border:1px solid #1E293B;border-radius:12px;padding:18px;text-align:center;margin:0 0 22px;">
                  <span style="font-family:'JetBrains Mono',Consolas,monospace;font-size:28px;font-weight:700;letter-spacing:8px;color:#22D3EE;">
                    {safe_code}
                  </span>
                </div>
                <p style="font-size:12px;color:#64748B;margin:0;">
                  Workspace: <a href="{safe_url}" style="color:#22D3EE;text-decoration:none;">{safe_url}</a><br/>
                  If you did not create this account, you can safely ignore this email.
                </p>
              </td>
            </tr>
          </table>
        </td>
      </tr>
    </table>
  </body>
</html>
"""


class EmailDeliveryError(HTTPException):
    """`temporary`: the provider did not answer or had an error of its own, so trying again later can work.
    Otherwise it refused the email: a wrong key, sender or recipient."""

    def __init__(self, temporary: bool):
        self.temporary = temporary
        if temporary:
            super().__init__(status.HTTP_503_SERVICE_UNAVAILABLE,
                             "The email service is not answering right now. Please try again in a few minutes.")
        else:
            super().__init__(status.HTTP_502_BAD_GATEWAY,
                             "The email service refused the email. The reason is in the server log.")


def _delivery_error(provider: str, exc: Exception) -> EmailDeliveryError:
    """Log what the provider said (one line, without the key or the recipient) and classify it."""
    response = getattr(exc, "response", None)
    if response is not None:
        temporary = response.status_code >= 500 or response.status_code == 429
        reason = f"HTTP {response.status_code} {response.text[:300]}"
    elif isinstance(exc, smtplib.SMTPRecipientsRefused):
        temporary, reason = False, "recipient refused"
    elif isinstance(exc, smtplib.SMTPResponseException):
        temporary, reason = exc.smtp_code < 500, f"SMTP {exc.smtp_code}"
    else:
        temporary, reason = True, type(exc).__name__
    logger.error("%s email delivery failed (%s): %s", provider, "temporary" if temporary else "refused",
                 " ".join(reason.split()))
    return EmailDeliveryError(temporary)


def _send_via_brevo(to_email: str, full_name: str, subject: str, plain_body: str, html_body: str) -> None:
    sender = settings.SMTP_SENDER.strip()
    if not sender:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "SMTP_SENDER must be set to your verified Brevo sender email.",
        )

    try:
        resp = requests.post(
            BREVO_API_URL,
            headers={
                "api-key": settings.BREVO_API_KEY.strip(),
                "Content-Type": "application/json",
                "accept": "application/json",
            },
            json={
                "sender": {"name": settings.APP_NAME, "email": sender},
                "to": [{"email": to_email, "name": full_name or to_email}],
                "subject": subject,
                "htmlContent": html_body,
                "textContent": plain_body,
            },
            timeout=15,
        )
        resp.raise_for_status()
    except requests.RequestException as exc:
        raise _delivery_error("Brevo", exc) from exc


def _send_via_resend(to_email: str, subject: str, plain_body: str, html_body: str) -> None:
    sender = settings.SMTP_SENDER.strip() or f"{settings.APP_NAME} <onboarding@resend.dev>"
    try:
        resp = requests.post(
            RESEND_API_URL,
            headers={
                "Authorization": f"Bearer {settings.RESEND_API_KEY.strip()}",
                "Content-Type": "application/json",
            },
            json={
                "from": sender,
                "to": [to_email],
                "subject": subject,
                "html": html_body,
                "text": plain_body,
            },
            timeout=15,
        )
        resp.raise_for_status()
    except requests.RequestException as exc:
        raise _delivery_error("Resend", exc) from exc


def _send_via_smtp(to_email: str, subject: str, plain_body: str, html_body: str) -> None:
    server = settings.SMTP_SERVER.strip()
    sender = settings.SMTP_SENDER.strip()
    password = settings.SMTP_PASSWORD
    port = int(settings.SMTP_PORT or 587)

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = to_email
    msg.attach(MIMEText(plain_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))

    try:
        context = ssl.create_default_context()
        if port == 465:
            with smtplib.SMTP_SSL(server, port, timeout=15, context=context) as smtp:
                smtp.login(sender, password)
                smtp.sendmail(sender, [to_email], msg.as_string())
        else:
            with smtplib.SMTP(server, port, timeout=15) as smtp:
                smtp.ehlo()
                smtp.starttls(context=context)
                smtp.ehlo()
                smtp.login(sender, password)
                smtp.sendmail(sender, [to_email], msg.as_string())
    except (smtplib.SMTPException, OSError) as exc:
        raise _delivery_error("SMTP", exc) from exc


def send_verification_email(to_email: str, full_name: str, code: str) -> None:
    """
    Sends a 6-digit HTML verification email.
    Prefers HTTPS APIs (Brevo / Resend, works on Render Free Tier) and falls back to SMTP.
    """
    subject = "Verify your CyberGuard AI account"
    plain_body = (
        f"Hello {full_name or 'Analyst'},\n\n"
        f"Your CyberGuard AI verification code is: {code}\n"
        f"This code expires in 15 minutes.\n"
    )
    html_body = _build_verification_html(full_name, code)

    if settings.BREVO_API_KEY.strip():
        _send_via_brevo(to_email, full_name, subject, plain_body, html_body)
        return

    if settings.RESEND_API_KEY.strip():
        _send_via_resend(to_email, subject, plain_body, html_body)
        return

    if settings.SMTP_SERVER.strip() and settings.SMTP_SENDER.strip() and settings.SMTP_PASSWORD:
        _send_via_smtp(to_email, subject, plain_body, html_body)
        return

    if settings.ENVIRONMENT.lower() == "production":
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Email delivery is not configured on the server.",
        )
    logger.warning(
        "Email delivery not configured (set BREVO_API_KEY, RESEND_API_KEY, or SMTP_*); skipping email to %s.",
        to_email,
    )


def _build_password_reset_html(full_name: str, code: str) -> str:
    safe_name = html.escape(full_name or "Analyst")
    safe_code = html.escape(code)
    safe_url = html.escape(settings.FRONTEND_URL.rstrip("/"))
    return f"""\
<!doctype html>
<html>
  <body style="margin:0;padding:0;background-color:#060A12;font-family:Inter,Arial,sans-serif;color:#E2E8F0;">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="padding:32px 16px;">
      <tr>
        <td align="center">
          <table role="presentation" width="100%" style="max-width:480px;background-color:#0B1120;border:1px solid #1E293B;border-radius:16px;padding:28px;">
            <tr>
              <td>
                <div style="font-size:18px;font-weight:700;color:#FFFFFF;margin-bottom:6px;">
                  CyberGuard <span style="color:#06B6D4;">AI</span>
                </div>
                <p style="font-size:13px;color:#94A3B8;margin:0 0 20px;">
                  Password Reset Request
                </p>
                <p style="font-size:14px;line-height:1.6;margin:0 0 16px;">
                  Hello {safe_name},
                </p>
                <p style="font-size:14px;line-height:1.6;color:#CBD5E1;margin:0 0 20px;">
                  Use the 6-digit recovery code below to reset your CyberGuard AI password. This code expires in <strong>15 minutes</strong>.
                </p>
                <div style="background-color:#060A12;border:1px solid #1E293B;border-radius:12px;padding:18px;text-align:center;margin:0 0 22px;">
                  <span style="font-family:'JetBrains Mono',Consolas,monospace;font-size:28px;font-weight:700;letter-spacing:8px;color:#22D3EE;">
                    {safe_code}
                  </span>
                </div>
                <p style="font-size:12px;color:#64748B;margin:0;">
                  Workspace: <a href="{safe_url}" style="color:#22D3EE;text-decoration:none;">{safe_url}</a><br/>
                  If you did not request a password reset, you can safely ignore this email — your password will remain unchanged.
                </p>
              </td>
            </tr>
          </table>
        </td>
      </tr>
    </table>
  </body>
</html>
"""


def send_password_reset_email(to_email: str, full_name: str, code: str) -> None:
    """
    Sends a 6-digit HTML password reset email.
    Prefers HTTPS APIs (Brevo / Resend, works on Render Free Tier) and falls back to SMTP.
    """
    subject = "Reset your CyberGuard AI password"
    plain_body = (
        f"Hello {full_name or 'Analyst'},\n\n"
        f"Your CyberGuard AI password reset code is: {code}\n"
        f"This code expires in 15 minutes.\n\n"
        f"If you did not request this, you can safely ignore this email.\n"
    )
    html_body = _build_password_reset_html(full_name, code)

    if settings.BREVO_API_KEY.strip():
        _send_via_brevo(to_email, full_name, subject, plain_body, html_body)
        return

    if settings.RESEND_API_KEY.strip():
        _send_via_resend(to_email, subject, plain_body, html_body)
        return

    if settings.SMTP_SERVER.strip() and settings.SMTP_SENDER.strip() and settings.SMTP_PASSWORD:
        _send_via_smtp(to_email, subject, plain_body, html_body)
        return

    if settings.ENVIRONMENT.lower() == "production":
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Email delivery is not configured on the server.",
        )
    logger.warning(
        "Email delivery not configured (set BREVO_API_KEY, RESEND_API_KEY, or SMTP_*); skipping password reset email to %s.",
        to_email,
    )


def is_email_configured() -> bool:
    return bool(
        settings.BREVO_API_KEY.strip()
        or settings.RESEND_API_KEY.strip()
        or (settings.SMTP_SERVER.strip() and settings.SMTP_SENDER.strip() and settings.SMTP_PASSWORD)
    )


def _send(to_email: str, subject: str, plain_body: str, html_body: str) -> None:
    """Send through the configured provider. Raises HTTPException when that fails."""
    if settings.BREVO_API_KEY.strip():
        _send_via_brevo(to_email, "", subject, plain_body, html_body)
    elif settings.RESEND_API_KEY.strip():
        _send_via_resend(to_email, subject, plain_body, html_body)
    else:
        _send_via_smtp(to_email, subject, plain_body, html_body)


def send_notification_email(to_email: str, subject: str, organization: str, lines: list[str], link: str) -> None:
    """Phase 5.1. `lines` are fixed texts from the application. Raises when the email cannot be sent."""
    footer = ("You get this email because of your notification settings in CyberGuard AI. "
              "Change them under Settings.")
    plain = f"{organization}\n\n" + "\n".join(f"- {line}" for line in lines) + f"\n\nOpen: {link}\n\n{footer}"
    items = "".join(f"<li>{html.escape(line)}</li>" for line in lines)
    body = (f"<p><strong>{html.escape(organization)}</strong></p><ul>{items}</ul>"
            f'<p><a href="{html.escape(link)}">Open CyberGuard AI</a></p><p style="color:#666">{footer}</p>')
    _send(to_email, f"{settings.APP_NAME}: {subject}", plain, body)


def send_security_email(to_email: str, what: str, advice: str | None = None) -> None:
    """A change to someone's own account. The texts are fixed. Raises when the email cannot be sent."""
    advice = advice or ("If this was not you, reset your password with \"Forgot password\" on the sign-in page and contact "
              "the site's administrator.")
    _send(to_email, f"{settings.APP_NAME}: {what}", f"{what}\n\n{advice}\n",
          f"<p><strong>{html.escape(what)}</strong></p><p>{html.escape(advice)}</p>")


def send_invitation_email(to_email: str, org_name: str, inviter_name: str, role: str, invite_url: str) -> bool:
    """Send an organization invitation. Returns False (never raises) when email
    is not configured, so the inviter can share the link manually instead."""
    if not is_email_configured():
        logger.warning("Email delivery not configured; invitation to %s must be shared manually.", to_email)
        return False
    subject = f"You're invited to join {org_name} on CyberGuard AI"
    plain_body = (
        f"{inviter_name} invited you to join the organization '{org_name}' on CyberGuard AI "
        f"as {role.replace('_', ' ')}.\n\nAccept the invitation (valid for 7 days):\n{invite_url}\n\n"
        "If you did not expect this invitation, you can ignore this email."
    )
    safe = {k: html.escape(v) for k, v in {"org": org_name, "inviter": inviter_name,
                                          "role": role.replace("_", " "), "url": invite_url}.items()}
    html_body = (
        f"<p>{safe['inviter']} invited you to join <strong>{safe['org']}</strong> on CyberGuard AI "
        f"as <strong>{safe['role']}</strong>.</p>"
        f"<p><a href=\"{safe['url']}\">Accept invitation</a> (valid for 7 days)</p>"
        "<p>If you did not expect this invitation, you can ignore this email.</p>"
    )
    try:
        _send(to_email, subject, plain_body, html_body)
        return True
    except Exception as exc:  # noqa: BLE001 - delivery failure must not lose the invitation
        logger.warning("Invitation email to %s failed: %s", to_email, type(exc).__name__)
        return False
