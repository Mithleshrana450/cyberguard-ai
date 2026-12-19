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
        logger.exception("Brevo email delivery failed for %s: %s", to_email, exc)
        raise HTTPException(
            status.HTTP_502_BAD_GATEWAY,
            "Failed to send verification email via Brevo API.",
        )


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
        logger.exception("Resend email delivery failed for %s: %s", to_email, exc)
        raise HTTPException(
            status.HTTP_502_BAD_GATEWAY,
            "Failed to send verification email via Resend API.",
        )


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
        logger.exception("Failed to send verification email via SMTP to %s: %s", to_email, exc)
        raise HTTPException(
            status.HTTP_502_BAD_GATEWAY,
            "Failed to send verification email. Please check email provider configuration.",
        )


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
