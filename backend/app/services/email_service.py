"""SMTP email helper for account verification."""

from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import html
import logging
import smtplib
import ssl

from fastapi import HTTPException, status

from app.core.config import settings

logger = logging.getLogger(__name__)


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


def send_verification_email(to_email: str, full_name: str, code: str) -> None:
    """
    Sends a 6-digit HTML verification email via SMTP using settings from .env.
    """
    server = settings.SMTP_SERVER.strip()
    sender = settings.SMTP_SENDER.strip()
    password = settings.SMTP_PASSWORD
    port = int(settings.SMTP_PORT or 587)

    if not server or not sender or not password:
        if settings.ENVIRONMENT.lower() == "production":
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "Email delivery is not configured on the server.",
            )
        logger.warning(
            "SMTP not configured (SMTP_SERVER/SMTP_SENDER/SMTP_PASSWORD); skipping email to %s.",
            to_email,
        )
        return

    msg = MIMEMultipart("alternative")
    msg["Subject"] = "Verify your CyberGuard AI account"
    msg["From"] = sender
    msg["To"] = to_email

    plain_body = (
        f"Hello {full_name or 'Analyst'},\n\n"
        f"Your CyberGuard AI verification code is: {code}\n"
        f"This code expires in 15 minutes.\n"
    )
    msg.attach(MIMEText(plain_body, "plain", "utf-8"))
    msg.attach(MIMEText(_build_verification_html(full_name, code), "html", "utf-8"))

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
        logger.exception("Failed to send verification email to %s: %s", to_email, exc)
        raise HTTPException(
            status.HTTP_502_BAD_GATEWAY,
            "Failed to send verification email. Please check SMTP configuration or try again later.",
        )
