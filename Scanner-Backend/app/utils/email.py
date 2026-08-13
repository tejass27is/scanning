import os
import smtplib
import ssl
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

SMTP_SERVER = os.getenv("SMTP_SERVER")
# Parse SMTP_PORT safely; default to 0 when not provided to avoid import-time errors.
try:
    SMTP_PORT = int(os.getenv("SMTP_PORT") or "0")
except (TypeError, ValueError):
    SMTP_PORT = 0
SMTP_USER = os.getenv("SMTP_USER")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD")
FRONTEND_URL = os.getenv("FRONTEND_URL")

# How long to wait for the SMTP server before failing (seconds).
SMTP_TIMEOUT_SECONDS = int(os.getenv("SMTP_TIMEOUT_SECONDS") or 20)
# Brand shown in the From address, email subjects and bodies.
EMAIL_FROM_NAME = os.getenv("EMAIL_FROM_NAME") or "Domain Scanner"


def _smtp_send(msg: MIMEMultipart) -> None:
    """Deliver an email via the configured SMTP server.

    Port 465 uses implicit TLS (SMTP_SSL); all other ports use STARTTLS.
    Fails fast with a clear error when SMTP is not configured, so callers
    can surface exactly what is wrong.
    """
    if not SMTP_USER or not SMTP_PASSWORD:
        raise ValueError("SMTP_USER and SMTP_PASSWORD must be strictly configured in .env to dispatch emails.")
    if not SMTP_SERVER or not SMTP_PORT:
        raise ValueError("SMTP_SERVER and SMTP_PORT must be strictly configured in .env to dispatch emails.")

    server = None
    try:
        context = ssl.create_default_context()
        # Use implicit TLS for port 465, otherwise use STARTTLS with a secure context.
        if SMTP_PORT == 465:
            server = smtplib.SMTP_SSL(SMTP_SERVER, SMTP_PORT, timeout=SMTP_TIMEOUT_SECONDS, context=context)
            server.ehlo()
        else:
            server = smtplib.SMTP(SMTP_SERVER, SMTP_PORT, timeout=SMTP_TIMEOUT_SECONDS)
            server.ehlo()
            # Upgrade to TLS
            server.starttls(context=context)
            server.ehlo()

        server.login(SMTP_USER, SMTP_PASSWORD)

        msg["From"] = f"{EMAIL_FROM_NAME} <{SMTP_USER}>"
        # Templates hardcode the default brand name; swap in the configured one
        # across headers, subjects and bodies in one pass.
        raw_message = msg.as_string().replace("Domain Scanner", EMAIL_FROM_NAME)

        # Support multiple recipients in the To header (comma-separated)
        to_field = msg.get("To", "") or ""
        to_addrs = [addr.strip() for addr in to_field.split(",") if addr.strip()]

        # Prefer send_message where available to preserve headers, but fall back
        # to sendmail for older servers. Use envelope sender as SMTP_USER.
        try:
            if to_addrs:
                server.send_message(msg, from_addr=SMTP_USER, to_addrs=to_addrs)
            else:
                server.sendmail(SMTP_USER, msg.get("To"), raw_message)
        except Exception as send_err:
            # Normalize error for callers
            raise OSError(f"SMTP send failed: {send_err}")
    finally:
        if server:
            try:
                server.quit()
            except Exception:
                pass


def send_scan_report_email(to_email: str, domain: str, pdf_bytes: bytes):
    if not SMTP_USER or not SMTP_PASSWORD:
        raise ValueError("SMTP_USER and SMTP_PASSWORD must be strictly configured in .env to dispatch emails.")

    msg = MIMEMultipart()
    msg["Subject"] = f"Your Domain Scanner report for {domain}"
    msg["To"] = to_email

    msg.attach(MIMEText(f"Hello,\n\nYour requested security scan report for {domain} is attached below.\n\nRegards,\niSecurify", "plain"))

    attachment_name = f"{domain}-scan-report.pdf"
    pdf_part = MIMEApplication(pdf_bytes, Name=attachment_name)
    pdf_part["Content-Disposition"] = 'attachment; filename="%s"' % attachment_name
    msg.attach(pdf_part)

    _smtp_send(msg)

    return True


def send_account_locked_email(to_email: str, locked_until_iso: str, attempts: int, lockout_minutes: int):
    if not SMTP_USER or not SMTP_PASSWORD:
        raise ValueError("SMTP_USER and SMTP_PASSWORD must be strictly configured in .env to dispatch emails.")

    msg = MIMEMultipart("alternative")
    msg["Subject"] = "Security alert: Your Domain Scanner account was locked"
    msg["To"] = to_email

    support_link = FRONTEND_URL.rstrip('/') if FRONTEND_URL else ""
    lock_date = locked_until_iso.split("T")[0] if "T" in locked_until_iso else locked_until_iso
    plain_text = (
        f"Your Domain Scanner account was locked due to repeated failed sign-in attempts.\n"
        f"Email: {to_email}\n"
        f"Attempts: {attempts}\n"
        f"Locked until (UTC): {lock_date}\n\n"
        f"If this wasn't you, please reset your password or contact support: {support_link}"
    )

    html_content = f"""
    <!DOCTYPE html>
    <html>
    <body style="font-family: Arial, sans-serif; color: #222;">
        <h2 style="color:#c0392b;">Security alert: Account temporarily locked</h2>
        <p>Your Domain Scanner account (<strong>{to_email}</strong>) was locked after <strong>{attempts}</strong> failed sign‑in attempts.</p>
        <p>The account will remain locked until <strong>{lock_date} UTC</strong> (approximately {lockout_minutes} minutes).</p>
        <p>If this wasn't you, please reset your password immediately or contact your administrator.</p>
        <p style="font-size:12px;color:#888;">If you did initiate these sign-in attempts, no further action is needed; the lock will expire automatically.</p>
    </body>
    </html>
    """

    msg.attach(MIMEText(plain_text, "plain"))
    msg.attach(MIMEText(html_content, "html"))

    _smtp_send(msg)

    return True


def send_marketing_otp_email(to_email: str, code: str, expires_minutes: int = 10):
    if not SMTP_USER or not SMTP_PASSWORD:
        raise ValueError("SMTP_USER and SMTP_PASSWORD must be strictly configured in .env to dispatch emails.")

    msg = MIMEMultipart("alternative")
    msg["Subject"] = "Your login OTP"
    msg["To"] = to_email

    plain_text = (
        f"Your one-time login code is: {code}\n\n"
        f"This code will expire in {expires_minutes} minutes.\n\n"
        "If you did not request this code, please ignore this email.\n"
    )

    html_content = f"""
    <!DOCTYPE html>
    <html>
    <body style="font-family: Arial, sans-serif; color:#222;">
        <h2 style="color:#2c3e50;">Your one-time code</h2>
        <p style="font-size:18px;">{code}</p>
        <p style="color:#666;font-size:12px;">This code will expire in {expires_minutes} minutes.</p>
    </body>
    </html>
    """

    msg.attach(MIMEText(plain_text, "plain"))
    msg.attach(MIMEText(html_content, "html"))

    _smtp_send(msg)

    return True
