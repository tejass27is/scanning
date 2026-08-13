import bcrypt
import uuid
import secrets
from datetime import datetime, timedelta, timezone
from jose import JWTError, jwt
import os
from fastapi import HTTPException
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified
from app.db.models import (
    User,
    Organization,
    PromoCode,
    Blacklist,
    RefreshToken,
)
from app.utils.email import send_account_locked_email
import logging

logger = logging.getLogger(__name__)

JWT_SECRET = os.getenv('JWT_SECRET')
if not JWT_SECRET or len(JWT_SECRET) < 32:
    raise ValueError('JWT_SECRET must be set and must be at least 32 characters long')


def _env_int(name: str, default: int) -> int:
    """Read an integer from the environment, falling back to the default."""
    try:
        return int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


FAILED_LOGIN_ATTEMPTS = _env_int("FAILED_LOGIN_ATTEMPTS", 5)
FAILED_LOGIN_WINDOW_MINUTES = _env_int("FAILED_LOGIN_WINDOW_MINUTES", 10)
LOCKOUT_DURATION_MINUTES = _env_int("LOCKOUT_DURATION_MINUTES", 30)
ADMIN_TOTP_REQUIRED: bool = os.getenv("ADMIN_TOTP_REQUIRED", "true").strip().lower() in {"1", "true", "yes", "on"}


def _normalize_datetime_to_utc(timestamp: datetime | None) -> datetime | None:
    if not timestamp:
        return None
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(timezone.utc)


def hashPassword(password: str) -> str:
    salt = bcrypt.gensalt(10)
    return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')


def verifyPassword(entered_password: str, stored_hash: str) -> bool:
    return bcrypt.checkpw(entered_password.encode('utf-8'), stored_hash.encode('utf-8'))


def _hash_refresh_token(token: str) -> str:
    import hashlib
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def generate_access_token(user_id: str, org_id: str = None, role: str = "owner"):
    payload = {
        "user_id": user_id,
        "org_id": org_id,
        "role": role,
        "exp": datetime.now(timezone.utc) + timedelta(minutes=15),
        "type": "access",
    }

    if not JWT_SECRET:
        raise ValueError("JWT_SECRET not set")
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")


def generate_refresh_token(user_id: str, expires_in_days: int = 30):
    token = secrets.token_urlsafe(64)
    expires_at = datetime.now(timezone.utc) + timedelta(days=expires_in_days)
    token_hash = _hash_refresh_token(token)
    return token, token_hash, expires_at


def decode_token(token: str):
    if not JWT_SECRET:
        raise ValueError("JWT_SECRET not set")

    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        if payload.get('type') != 'access':
            raise JWTError('Invalid token type')
        return payload
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired token")


def store_refresh_token(token_hash: str, user_id: str, expires_at: datetime, db: Session):
    refresh_record = RefreshToken(
        token_id=str(uuid.uuid4()),
        user_id=user_id,
        token_hash=token_hash,
        revoked=False,
        expires_at=expires_at,
    )
    db.add(refresh_record)
    db.commit()
    db.refresh(refresh_record)
    return refresh_record


def revoke_refresh_token(token: str, db: Session):
    token_hash = _hash_refresh_token(token)
    record = db.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()
    if record:
        record.revoked = True
        db.add(record)
        db.commit()


def login_user(email: str, password: str, db: Session):
    email_lower = email.lower().strip()

    blocked_user = db.query(Blacklist).filter(Blacklist.email == email_lower).first()
    if blocked_user:
        raise HTTPException(status_code=403, detail="This user has been blocked by an admin")

    user = db.query(User).filter(User.email == email_lower).first()
    if not user:
        raise HTTPException(status_code=401, detail="Invalid email or password")

    now_utc = datetime.now(timezone.utc)
    if user.locked_until and user.locked_until.tzinfo is None:
        user.locked_until = user.locked_until.replace(tzinfo=timezone.utc)

    if user.locked_until and user.locked_until > now_utc:
        raise HTTPException(
            status_code=403,
            detail="This account is temporarily locked due to repeated failed login attempts. Please try again later.",
        )

    if user.locked_until and user.locked_until <= now_utc:
        user.locked_until = None
        user.failed_login_attempts = 0
        user.last_failed_login_at = None

    if not verifyPassword(password, user.password):
        last_failed_at = user.last_failed_login_at
        if last_failed_at and last_failed_at.tzinfo is None:
            last_failed_at = last_failed_at.replace(tzinfo=timezone.utc)

        if not last_failed_at or (now_utc - last_failed_at) > timedelta(minutes=FAILED_LOGIN_WINDOW_MINUTES):
            user.failed_login_attempts = 1
        else:
            user.failed_login_attempts = (user.failed_login_attempts or 0) + 1

        user.last_failed_login_at = now_utc

        if user.failed_login_attempts >= FAILED_LOGIN_ATTEMPTS:
            user.locked_until = now_utc + timedelta(minutes=LOCKOUT_DURATION_MINUTES)
            # Send a security alert email to the user informing them of the lock
            try:
                send_account_locked_email(
                    to_email=email_lower,
                    locked_until_iso=user.locked_until.isoformat(),
                    attempts=user.failed_login_attempts,
                    lockout_minutes=LOCKOUT_DURATION_MINUTES,
                )
                logger.info(f"Account lock email sent to {email_lower}")
            except Exception as email_err:
                logger.warning(f"Failed to send account lock email to {email_lower}: {email_err}")
            db.commit()
            raise HTTPException(
                status_code=403,
                detail="Too many failed login attempts. This account has been locked for 30 minutes.",
            )

        db.commit()
        raise HTTPException(status_code=401, detail="Invalid email or password")

    if not user.email_verified:
        raise HTTPException(
            status_code=401,
            detail="Please verify your email before logging in. Check your inbox for the verification link.",
        )

    user.failed_login_attempts = 0
    user.last_failed_login_at = None
    user.locked_until = None
    db.commit()

    if user.role in ("admin", "marketing") and not ADMIN_TOTP_REQUIRED:
        # For marketing role, require an emailed OTP as a second step instead
        # of immediately issuing tokens. Frontend will call the send/verify
        # endpoints to complete sign-in.
        if user.role == "marketing":
            return {
                "requires_marketing_email_otp": True,
                "message": "A one-time code will be sent to the configured marketing email.",
            }

        access_token = generate_access_token(user.user_id, org_id=user.org_id, role=user.role)
        refresh_token, refresh_hash, refresh_expires = generate_refresh_token(user.user_id)
        store_refresh_token(refresh_hash, user.user_id, refresh_expires, db)
        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "user": {
                "role": user.role,
                "user_id": user.user_id,
                "org_id": user.org_id,
                "email": user.email,
                "must_change_password": bool(user.must_change_password),
            },
        }

    if not user.is_totp_enabled:
        return {
            "requires_totp_setup": True,
            "message": "Complete your Google Authenticator setup to sign in.",
        }

    return {
        "requires_totp_verify": True,
        "message": "Enter your 6-digit Google Authenticator code",
    }


def _revoke_expired_promo_privileges(db: Session, org_id: str | None = None) -> None:
    """Check for expired promos and revoke domain privileges."""
    now_utc = datetime.now(timezone.utc)

    # Query for redeemed promos that have privilege not yet revoked
    query = db.query(PromoCode).filter(
        PromoCode.is_used == True,
        PromoCode.used_by != None,
        PromoCode.privilege_revoked == False,
    )

    # If org_id is provided, only check promos for that org
    if org_id:
        user_ids = [u.user_id for u in db.query(User).filter(User.org_id == org_id).all()]
        query = query.filter(PromoCode.used_by.in_(user_ids)) if user_ids else query.filter(False)

    all_promos = query.all()

    # Filter for expired promos in Python to handle timezone-aware/naive comparison
    expired_promos = [
        promo for promo in all_promos
        if promo.expires_at and _normalize_datetime_to_utc(promo.expires_at) < now_utc
    ]

    for promo in expired_promos:
        user = db.query(User).filter(User.user_id == promo.used_by).first()
        if not user or not user.org_id:
            # If user not found, just mark as revoked
            promo.privilege_revoked = True
            continue

        org = db.query(Organization).filter(Organization.org_id == user.org_id).first()
        if org:
            # Revoke the extra domain privilege, keeping minimum of 1
            org.max_domains = max(1, org.max_domains - 1)

        promo.privilege_revoked = True

    if expired_promos:
        db.commit()


def add_domain(user_id: str, domain: str, db: Session):
    user = db.query(User).filter(User.user_id == user_id).first()
    if not user or not user.org_id:
        raise HTTPException(status_code=400, detail="User not associated with an organization")

    org = db.query(Organization).filter(Organization.org_id == user.org_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    # Check and revoke any expired promo privileges
    _revoke_expired_promo_privileges(db, org.org_id)

    # Refresh org after revocation check
    db.refresh(org)

    domain = domain.strip().lower()
    if not domain:
        raise HTTPException(status_code=400, detail="Domain is required")

    org_domains = list(org.domain) if org.domain else []

    if domain in org_domains:
        raise HTTPException(status_code=400, detail="Domain already added")

    if len(org_domains) >= org.max_domains:
        raise HTTPException(
            status_code=400,
            detail=f"Domain limit reached. Maximum {org.max_domains} domain(s) allowed. Redeem a promo code to add more."
        )

    org_domains.append(domain)
    org.domain = org_domains
    flag_modified(org, "domain")

    db.commit()
    return {
        "message": "Domain added successfully",
        "domains": org_domains
    }
