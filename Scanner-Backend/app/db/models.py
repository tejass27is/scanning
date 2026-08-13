import uuid
from datetime import datetime, timezone
from sqlalchemy import Column, String, Text, Integer, Boolean, ForeignKey, TIMESTAMP, Index, DateTime, Float
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy import JSON
from sqlalchemy.sql import func
from app.db.base import Base


class Organization(Base):
    __tablename__ = "organizations"

    org_id = Column(String(36), primary_key=True)
    user_id = Column(String(36), ForeignKey("users.user_id"), nullable=False)
    domain = Column(JSON, nullable=True)
    max_domains = Column(Integer, default=1, nullable=False)

class User(Base):
    __tablename__ = "users"

    user_id                   = Column(String(36), primary_key=True)
    org_id                    = Column(String(36), ForeignKey("organizations.org_id"), nullable=True)
    email                     = Column(String(255), unique=True, nullable=False)
    password                  = Column(String(255), nullable=False)
    role                      = Column(String(20), nullable=False, default="owner")
    created_at                = Column(TIMESTAMP, server_default=func.now())
    email_verified            = Column(Boolean, nullable=False, server_default="true")
    failed_login_attempts     = Column(Integer, nullable=False, default=0)
    last_failed_login_at      = Column(TIMESTAMP, nullable=True)
    locked_until              = Column(TIMESTAMP, nullable=True)
    verification_token        = Column(String(255), unique=True, nullable=True)
    verification_expires_at   = Column(TIMESTAMP, nullable=True)
    pending_registration_domain = Column(Text, nullable=True)

    # ── NEW: TOTP columns ─────────────────────────────────────────────────────
    totp_secret     = Column(String(64), nullable=True)
    # NULL  → user has never set up Google Authenticator
    # value → the Base32 secret tied to their Authenticator app entry

    is_totp_enabled = Column(Boolean, nullable=False, server_default="false")
    # False → setup not yet confirmed (secret might exist but not verified)
    # True  → user successfully verified a code at least once; TOTP is active

    # TRUE when the account was provisioned with a temporary password (e.g. an
    # admin/SOC analyst created by a platform admin). The user must replace it
    # on first login before they can use the platform.
    must_change_password = Column(Boolean, nullable=False, server_default="false")

class PublicReportRequest(Base):
    __tablename__ = "public_report_requests"

    id = Column(Integer, primary_key=True, autoincrement=True)
    first_name = Column(String(255), nullable=False, default="")
    last_name = Column(String(255), nullable=False, default="")
    email = Column(String(255), nullable=False, index=True)
    domain = Column(Text, nullable=False, index=True)
    report_payload = Column(JSON, nullable=False, default={})
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (
        Index("idx_public_report_requests_created", "created_at"),
    )


class PromoCode(Base):
    __tablename__ = "promo_codes"

    code_id = Column(String(36), primary_key=True)
    code = Column(String(50), unique=True, nullable=False)
    is_used = Column(Boolean, default=False, nullable=False)
    used_at = Column(TIMESTAMP, nullable=True)
    used_by = Column(String(36), ForeignKey("users.user_id"), nullable=True)
    expires_at = Column(TIMESTAMP, nullable=True)
    privilege_revoked = Column(Boolean, default=False, nullable=False)


class SubscriptionPlan(Base):
    __tablename__ = "subscription_plans"

    plan_id = Column(String(64), primary_key=True)
    name = Column(String(255), nullable=False)
    price = Column(Integer, nullable=False, default=0)
    icon = Column(String(255), nullable=True)
    color = Column(String(255), nullable=True)
    container_color = Column(String(255), nullable=True)
    popular = Column(Boolean, nullable=False, server_default="false")
    features = Column(JSON, nullable=True)
    tags = Column(JSON, nullable=True)

class Blacklist(Base):
    __tablename__ = "blacklist"

    email = Column(String(255), primary_key=True)
    blocked_by = Column(String(36), ForeignKey("users.user_id"), nullable=False)
    created_at = Column(TIMESTAMP, server_default=func.now())


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    token_id = Column(String(36), primary_key=True)
    user_id = Column(String(36), ForeignKey("users.user_id"), nullable=False)
    token_hash = Column(String(128), nullable=False, unique=True)
    revoked = Column(Boolean, nullable=False, default=False)
    expires_at = Column(TIMESTAMP, nullable=False)
    created_at = Column(TIMESTAMP, server_default=func.now(), nullable=False)


class ScanSummary(Base):
    __tablename__ = "scan_summary"

    domain = Column(Text, primary_key=True)
    org_id = Column(String(36), ForeignKey("organizations.org_id"), nullable=False)
    domain_score = Column(Integer)
    weighted_score = Column(Float, nullable=True)  # Weighted score (0-100)
    base_score = Column(Float, nullable=True)  # Score before criticality adjustment
    domain_criticality = Column(String(20), nullable=False, default="medium")  # critical, high, medium, low
    severity = Column(String)
    mail_security = Column(JSON, nullable=True)
    app_security = Column(JSON, nullable=True)
    network_security = Column(JSON, nullable=True)
    tls_security = Column(JSON, nullable=True)
    dns_security = Column(JSON, nullable=True)
    ips = Column(JSON, nullable=True)
    scoring_breakdown = Column(JSON, nullable=True)  # Detailed scoring breakdown
    compliance_scores = Column(JSON, nullable=True)  # PCI-DSS, SOC2, GDPR scores

    __table_args__ = (
        Index("idx_scan_summary_score", "domain_score"),
        Index("idx_scan_summary_weighted", "weighted_score"),
        Index("idx_scan_summary_criticality", "domain_criticality"),
    )


class ActiveScan(Base):
    __tablename__ = "active_scan"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    domain = Column(Text, nullable=False)
    org_id = Column(String(36), ForeignKey("organizations.org_id"), nullable=False)
    status = Column(String(50), nullable=False, default="pending")
    created_at = Column(TIMESTAMP, server_default=func.now())



