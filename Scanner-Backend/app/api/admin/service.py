from datetime import datetime, timezone

from fastapi import HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import or_

from app.db.models import (
    PromoCode,
    PublicReportRequest,
    SubscriptionPlan,
)


def _normalize_email(email: str) -> str:
    return email.lower().strip()


def delete_expired_unclaimed_promo_codes(db: Session) -> dict:
    """Delete promo codes that have expired and were never claimed."""
    now_utc = datetime.now(timezone.utc)

    # Query for unclaimed promo codes that have expired
    expired_unclaimed = db.query(PromoCode).filter(
        PromoCode.is_used == False,
        PromoCode.expires_at < now_utc,
    ).all()

    count = len(expired_unclaimed)

    for promo in expired_unclaimed:
        db.delete(promo)

    if count > 0:
        db.commit()

    return {
        "message": f"Deleted {count} expired unclaimed promo code(s)",
        "deleted_count": count,
    }


def create_public_report_request(
    db: Session,
    email: str,
    domain: str,
    first_name: str,
    last_name: str,
    report_payload: dict | None = None,
) -> PublicReportRequest:
    normalized_email = _normalize_email(email)
    normalized_domain = domain.strip().lower() if domain else ""
    normalized_first_name = first_name.strip() if first_name else ""
    normalized_last_name = last_name.strip() if last_name else ""

    if not normalized_email or not normalized_domain or not normalized_first_name or not normalized_last_name:
        raise HTTPException(status_code=400, detail="Email, first name, last name, and domain are required")

    record = PublicReportRequest(
        first_name=normalized_first_name,
        last_name=normalized_last_name,
        email=normalized_email,
        domain=normalized_domain,
        report_payload=report_payload or {},
        created_at=datetime.now(timezone.utc),
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def _format_timestamp_to_utc_iso(timestamp: datetime | None) -> str | None:
    if not timestamp:
        return None
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def get_public_report_requests(db: Session, search: str | None = None) -> list[dict]:
    query = db.query(PublicReportRequest).order_by(PublicReportRequest.created_at.desc())

    if search and search.strip():
        needle = f"%{search.strip().lower()}%"
        query = query.filter(
            or_(
                PublicReportRequest.email.ilike(needle),
                PublicReportRequest.domain.ilike(needle),
                PublicReportRequest.first_name.ilike(needle),
                PublicReportRequest.last_name.ilike(needle),
            )
        )

    rows = query.all()
    return [
        {
            "id": row.id,
            "first_name": row.first_name,
            "last_name": row.last_name,
            "email": row.email,
            "domain": row.domain,
            "report_payload": row.report_payload or {},
            "score": (row.report_payload or {}).get("score") or (row.report_payload or {}).get("total_score"),
            "severity": (row.report_payload or {}).get("severity") or (row.report_payload or {}).get("grade_label") or "Unknown",
            "created_at": _format_timestamp_to_utc_iso(row.created_at),
        }
        for row in rows
    ]


def seed_default_subscription_plans(db: Session) -> None:
    if db.query(SubscriptionPlan).count() > 0:
        return

    default_plans = [
        {
            "plan_id": "enterprise-plus",
            "name": "Enterprise Plus",
            "price": 499,
            "icon": "rocket_launch",
            "color": "primary",
            "container_color": "primary-container",
            "popular": True,
            "features": ["Unlimited Scans", "Priority Support", "Custom Integrations"],
        },
        {
            "plan_id": "business-pro",
            "name": "Business Pro",
            "price": 199,
            "icon": "business_center",
            "color": "tertiary",
            "container_color": "tertiary-container",
            "popular": False,
            "features": ["Advanced Analytics", "Team Management", "API Access"],
        },
        {
            "plan_id": "standard",
            "name": "Standard",
            "price": 49,
            "icon": "work",
            "color": "secondary",
            "container_color": "secondary-container",
            "popular": False,
            "features": ["Basic Scanning", "Email Support", "Monthly Reports"],
        },
        {
            "plan_id": "free-tier",
            "name": "Free Tier",
            "price": 0,
            "icon": "hourglass_top",
            "color": "outline-variant",
            "container_color": "outline-variant",
            "popular": False,
            "features": ["5 Scans/Month", "Basic Reports", "Community Support"],
        },
    ]

    for plan_data in default_plans:
        plan = SubscriptionPlan(**plan_data)
        db.add(plan)
    db.commit()
