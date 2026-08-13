import json
import urllib.parse

from fastapi import APIRouter, Depends, HTTPException, Query
import os
from app.utils.recaptcha import verify_recaptcha
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy.orm import Session
from app.db.base import get_db
from app.db.models import ScanSummary, Organization, User, ActiveScan
from app.api.analyzer.scoring_service import format_scoring_response, calculate_weighted_score, get_criticality_from_domain_keywords
from app.api.scanner.service import _validate_domain_dns
from app.api.auth.service import hashPassword
from app.api.admin.service import create_public_report_request
from app.core.redis_queue import RedisClient
from app.utils.email import send_scan_report_email
from app.utils.generate_scan_report_pdf import generate_domain_scan_report_pdf_bytes

router = APIRouter(prefix="/public", tags=["public"])
redis_client = RedisClient()


def _recaptcha_failure(details: dict) -> HTTPException:
    """Turn a failed reCAPTCHA check into a user-friendly 400 response.

    Keeps the raw verification details for logging while giving the frontend
    a readable ``detail`` string instead of an opaque object.
    """
    reason = details.get("error") if isinstance(details, dict) else None
    messages = {
        "missing_token": "reCAPTCHA verification is required. Please refresh the page and try again.",
        "low_score": "We could not verify you are human. Please try again.",
        "action_mismatch": "reCAPTCHA verification failed. Please refresh the page and try again.",
        "server_misconfigured": "reCAPTCHA is not configured on the server. Please contact support.",
        "request_failed": "reCAPTCHA verification could not be completed. Please try again.",
    }
    return HTTPException(
        status_code=400,
        detail=messages.get(reason, "reCAPTCHA verification failed. Please try again."),
    )


def _score_grade(score: int) -> str:
    """Grade label matching the public frontend overview thresholds."""
    if score >= 80:
        return "Optimal"
    if score >= 60:
        return "Fair"
    if score >= 40:
        return "Moderate"
    return "Needs help"


def _normalize_mail_security(mail_security: dict | None, domain: str) -> list:
    """Convert the stored mail_security config dict (``{spf, dkim, dmarc}``) into
    rule-based findings for the PDF report. The raw config shape cannot be parsed
    by ``_normalize_findings`` (which expects ``{rule: [hosts]}``), which is why the
    Mail Security section used to always render empty."""
    if not mail_security or not isinstance(mail_security, dict):
        return []

    spf = mail_security.get("spf") or {}
    dkim = mail_security.get("dkim") or {}
    dmarc = mail_security.get("dmarc") or {}

    rules = []
    if not spf.get("exists"):
        rules.append(("Missing SPF record", "High"))
    elif (spf.get("policy") or "").lower() == "soft":
        rules.append(("Weak SPF policy", "Low"))

    if not dmarc.get("exists"):
        rules.append(("Missing DMARC", "High"))
    elif (dmarc.get("policy") or "").lower() in ("none", "quarantine"):
        rules.append(("Weak DMARC policy", "Medium"))

    if not dkim.get("exists"):
        rules.append(("Missing DKIM", "Medium"))

    return [
        {
            "rule": rule,
            "severity": severity,
            "hosts": [{"subdomain": domain, "severity": severity}],
        }
        for rule, severity in rules
    ]


def _build_report_data(row: ScanSummary):
    """Build the shared (categories, ip_reps, score, grade_label) used by the PDF report."""
    categories = []
    categories_payload = {}
    if row.app_security:
        categories.append({"name": "Application Security", "findings": _normalize_findings(row.app_security)})
        categories_payload["Application Security"] = row.app_security
    if row.network_security:
        categories.append({"name": "Network Security", "findings": _normalize_findings(row.network_security)})
        categories_payload["Network Security"] = row.network_security
    if row.tls_security:
        categories.append({"name": "TLS Security", "findings": _normalize_findings(row.tls_security)})
        categories_payload["TLS Security"] = row.tls_security
    if row.dns_security:
        dns_findings = [
            finding
            for finding in _normalize_findings(row.dns_security)
            if finding.get("rule") not in MAIL_RELATED_RULES
        ]
        categories.append({"name": "DNS Security", "findings": dns_findings})
        categories_payload["DNS Security"] = row.dns_security
    if row.mail_security:
        categories.append({"name": "Mail Security", "findings": _normalize_mail_security(row.mail_security, row.domain)})
        categories_payload["Mail Security"] = row.mail_security

    ip_reps = []
    if isinstance(row.ips, list):
        for item in row.ips:
            if isinstance(item, dict):
                ip_reps.append(item)
            elif isinstance(item, str) and item.strip():
                # The ips column stores plain IP strings; the PDF expects dicts.
                ip_reps.append({"ip": item})

    # IP Reputation always appears (mirrors the logged-in report), even when empty
    categories.append({"name": "IP Reputation", "isIpRep": True, "findings": ip_reps})

    # Use the stored scan score (the same number shown on the scan dashboard)
    # so the PDF always matches what the user saw in the app. Only fall back
    # to a fresh weighted calculation if the stored score is missing.
    if row.domain_score is not None:
        score = int(row.domain_score)
    else:
        criticality = row.domain_criticality or get_criticality_from_domain_keywords(row.domain)
        breakdown = calculate_weighted_score(categories_payload, criticality)
        score = int(round(float(breakdown.total_score), 2))
    return categories, ip_reps, score, _score_grade(score)

# Rules that belong to Mail Security, not DNS. evaluate_dns_security() stores
# them under the DNS Security column, so _build_report_data() moves them out of
# the DNS section of the report to avoid showing each rule twice.
MAIL_RELATED_RULES = {
    "Missing SPF record",
    "Missing DMARC",
    "Missing DKIM",
    "Weak SPF policy",
    "Weak DMARC policy",
    "Duplicate SPF record",
}

PUBLIC_USER_EMAIL = "public@domainsecurityscanner.local"
PUBLIC_USER_ID = "00000000-0000-0000-0000-000000000001"
PUBLIC_ORG_ID = "00000000-0000-0000-0000-000000000010"
PUBLIC_USER_PASSWORD = "PublicScan123!"


def _clear_existing_public_scan_results(db: Session, domain: str) -> None:
    normalized_domain = domain.strip().lower()
    if not normalized_domain:
        return

    try:
        db.query(ScanSummary).filter(ScanSummary.domain == normalized_domain).delete(synchronize_session=False)
        db.query(ActiveScan).filter(
            ActiveScan.domain == normalized_domain,
            ActiveScan.org_id == PUBLIC_ORG_ID,
        ).delete(synchronize_session=False)
        db.commit()
    except Exception:
        db.rollback()


def _normalize_stage_name(stage: str | None) -> str:
    normalized = (stage or "").strip().lower()
    if not normalized:
        return "queued"

    mapping = {
        "discovery": "dns",
        "subdomain_discovery": "dns",
        "filter": "headers",
        "subdomain_filter": "headers",
        "collection": "headers",
        "subdomain_collection": "headers",
        "data_collection": "headers",
        "completed": "report_generation",
        "scan_complete": "report_generation",
        "scan_completed": "report_generation",
    }
    return mapping.get(normalized, normalized)


def _build_progress_payload(progress: int | None, status: str | None = None, stage: str | None = None, message: str | None = None) -> str:
    payload = {
        "progress": max(0, min(100, int(progress))) if progress is not None else 0,
        "status": (status or "running").strip() or "running",
        "stage": _normalize_stage_name(stage),
        "message": message or "Scan in progress",
    }
    return json.dumps(payload)


def _parse_progress_payload(raw_value) -> dict | None:
    if raw_value is None:
        return None

    if isinstance(raw_value, bytes):
        raw_value = raw_value.decode("utf-8", errors="ignore")

    if not isinstance(raw_value, str):
        return None

    raw_value = raw_value.strip()
    if not raw_value:
        return None

    try:
        parsed = json.loads(raw_value)
    except json.JSONDecodeError:
        try:
            numeric = int(raw_value)
            return {"progress": numeric, "status": "running", "stage": "queued", "message": "Scan in progress"}
        except (TypeError, ValueError):
            return None

    if isinstance(parsed, dict):
        progress = parsed.get("progress")
        try:
            progress_int = int(progress)
        except (TypeError, ValueError):
            progress_int = 0

        return {
            "progress": max(0, min(100, progress_int)),
            "status": str(parsed.get("status") or "running").strip() or "running",
            "stage": _normalize_stage_name(parsed.get("stage")),
            "message": str(parsed.get("message") or "Scan in progress").strip() or "Scan in progress",
        }

    return None


def _build_fallback_public_status(active_scan: ActiveScan | None, stage: str | None = None) -> dict:
    base_progress = 10
    current_stage = _normalize_stage_name(stage)
    if current_stage == "dns":
        base_progress = 28
    elif current_stage == "headers":
        base_progress = 68
    elif current_stage == "report_generation":
        base_progress = 92

    status_value = (getattr(active_scan, "status", None) or "pending").strip() or "pending"
    return {
        "status": status_value,
        "progress": base_progress,
        "stage": current_stage,
        "message": "Scan in progress",
    }


_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _normalize_findings(payload: dict | None):
    if not payload:
        return []

    findings = []
    for rule_name, hosts in (payload or {}).items():
        if not isinstance(hosts, list):
            continue
        normalized_hosts = []
        for host in hosts:
            if isinstance(host, dict):
                normalized_hosts.append({
                    "subdomain": host.get("subdomain") or host.get("host") or host.get("name"),
                    "ip": host.get("ip") or host.get("ip_address"),
                    "port": host.get("port"),
                    "severity": host.get("severity"),
                })
        # A rule's severity is the WORST severity among its hosts. The old code
        # used the last host's severity, which mislabeled rules that happened to
        # list healthy (Low) hosts last — hiding rules that had High/Critical
        # hosts from the severity-filtered PDF report.
        if normalized_hosts:
            severity = max(
                (str(host.get("severity") or "info").lower() for host in normalized_hosts),
                key=lambda s: _SEVERITY_RANK.get(s, 0),
            )
        else:
            severity = "info"
        findings.append({
            "rule": rule_name,
            "severity": severity,
            "hosts": normalized_hosts,
        })
    return findings


class PublicScanRequest(BaseModel):
    domain: str
    recaptcha_token: str | None = None


class PublicReportEmailRequest(BaseModel):
    domain: str
    email: str
    first_name: str
    last_name: str
    recaptcha_token: str | None = None


def ensure_public_org_exists(db: Session) -> None:
    public_user = db.query(User).filter(User.user_id == PUBLIC_USER_ID).first()
    if not public_user:
        public_user = db.query(User).filter(User.email == PUBLIC_USER_EMAIL).first()

    if not public_user:
        public_user = User(
            user_id=PUBLIC_USER_ID,
            email=PUBLIC_USER_EMAIL,
            password=hashPassword(PUBLIC_USER_PASSWORD),
            role="owner",
            org_id=None,
            email_verified=True,
        )
        db.add(public_user)
        db.flush()

    public_org = db.query(Organization).filter(Organization.org_id == PUBLIC_ORG_ID).first()
    if not public_org:
        public_org = Organization(
            org_id=PUBLIC_ORG_ID,
            user_id=public_user.user_id,
            domain=[],
        )
        db.add(public_org)
        db.flush()
        public_user.org_id = public_org.org_id

    if public_user.org_id != PUBLIC_ORG_ID:
        public_user.org_id = PUBLIC_ORG_ID

    db.commit()


@router.post("/scan")
async def public_scan(
    request: PublicScanRequest,
    db: Session = Depends(get_db),
):
    # Optional server-side reCAPTCHA v3 verification
    try:
        enabled = os.getenv("RECAPTCHA_ENABLED", "false").lower() == "true"
    except Exception:
        enabled = False
    if enabled:
        ok, details = verify_recaptcha(request.recaptcha_token, expected_action="public_scan", min_score=0.5)
        if not ok:
            raise _recaptcha_failure(details)
    domain = request.domain.strip().lower()
    if not domain:
        raise HTTPException(status_code=400, detail="Domain is required")

    is_valid, dns_message = _validate_domain_dns(domain)
    if not is_valid:
        raise HTTPException(status_code=422, detail=dns_message)

    ensure_public_org_exists(db)
    _clear_existing_public_scan_results(db, domain)

    scan_job = {"scan_id": PUBLIC_ORG_ID, "target": domain}
    print(f"[PUBLIC SCAN] Queueing job: {scan_job}")
    try:
        await redis_client.PushToQueue(data=scan_job)
    except Exception as e:
        print(f"[PUBLIC SCAN] ✗ Failed to queue scan job: {e}")
        print(f"[PUBLIC SCAN] Redis host: {redis_client.host}")
        raise HTTPException(status_code=503, detail="Unable to queue public scan. Redis is unavailable.")

    progress_key = f"scan_progress:{PUBLIC_ORG_ID}:{domain.strip().lower()}"
    try:
        payload = _build_progress_payload(10, status="queued", stage="queued", message="Scan queued")
        result = await redis_client.redis.set(progress_key, payload, ex=3600)
        print(f"[PUBLIC SCAN] ✓ Set progress key {progress_key} = {payload} (result={result})")
    except Exception as e:
        print(f"[PUBLIC SCAN] ✗ Failed to set progress: {e}")
        print(f"[PUBLIC SCAN] Redis host: {redis_client.host}")

    try:
        active_scan = db.query(ActiveScan).filter(
            ActiveScan.domain == domain,
            ActiveScan.org_id == PUBLIC_ORG_ID,
        ).first()

        if active_scan:
            active_scan.status = "pending"
        else:
            active_scan = ActiveScan(
                domain=domain,
                org_id=PUBLIC_ORG_ID,
                status="pending",
            )
            db.add(active_scan)

        db.commit()
        print(f"[PUBLIC SCAN] ✓ Created/updated ActiveScan for {domain}")
    except Exception as e:
        print(f"[PUBLIC SCAN] ✗ Failed to create ActiveScan: {e}")
        db.rollback()

    return {"message": "Public scan queued successfully", "domain": domain}


async def _queue_position_for(domain: str) -> int | None:
    """Return the 1-based position of this domain's job in the scan queue, or
    None when the job is no longer waiting (already running, completed, or
    not found). Used by /scan-status so queued users see their place in line."""
    try:
        items = await redis_client.redis.lrange("scan_queue", 0, -1)
    except Exception:
        return None
    for index, item in enumerate(items, start=1):
        try:
            data = json.loads(item)
        except (TypeError, ValueError):
            continue
        if (data.get("target") or "").strip().lower() == domain.strip().lower():
            return index
    return None


@router.get("/scan-status")
async def public_scan_status(
    domain: str = Query(..., description="Domain to check scan status"),
    db: Session = Depends(get_db),
):
    normalized_domain = domain.strip().lower()
    if not normalized_domain:
        raise HTTPException(status_code=400, detail="Domain is required")

    # Job still waiting in the queue? Surface the user's position in line.
    # Checked BEFORE the ScanSummary lookup so a domain that already has a
    # stored result still reports "queued" while a fresh scan is waiting.
    queue_position = await _queue_position_for(normalized_domain)
    if queue_position is not None:
        return {
            "status": "queued",
            "progress": 10,
            "stage": "queued",
            "message": f"Your scan is waiting in the queue — position #{queue_position}",
            "queue_position": queue_position,
        }

    summary = db.query(ScanSummary).filter(ScanSummary.domain == normalized_domain).first()
    if summary:
        return {
            "status": "complete",
            "progress": 100,
            "message": "Scan complete",
        }

    progress_key = f"scan_progress:{PUBLIC_ORG_ID}:{normalized_domain}"
    try:
        cached = await redis_client.redis.get(progress_key)
        print(f"[SCAN STATUS] key={progress_key}, raw_cached={repr(cached)}, type={type(cached).__name__}")
        status_payload = _parse_progress_payload(cached)
        if status_payload:
            print(f"[SCAN STATUS] ✓ Parsed progress payload: {status_payload}")
            return {
                "status": status_payload.get("status", "pending"),
                "progress": status_payload.get("progress", 0),
                "stage": status_payload.get("stage", "queued"),
                "message": status_payload.get("message", "Scan in progress"),
            }
        print(f"[SCAN STATUS] cached is None or invalid; continuing to fallback")
    except Exception as e:
        print(f"[SCAN STATUS] ✗ Redis get failed for {progress_key}: {e}")
        print(f"[SCAN STATUS] Redis host: {redis_client.host}")

    try:
        active_scan = db.query(ActiveScan).filter(
            ActiveScan.domain == normalized_domain,
            ActiveScan.org_id == PUBLIC_ORG_ID,
        ).first()
    except Exception as e:
        print(f"[SCAN STATUS] ✗ ActiveScan query failed: {e}")
        active_scan = None

    if active_scan:
        status_payload = _build_fallback_public_status(active_scan)
        return {
            "status": status_payload.get("status", active_scan.status or "pending"),
            "progress": status_payload.get("progress", 10),
            "stage": status_payload.get("stage", "queued"),
            "message": status_payload.get("message", "Scan in progress"),
        }

    return {
        "status": "not_started",
        "progress": 0,
        "message": "Scan has not started",
    }


# Public query for a lightweight domain overview
@router.post("/send-report")
def send_report_email(
    request: PublicReportEmailRequest,
    db: Session = Depends(get_db),
):
    # Optional server-side reCAPTCHA v3 verification
    try:
        enabled = os.getenv("RECAPTCHA_ENABLED", "false").lower() == "true"
    except Exception:
        enabled = False
    if enabled:
        ok, details = verify_recaptcha(request.recaptcha_token, expected_action="send_report", min_score=0.5)
        if not ok:
            raise _recaptcha_failure(details)
    domain = request.domain.strip().lower()
    email = request.email.strip().lower()
    first_name = request.first_name.strip()
    last_name = request.last_name.strip()

    if not domain:
        raise HTTPException(status_code=400, detail="Domain is required")
    if not email:
        raise HTTPException(status_code=400, detail="Email is required")
    if not first_name:
        raise HTTPException(status_code=400, detail="First name is required")
    if not last_name:
        raise HTTPException(status_code=400, detail="Last name is required")

    row = db.query(ScanSummary).filter(ScanSummary.domain == domain).first()
    if not row:
        raise HTTPException(status_code=404, detail="No scan report available for this domain")

    categories, ip_reps, score, grade_label = _build_report_data(row)

    report_payload = {
        "domain": domain,
        "score": score,
        "grade_label": grade_label,
        "categories": categories,
        "ip_reps": ip_reps,
    }

    pdf_bytes = generate_domain_scan_report_pdf_bytes(
        domain=domain,
        score=score,
        grade_label=grade_label,
        categories=categories,
        ip_reps=ip_reps,
    )

    send_scan_report_email(email, domain, pdf_bytes)
    create_public_report_request(
        db,
        email=email,
        domain=domain,
        first_name=first_name,
        last_name=last_name,
        report_payload=report_payload,
    )
    return {"message": "Report sent successfully", "email": email, "domain": domain}


@router.get("/download-report")
def download_report(
    domain: str = Query(..., description="Domain to download the report for"),
    db: Session = Depends(get_db),
):
    normalized_domain = domain.strip().lower()
    if not normalized_domain:
        raise HTTPException(status_code=400, detail="Domain is required")

    row = db.query(ScanSummary).filter(ScanSummary.domain == normalized_domain).first()
    if not row:
        raise HTTPException(status_code=404, detail="No scan report available for this domain")

    categories, ip_reps, score, grade_label = _build_report_data(row)
    pdf_bytes = generate_domain_scan_report_pdf_bytes(
        domain=normalized_domain,
        score=score,
        grade_label=grade_label,
        categories=categories,
        ip_reps=ip_reps,
    )

    filename = f"{normalized_domain}-scan-report.pdf"
    quoted = urllib.parse.quote(filename)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"; filename*=UTF-8\'\'{quoted}'
        },
    )


@router.get("/domain-overview")
def public_domain_overview(
    domain: str = Query(..., description="Domain to preview"),
    db: Session = Depends(get_db),
):
    normalized_domain = domain.strip().lower()
    if not normalized_domain:
        raise HTTPException(status_code=400, detail="Domain is required")

    row = db.query(ScanSummary).filter(ScanSummary.domain == normalized_domain).first()
    if not row:
        raise HTTPException(status_code=404, detail="No overview available for this domain")

    categories = {}
    if row.app_security:
        categories["Application Security"] = row.app_security
    if row.network_security:
        categories["Network Security"] = row.network_security
    if row.tls_security:
        categories["TLS Security"] = row.tls_security
    if row.dns_security:
        categories["DNS Security"] = row.dns_security
    if row.mail_security:
        categories["Mail Security"] = row.mail_security

    criticality = row.domain_criticality or get_criticality_from_domain_keywords(row.domain)
    # Average AbuseIPDB abuse-confidence across the stored (possibly enriched)
    # IPs, so the weighted breakdown reflects IP reputation when available.
    ip_reputation_score = None
    if isinstance(row.ips, list):
        scores = [
            item.get("abuseConfidenceScore")
            for item in row.ips
            if isinstance(item, dict) and isinstance(item.get("abuseConfidenceScore"), (int, float))
        ]
        if scores:
            ip_reputation_score = int(sum(scores) / len(scores))
    breakdown = calculate_weighted_score(categories, criticality, ip_reputation_score=ip_reputation_score)
    scoring_response = format_scoring_response(breakdown)
    # Helper: mask IPs (hide last octet for IPv4, last group for IPv6)
    def _mask_ip(ip: str | None) -> str | None:
        if not ip:
            return None
        try:
            if "." in ip:
                parts = ip.split(".")
                if len(parts) == 4:
                    return ".".join(parts[:3] + ["xxx"])
            if ":" in ip:
                parts = ip.split(":")
                return ":".join(parts[:3] + ["xxxx"])
        except Exception:
            return None
        return None

    # Sanitize category detail: remove ports and mask IPs. Keep subdomain + severity + short message.
    def _sanitize_category_items(items: dict) -> list:
        out = []
        # items expected as {check_name: [entries...]}
        for check_name, entries in items.items():
            for e in entries:
                sanitized = {
                    "check": check_name,
                    "subdomain": e.get("subdomain"),
                    "severity": e.get("severity"),
                }
                ip = e.get("ip") or e.get("ip_address")
                if ip:
                    sanitized["ip"] = _mask_ip(ip)
                # intentionally DO NOT include port information or raw details
                out.append(sanitized)
        return out

    def _build_category_preview(category_name: str) -> dict | None:
        if category_name not in categories:
            return None

        sanitized = _sanitize_category_items(categories[category_name])
        if not sanitized:
            return None

        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sorted_items = sorted(
            sanitized,
            key=lambda item: severity_order.get((item.get("severity") or "").lower(), 99)
        )

        return {
            "category": category_name,
            "top_findings": sorted_items[:3],
            "note": f"Top {category_name} findings are limited in the public preview.",
        }

    # Choose the single category to show in-detail (highest risk by weighted score)
    highest_risk_category = None
    try:
        highest_risk_category = max(
            scoring_response["scoring_breakdown"]["categories"],
            key=lambda c: c.get("weighted_score", 0)
        )["name"]
    except Exception:
        highest_risk_category = None

    detailed_preview = None
    if highest_risk_category and highest_risk_category in categories:
        # build sanitized list for this category and limit to top 5
        sanitized = _sanitize_category_items(categories[highest_risk_category])
        detailed_preview = {
            "category": highest_risk_category,
            "top_findings": sanitized[:5],
            "note": "Some details are redacted in the public preview. Sign up for the full report.",
        }

    other_summaries = []
    for c in scoring_response["scoring_breakdown"]["categories"]:
        name = c.get("name")
        if name == highest_risk_category:
            continue
        other_summaries.append({
            "category": name,
            "vulnerabilities": c.get("vulnerabilities", {}),
            "weighted_score": c.get("weighted_score", 0),
        })

    category_previews = []
    for name in ["Application Security", "Network Security"]:
        preview = _build_category_preview(name)
        if preview:
            category_previews.append(preview)

    # Headline score: prefer the stored scan score (matches the scan dashboard
    # and the PDF report) so every surface shows the same number.
    headline_score = row.domain_score if row.domain_score is not None else breakdown.total_score

    response = {
        "domain": row.domain,
        "summary": {
            "total_score": headline_score,
            "severity": row.severity,
            "category_count": len(categories),
            "highest_risk_category": highest_risk_category,
        },
        "preview": {
            "quick_findings": [
                {"title": "Scan available", "value": "Expanded public preview (redacted)"},
                {"title": "Requires login", "value": "Full report & download"},
            ],
            "detailed_preview": detailed_preview,
            "category_previews": category_previews,
            "other_categories_summary": other_summaries,
            "suggested_actions": [
                "Review this summary",
                "Sign up for full report",
                "Download detailed PDF after login",
            ],
        },
        "scoring_breakdown": scoring_response["scoring_breakdown"],
        "compliance": scoring_response["compliance"],
        "categories": categories,
        "full_report_required": True,
    }

    return response
