import urllib.parse

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.api.admin.service import get_public_report_requests
from app.core.middleware import require_admin_or_marketing
from app.db.base import get_db
from app.db.models import PublicReportRequest, User
from app.utils.generate_scan_report_pdf import generate_domain_scan_report_pdf_bytes

router = APIRouter(prefix="/admin", tags=["admin"])


@router.get("/report-requests")
def list_public_report_requests(
    search: str | None = None,
    db: Session = Depends(get_db),
    _current_admin: User = Depends(require_admin_or_marketing),
):
    return get_public_report_requests(db, search=search)


@router.get("/report-requests/{request_id}/pdf")
def download_public_report_request_pdf(
    request_id: int,
    db: Session = Depends(get_db),
    _current_admin: User = Depends(require_admin_or_marketing),
):
    report = db.query(PublicReportRequest).filter(PublicReportRequest.id == request_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report request not found")

    payload = report.report_payload or {}
    if not payload:
        raise HTTPException(status_code=400, detail="Report payload is unavailable")

    try:
        pdf_bytes = generate_domain_scan_report_pdf_bytes(
            domain=report.domain,
            score=payload.get('score', 0),
            grade_label=payload.get('grade_label', 'Unknown'),
            categories=payload.get('categories', []),
            ip_reps=payload.get('ip_reps', []),
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Unable to generate PDF: {exc}")

    filename = f"{report.domain}-public-report.pdf"
    quoted = urllib.parse.quote(filename)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f"attachment; filename=\"{filename}\"; filename*=UTF-8''{quoted}",
        },
    )
