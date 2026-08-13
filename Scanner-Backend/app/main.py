import os
from dotenv import load_dotenv
load_dotenv()

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from app.api.auth.routes import router as auth_router
from app.api.admin.routes import router as admin_router
from app.db.create_db import init_db
from app.db.init_db import init_tables
from app.api.webhooks.routes import router as webhook_scanner_router
from app.api.public.routes import router as public_router
from app.db.base import SessionLocal
from app.api.admin.service import seed_default_subscription_plans, delete_expired_unclaimed_promo_codes
import threading
import time

app = FastAPI()

# Background task to clean up expired unclaimed promo codes
def cleanup_expired_promo_codes():
    """Periodically clean up expired unclaimed promo codes (runs every hour)"""
    while True:
        try:
            time.sleep(3600)  # Sleep for 1 hour
            db = SessionLocal()
            try:
                delete_expired_unclaimed_promo_codes(db)
            finally:
                db.close()
        except Exception as e:
            print(f"Error cleaning up expired promo codes: {e}")

# Initialize database on startup
@app.on_event("startup")
async def startup_event():
    init_db()
    init_tables()

    db = SessionLocal()

    try:
        seed_default_subscription_plans(db)

        # Clean up expired unclaimed promo codes on startup
        delete_expired_unclaimed_promo_codes(db)

        from scripts.create_admin import create_admin_user
        create_admin_user()
        from scripts.create_marketing import create_marketing_user
        create_marketing_user()
    except RuntimeError as e:
        raise HTTPException(
            status_code=500,
            detail=f"env details for admin are not set: {e}"
        )
    finally:
        db.close()

    # Start background cleanup task
    cleanup_thread = threading.Thread(target=cleanup_expired_promo_codes, daemon=True)
    cleanup_thread.start()

# CORS — origins come from the environment only (no hardcoded defaults).
from app.core.settings import CORS_ORIGINS

cors_origins = [
    origin.strip()
    for origin in CORS_ORIGINS.split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-CSRF-Token"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=(), fullscreen=()",
    )
    response.headers.setdefault(
        "Content-Security-Policy",
        # Allow production configuration via BACKEND_URL or VITE_BACKEND_URL; fall back to development localhost origin.
        # www.google.com / www.gstatic.com are required for reCAPTCHA v3.
        (lambda: (
            (lambda origin: f"default-src 'self'; script-src 'self' https://www.google.com https://www.gstatic.com; style-src 'self' 'unsafe-inline' https://www.gstatic.com; img-src 'self' data: https://www.google.com https://www.gstatic.com; connect-src 'self' {origin} https://www.google.com; frame-src https://www.google.com; frame-ancestors 'none'; base-uri 'self';")(
                os.getenv('BACKEND_URL') or os.getenv('VITE_BACKEND_URL') or 'http://127.0.0.1:8000'
            )
        ))(),
    )
    return response


@app.get("/health")
def health_check():
    return {"status": "ok"}


@app.get("/healthz")
def healthz_check():
    return {"status": "ok"}


# =============================================================================
# Router registration
# -----------------------------------------------------------------------------
# Only the routers consumed by the ACTIVE modules are registered:
#   • public-domain-scan (React frontend) → /public/*, /auth/*, /admin/report-requests*
#   • scanner-platform   (Go worker)      → /webhooks/*
# =============================================================================

# Active — public scan frontend
app.include_router(public_router)           # /public/scan, /public/scan-status, /public/domain-overview, /public/send-report, /public/download-report

# Active — Go scanner worker
app.include_router(webhook_scanner_router)  # /webhooks/scan/notification, /webhooks/scan/result

# Active — auth + marketing report-request viewing
app.include_router(auth_router)             # /auth/login, /auth/profile, /auth/logout, /auth/add-domain
app.include_router(admin_router)            # /admin/report-requests, /admin/report-requests/{id}/pdf


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
