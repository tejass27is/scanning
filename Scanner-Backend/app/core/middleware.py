from fastapi import HTTPException, Depends, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import jwt, JWTError
from sqlalchemy.orm import Session
import os
from app.db.base import get_db
from app.db.models import User, Blacklist
from app.api.auth.service import decode_token

JWT_SECRET = os.getenv("JWT_SECRET")
security = HTTPBearer(auto_error=False)  # auto_error=False so cookie can be tried first

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _verify_csrf(request: Request):
    csrf_cookie = request.cookies.get("csrf_token")
    csrf_header = request.headers.get("x-csrf-token")
    if not csrf_cookie or not csrf_header or csrf_cookie != csrf_header:
        raise HTTPException(status_code=403, detail="Invalid CSRF token")


def protect(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db)
):
    if request.method not in SAFE_METHODS:
        _verify_csrf(request)

    # 1. Try access token cookie first
    token = request.cookies.get("access_token")

    # 2. Fall back to Authorization header
    if not token and credentials:
        token = credentials.credentials

    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")

    payload = decode_token(token)

    user_id = payload.get("user_id")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid token payload")

    user = db.query(User).filter(User.user_id == user_id).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    blocked_user = db.query(Blacklist).filter(Blacklist.email == user.email.lower()).first()
    if blocked_user:
        raise HTTPException(status_code=403, detail="This user has been blocked by an admin")

    return user

def require_admin_or_marketing(current_user = Depends(protect)):
    if current_user.role not in ("admin", "marketing"):
        raise HTTPException(status_code=403, detail="Only an admin or marketing team member can perform this action")
    return current_user