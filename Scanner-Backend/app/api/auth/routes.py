from fastapi import APIRouter, HTTPException, Depends, Request
from fastapi.responses import JSONResponse
import secrets
from sqlalchemy.orm import Session

from app.db.base import get_db
from app.api.auth.schemas import AddDomainRequest, LoginRequest
from app.api.auth.service import (
    add_domain,
    login_user,
    revoke_refresh_token,
    generate_access_token,
    generate_refresh_token,
    store_refresh_token,
)
from app.core.rate_limiter import check_rate_limit, set_temporary_block, is_blocked
from fastapi import Request
from app.core.middleware import protect
from app.db.models import User
import redis
from app.utils.email import send_marketing_otp_email
import os
from fastapi import Body

router = APIRouter(prefix='/auth', tags=['auth'])


@router.post('/login')
async def login(req: LoginRequest, db: Session = Depends(get_db), request: Request = None):
    email = req.email
    password = req.password

    if not email or not password:
        raise HTTPException(status_code=400, detail="Please fill all the fields")

    # Basic IP-level rate limiting to mitigate brute-force
    ip = None
    try:
        ip = request.client.host if request and request.client else None
    except Exception:
        ip = None

    if ip:
        try:
            # default 60 attempts per minute per IP
            check_rate_limit(f"rl:login:ip:{ip}", int(os.getenv('LOGIN_RATE_LIMIT_PER_IP', '60')), 60)
        except HTTPException:
            raise

    try:
        response = login_user(email, password, db)
        # Respect all additional verification responses from the service
        if (
            response.get('requires_totp_setup')
            or response.get('requires_totp_verify')
            or response.get('requires_marketing_email_otp')
        ):
            return response

        access_token = response.get('access_token')
        refresh_token = response.get('refresh_token')
        if not access_token or not refresh_token:
            raise HTTPException(status_code=500, detail="Authentication tokens could not be generated")

        response_data = {
            'user': response.get('user'),
            'role': response.get('user', {}).get('role'),
            'email': response.get('user', {}).get('email'),
            'message': 'Login successful',
        }
        res = JSONResponse(content=response_data)
        # Use non-secure cookies for local dev (HTTP). Flip to True in production HTTPS.
        res.set_cookie(
            'access_token',
            access_token,
            httponly=True,
            secure=False,
            samesite='Lax',
            max_age=60 * 15,
            path='/',
        )
        res.set_cookie(
            'refresh_token',
            refresh_token,
            httponly=True,
            secure=False,
            samesite='Lax',
            max_age=60 * 60 * 24 * 30,
            path='/',
        )
        res.set_cookie(
            'csrf_token',
            secrets.token_urlsafe(32),
            httponly=False,
            secure=False,
            samesite='Lax',
            max_age=60 * 60 * 24 * 30,
            path='/',
        )
        return res
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=500, detail="Internal Server Error")


@router.get('/profile')
def profile(current_user: User = Depends(protect)):
    return {
        'user_id': current_user.user_id,
        'org_id': current_user.org_id,
        'email': current_user.email,
        'role': current_user.role,
    }


@router.post('/logout')
def logout(request: Request, db: Session = Depends(get_db)):
    refresh_token = request.cookies.get('refresh_token')
    if refresh_token:
        revoke_refresh_token(refresh_token, db)

    res = JSONResponse(content={'message': 'Logged out'})
    res.delete_cookie('access_token', path='/')
    res.delete_cookie('refresh_token', path='/')
    res.delete_cookie('csrf_token', path='/')
    return res


@router.post('/add-domain')
def add_domain_route(
    req: AddDomainRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(protect)
):
    try:
        return add_domain(current_user.user_id, req.domain, db)
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise HTTPException(status_code=500, detail="Internal Server Error")




@router.post('/send-marketing-otp')
def send_marketing_otp(body: dict = Body(...)):
    # Accept optional email override, otherwise use MARKETING_EMAIL from env
    email = body.get('email') or os.getenv('MARKETING_EMAIL')
    if not email:
        raise HTTPException(status_code=400, detail='MARKETING_EMAIL not configured')

    email = email.lower().strip()

    otp = None
    # Prevent abuse by checking per-IP and per-email send limits and temporary blocks
    ip = None
    try:
        # attempt to read remote IP from request headers if provided in body
        ip = body.get('ip')
    except Exception:
        ip = None

    # per-IP limit: default 10 per hour
    try:
        if ip:
            check_rate_limit(f"rl:otp:send:ip:{ip}", int(os.getenv('OTP_SEND_RATE_LIMIT_PER_IP', '10')), int(os.getenv('OTP_SEND_RATE_WINDOW_SECONDS', '3600')))
    except HTTPException:
        raise

    # per-email limit: default 5 per hour
    try:
        check_rate_limit(f"rl:otp:send:email:{email}", int(os.getenv('OTP_SEND_RATE_LIMIT_PER_EMAIL', '5')), int(os.getenv('OTP_SEND_RATE_WINDOW_SECONDS', '3600')))
    except HTTPException:
        raise

    try:
        # generate 6-digit numeric OTP
        import random
        otp = ''.join(str(random.randint(0, 9)) for _ in range(6))

        redis_host = os.getenv('REDIS_HOST') or os.getenv('REDIS_ADDR') or 'localhost'
        redis_port = int(os.getenv('REDIS_PORT', '6379'))
        redis_password = os.getenv('REDIS_PASSWORD') or None
        r = redis.Redis(host=redis_host, port=redis_port, password=redis_password, decode_responses=True)
        key = f"marketing_otp:{email}"
        expires_seconds = int(os.getenv('MARKETING_OTP_EXPIRES_SECONDS') or 600)
        # If the email is temporarily blocked from OTP sends, refuse
        if is_blocked(f"marketing_otp:block:send:{email}"):
            raise HTTPException(status_code=429, detail="Too many OTP requests; try later")

        r.set(key, otp, ex=expires_seconds)

        send_marketing_otp_email(email, otp, expires_minutes=expires_seconds // 60)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to send OTP: {e}")

    return { 'message': 'OTP sent' }


@router.post('/verify-marketing-otp')
def verify_marketing_otp(payload: dict = Body(...)):
    code = payload.get('code')
    email = payload.get('email') or os.getenv('MARKETING_EMAIL')
    if not code or not email:
        raise HTTPException(status_code=400, detail='Missing code or email')

    email = email.lower().strip()

    redis_host = os.getenv('REDIS_HOST') or os.getenv('REDIS_ADDR') or 'localhost'
    redis_port = int(os.getenv('REDIS_PORT', '6379'))
    redis_password = os.getenv('REDIS_PASSWORD') or None
    # Block verification if this email was recently locked due to many failures
    if is_blocked(f"marketing_otp:block:verify:{email}"):
        raise HTTPException(status_code=429, detail='Too many verification attempts; try later')

    r = redis.Redis(host=redis_host, port=redis_port, password=redis_password, decode_responses=True)
    key = f"marketing_otp:{email}"
    stored = r.get(key)
    if not stored or stored != str(code):
        # increment per-email verify failure counter
        try:
            # default 5 attempts per 15 minutes
            attempts = r.incr(f"rl:otp:verify:email:{email}")
            if attempts == 1:
                r.expire(f"rl:otp:verify:email:{email}", int(os.getenv('OTP_VERIFY_WINDOW_SECONDS', '900')))
            if attempts >= int(os.getenv('OTP_VERIFY_ATTEMPTS_LIMIT', '5')):
                # block further verifies for a cooldown period (default 15 minutes)
                set_temporary_block(f"marketing_otp:block:verify:{email}", int(os.getenv('OTP_VERIFY_LOCK_SECONDS', '900')))
        except Exception:
            pass
        raise HTTPException(status_code=401, detail='Invalid or expired OTP')

    # OTP valid -> remove and issue tokens for the marketing user
    r.delete(key)

    # Find marketing user
    from sqlalchemy.orm import Session
    from app.db.base import SessionLocal
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == email).first()
        if not user:
            raise HTTPException(status_code=404, detail='User not found')

        access_token = generate_access_token(user.user_id, org_id=user.org_id, role=user.role)
        refresh_token, refresh_hash, refresh_expires = generate_refresh_token(user.user_id)
        store_refresh_token(refresh_hash, user.user_id, refresh_expires, db)

        response_data = {
            'user': {
                'role': user.role,
                'user_id': user.user_id,
                'org_id': user.org_id,
                'email': user.email,
            },
            'message': 'Login successful',
        }

        res = JSONResponse(content=response_data)
        res.set_cookie('access_token', access_token, httponly=True, secure=False, samesite='Lax', max_age=60*15, path='/')
        res.set_cookie('refresh_token', refresh_token, httponly=True, secure=False, samesite='Lax', max_age=60*60*24*30, path='/')
        res.set_cookie('csrf_token', secrets.token_urlsafe(32), httponly=False, secure=False, samesite='Lax', max_age=60*60*24*30, path='/')
        return res
    finally:
        db.close()
