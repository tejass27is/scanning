from fastapi import APIRouter, HTTPException, Depends, Request
from fastapi.responses import JSONResponse
import secrets
from sqlalchemy.orm import Session

from app.db.base import get_db
from app.api.auth.schemas import AddDomainRequest, LoginRequest
from app.api.auth.service import add_domain, login_user, revoke_refresh_token
from app.core.middleware import protect
from app.db.models import User

router = APIRouter(prefix='/auth', tags=['auth'])


@router.post('/login')
async def login(req: LoginRequest, db: Session = Depends(get_db)):
    email = req.email
    password = req.password

    if not email or not password:
        raise HTTPException(status_code=400, detail="Please fill all the fields")

    try:
        response = login_user(email, password, db)
        if response.get('requires_totp_setup') or response.get('requires_totp_verify'):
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
