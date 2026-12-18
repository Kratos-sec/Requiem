"""First-party browser sessions with server-side expiry and revocation."""

import hashlib
import secrets
import time
from datetime import timedelta

from fastapi import HTTPException, Request, Response, status
from sqlalchemy import delete
from sqlalchemy.orm import Session

from backend.app.core.security import ACCESS_TOKEN_EXPIRE_MINUTES, create_access_token
from backend.app.models import BrowserSession, User
from backend.app.schemas import LoginWithTOTPResponse

COOKIE_NAME = "requiem_session"
COOKIE_PATH = "/auth"
SESSION_SECONDS = 4 * 60 * 60
ACCESS_SECONDS = min(15, ACCESS_TOKEN_EXPIRE_MINUTES) * 60


def require_same_origin(request: Request):
    # These requests either authenticate with a cookie or set one.
    origin = request.headers.get("origin")
    expected = f"{request.url.scheme}://{request.url.netloc}"
    if (origin and origin != expected) or request.headers.get("sec-fetch-site") in {"same-site", "cross-site"}:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Use the Requiem app to manage this session.")


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _cookie_options(request: Request) -> dict:
    local_http = request.url.scheme == "http" and request.url.hostname in {"127.0.0.1", "localhost", "::1"}
    return {"path": COOKIE_PATH, "httponly": True, "samesite": "strict", "secure": not local_http}


def _from_cookie(request: Request, db: Session) -> BrowserSession | None:
    token = request.cookies.get(COOKIE_NAME, "")
    if not token or len(token) > 128:
        return None
    return db.query(BrowserSession).filter_by(token_hash=_digest(token)).one_or_none()


def session_is_active(session: BrowserSession | None, user: User) -> bool:
    return bool(
        session
        and session.user_id == user.id
        and session.expires_at > int(time.time())
        and session.token_version == user.token_version
        and (not user.totp_enabled or session.verified_2fa)
    )


def _access_response(user: User, session: BrowserSession, response: Response) -> LoginWithTOTPResponse:
    seconds = min(ACCESS_SECONDS, session.expires_at - int(time.time()))
    if seconds <= 0:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Your session has expired.")
    token = create_access_token(
        {"sub": user.email, "role": user.role, "token_version": user.token_version, "sid": session.id},
        expires_delta=timedelta(seconds=seconds),
    )
    response.headers["Cache-Control"] = "no-store"
    return LoginWithTOTPResponse(access_token=token)


def start_session(request: Request, response: Response, db: Session, user: User, *, verified_2fa: bool = False):
    now = int(time.time())
    old_session = _from_cookie(request, db)
    if old_session is not None and old_session.expires_at > now:
        db.delete(old_session)
    db.execute(delete(BrowserSession).where(BrowserSession.expires_at <= now))
    token = secrets.token_urlsafe(32)
    session = BrowserSession(
        id=secrets.token_hex(16), token_hash=_digest(token), user_id=user.id,
        token_version=user.token_version, expires_at=now + SESSION_SECONDS, verified_2fa=verified_2fa,
    )
    db.add(session)
    db.commit()
    response.set_cookie(COOKIE_NAME, token, max_age=SESSION_SECONDS, **_cookie_options(request))
    return _access_response(user, session, response)


def refresh_session(request: Request, response: Response, db: Session):
    session = _from_cookie(request, db)
    user = db.get(User, session.user_id) if session else None
    if user is None or not session_is_active(session, user):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Please sign in again.")
    # A short-lived access token can be refreshed from the same browser
    # session in multiple tabs, without racing to replace the cookie.
    return _access_response(user, session, response)


def end_session(request: Request, response: Response, db: Session):
    session = _from_cookie(request, db)
    if session is not None:
        db.delete(session)
        db.commit()
    response.delete_cookie(COOKIE_NAME, **_cookie_options(request))
    response.headers["Cache-Control"] = "no-store"
