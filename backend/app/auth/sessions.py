"""Server-side revocable sessions, cookies, and CSRF protection."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import timedelta

from fastapi import Request, Response
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.db.database import ensure_utc, utcnow
from app.db.models import Session, User

SESSION_COOKIE_NAME = "zerogate_session"
CSRF_COOKIE_NAME = "zerogate_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"


def hash_session_token(raw_token: str) -> str:
    """Return hex SHA-256 digest of a raw session token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def should_use_secure_cookie(request: Request, settings: Settings) -> bool:
    """Determine whether cookies should set the Secure attribute."""
    if settings.cookie_secure == "true":
        return True
    if settings.cookie_secure == "false":
        return False
    scheme = request.url.scheme
    if settings.trust_proxy_headers:
        forwarded_proto = request.headers.get("x-forwarded-proto", "")
        if forwarded_proto:
            scheme = forwarded_proto.split(",")[0].strip().lower()
    return scheme == "https"


def get_client_ip(request: Request, settings: Settings) -> str:
    """Extract client IP, honoring X-Forwarded-For only when proxy headers are trusted."""
    if settings.trust_proxy_headers:
        xff = request.headers.get("x-forwarded-for")
        if xff:
            return xff.split(",")[0].strip()[:64]
        x_real = request.headers.get("x-real-ip")
        if x_real:
            return x_real.strip()[:64]
    if request.client and request.client.host:
        return request.client.host[:64]
    return "unknown"


async def create_user_session(
    db: AsyncSession,
    user: User,
    request: Request,
    response: Response,
    settings: Settings,
) -> Session:
    """Create a persistent session row and set session + CSRF cookies."""
    raw_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(24)
    now = utcnow()
    expires_at = now + timedelta(hours=settings.session_ttl_hours)

    session = Session(
        user_id=user.id,
        token_hash=hash_session_token(raw_token),
        csrf_token=csrf_token,
        expires_at=expires_at,
        ip_address=get_client_ip(request, settings),
        user_agent=(request.headers.get("user-agent") or "")[:512] or None,
        created_at=now,
    )
    db.add(session)
    user.last_login_at = now
    await db.commit()
    await db.refresh(session)

    secure = should_use_secure_cookie(request, settings)
    max_age = settings.session_ttl_hours * 3600

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=secure,
        max_age=max_age,
        path="/",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        samesite="lax",
        secure=secure,
        max_age=max_age,
        path="/",
    )
    return session


def clear_session_cookies(response: Response) -> None:
    """Delete session and CSRF cookies from the client."""
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(key=CSRF_COOKIE_NAME, path="/")


async def load_active_session(
    db: AsyncSession, raw_token: str | None
) -> tuple[Session, User] | None:
    """Validate raw session token and return (session, user) if active."""
    if not raw_token:
        return None
    token_hash = hash_session_token(raw_token)
    stmt = (
        select(Session, User)
        .join(User, Session.user_id == User.id)
        .where(Session.token_hash == token_hash)
    )
    row = (await db.execute(stmt)).first()
    if not row:
        return None
    session, user = row
    if session.revoked_at is not None or not user.is_active:
        return None
    expires_at = ensure_utc(session.expires_at)
    if expires_at is None or expires_at <= utcnow():
        return None
    return session, user


async def revoke_session(db: AsyncSession, session_id: int) -> None:
    """Mark a session row as revoked."""
    await db.execute(
        update(Session)
        .where(Session.id == session_id, Session.revoked_at.is_(None))
        .values(revoked_at=utcnow())
    )
    await db.commit()


def verify_csrf_tokens(session: Session, request: Request) -> bool:
    """Verify header X-CSRF-Token matches both the session and CSRF cookie."""
    header_token = request.headers.get(CSRF_HEADER_NAME)
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME)
    if not header_token or not cookie_token:
        return False
    return hmac.compare_digest(session.csrf_token, header_token) and hmac.compare_digest(
        cookie_token, header_token
    )
