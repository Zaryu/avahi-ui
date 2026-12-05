"""FastAPI authentication, RBAC, CSRF, and audit logging dependencies."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.sessions import SESSION_COOKIE_NAME, load_active_session, verify_csrf_tokens
from app.db.models import AuditLog, Session, User
from app.security.redaction import redact_dict


@dataclass
class AuthContext:
    user: User
    session: Session


async def get_db(request: Request) -> AsyncSession:  # type: ignore[misc]
    """Yield an async SQLAlchemy session from app state."""
    session_factory = request.app.state.session_factory
    async with session_factory() as session:
        yield session


async def get_optional_auth(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> AuthContext | None:
    """Return active AuthContext if session cookie is valid, else None."""
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    loaded = await load_active_session(db, raw_token)
    if loaded is None:
        return None
    session, user = loaded
    return AuthContext(user=user, session=session)


async def require_user(
    ctx: AuthContext | None = Depends(get_optional_auth),
) -> AuthContext:
    """Require an authenticated active user."""
    if ctx is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    return ctx


async def require_csrf(
    request: Request,
    ctx: AuthContext = Depends(require_user),
) -> AuthContext:
    """Enforce CSRF header + cookie check on mutating authenticated endpoints."""
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        if not verify_csrf_tokens(ctx.session, request):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid or missing CSRF token.",
            )
    return ctx


async def require_admin(
    ctx: AuthContext = Depends(require_csrf),
) -> AuthContext:
    """Require an authenticated admin user (plus CSRF check on mutations)."""
    if ctx.user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required.",
        )
    return ctx


async def record_audit_log(
    db: AsyncSession,
    *,
    event_type: str,
    target: str = "",
    actor: User | None = None,
    ip_address: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Persist a redacted entry into audit_log."""
    entry = AuditLog(
        actor_user_id=actor.id if actor else None,
        actor_username=actor.username if actor else "system",
        event_type=event_type,
        target=target[:255],
        ip_address=ip_address,
        details_json=redact_dict(details or {}),
    )
    db.add(entry)
    await db.commit()
