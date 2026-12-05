"""Authentication, first-run setup, OIDC flow, users, and sessions endpoints."""

from __future__ import annotations

from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas import (
    AuthStatusOut,
    CreateUserRequest,
    LoginRequest,
    SetupRequest,
    UpdateUserRequest,
    UserOut,
)
from app.auth.dependencies import (
    AuthContext,
    get_db,
    record_audit_log,
    require_admin,
    require_csrf,
    require_user,
)
from app.auth.oidc import OidcError, OidcService
from app.auth.passwords import hash_password, validate_password_strength, verify_password
from app.auth.sessions import (
    clear_session_cookies,
    create_user_session,
    get_client_ip,
    revoke_session,
)
from app.config import BootstrapTokenManager, Settings
from app.db.database import utcnow
from app.db.models import Session, User

router = APIRouter(tags=["auth"])


def _external_base_url(request: Request, settings: Settings) -> str:
    scheme = request.url.scheme
    host = request.headers.get("host") or request.url.netloc
    if settings.trust_proxy_headers:
        xf_proto = request.headers.get("x-forwarded-proto")
        xf_host = request.headers.get("x-forwarded-host")
        if xf_proto:
            scheme = xf_proto.split(",")[0].strip()
        if xf_host:
            host = xf_host.split(",")[0].strip()
    return f"{scheme}://{host}"


@router.get("/auth/status", response_model=AuthStatusOut)
async def auth_status(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> AuthStatusOut:
    user_count = (await db.execute(select(func.count(User.id)))).scalar_one()
    oidc_service: OidcService = request.app.state.oidc_service
    provider = await oidc_service.get_provider(db)
    oidc_enabled = bool(
        provider and provider.enabled and provider.issuer_url and provider.client_id
    )
    local_enabled = True
    if provider and provider.disable_local_login and oidc_enabled:
        local_enabled = False
    return AuthStatusOut(
        setup_required=(user_count == 0),
        local_login_enabled=local_enabled,
        oidc_enabled=oidc_enabled,
        oidc_display_name=provider.display_name if provider else "OIDC SSO",
    )


@router.post("/auth/setup")
async def initial_setup(
    payload: SetupRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> dict[str, object]:
    user_count = (await db.execute(select(func.count(User.id)))).scalar_one()
    if user_count > 0:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Initial setup has already been completed.",
        )

    bootstrap_mgr: BootstrapTokenManager = request.app.state.bootstrap_mgr
    if not bootstrap_mgr.verify(payload.bootstrap_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid setup bootstrap token.",
        )

    pw_err = validate_password_strength(payload.password)
    if pw_err:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=pw_err)

    user = User(
        username=payload.username.strip().lower(),
        email=payload.email.strip() if payload.email else None,
        password_hash=hash_password(payload.password),
        role="admin",
        auth_source="local",
        is_active=True,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    bootstrap_mgr.clear()

    settings: Settings = request.app.state.settings
    session = await create_user_session(db, user, request, response, settings)
    await record_audit_log(
        db,
        event_type="initial_setup",
        target=user.username,
        actor=user,
        ip_address=get_client_ip(request, settings),
    )
    return {
        "user": UserOut.model_validate(user).model_dump(),
        "csrf_token": session.csrf_token,
    }


@router.post("/auth/login")
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> dict[str, object]:
    settings: Settings = request.app.state.settings
    rate_limiter = request.app.state.rate_limiter
    oidc_service: OidcService = request.app.state.oidc_service

    user_count = (await db.execute(select(func.count(User.id)))).scalar_one()
    if user_count == 0:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Initial setup has not been completed yet.",
        )

    provider = await oidc_service.get_provider(db)
    if provider and provider.enabled and provider.disable_local_login:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Local password login is disabled; sign in with OIDC.",
        )

    client_ip = get_client_ip(request, settings)
    username_clean = payload.username.strip().lower()
    for key in (f"ip:{client_ip}", f"user:{username_clean}"):
        allowed, retry_after = rate_limiter.check_allowed(key)
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed login attempts. Try again later.",
                headers={"Retry-After": str(retry_after)},
            )

    user = (
        await db.execute(select(User).where(User.username == username_clean))
    ).scalar_one_or_none()
    valid = False
    new_hash = None
    if user and user.is_active and user.auth_source == "local" and user.password_hash:
        valid, new_hash = verify_password(user.password_hash, payload.password)

    if not valid or user is None:
        rate_limiter.record_failure(f"ip:{client_ip}")
        rate_limiter.record_failure(f"user:{username_clean}")
        await record_audit_log(
            db,
            event_type="login_failed",
            target=username_clean,
            ip_address=client_ip,
            details={"reason": "invalid_credentials"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    rate_limiter.reset(f"ip:{client_ip}")
    rate_limiter.reset(f"user:{username_clean}")
    if new_hash:
        user.password_hash = new_hash
        await db.commit()

    session = await create_user_session(db, user, request, response, settings)
    await record_audit_log(
        db,
        event_type="login_success",
        target=user.username,
        actor=user,
        ip_address=client_ip,
        details={"auth_source": "local"},
    )
    return {
        "user": UserOut.model_validate(user).model_dump(),
        "csrf_token": session.csrf_token,
    }


@router.post("/auth/logout")
async def logout(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    ctx: AuthContext = Depends(require_csrf),
) -> dict[str, bool]:
    settings: Settings = request.app.state.settings
    await revoke_session(db, ctx.session.id)
    clear_session_cookies(response)
    await record_audit_log(
        db,
        event_type="logout",
        target=ctx.user.username,
        actor=ctx.user,
        ip_address=get_client_ip(request, settings),
    )
    return {"ok": True}


@router.get("/auth/me")
async def get_me(ctx: AuthContext = Depends(require_user)) -> dict[str, object]:
    return {
        "user": UserOut.model_validate(ctx.user).model_dump(),
        "csrf_token": ctx.session.csrf_token,
    }


@router.get("/auth/oidc/login")
async def oidc_login(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> RedirectResponse:
    settings: Settings = request.app.state.settings
    oidc_service: OidcService = request.app.state.oidc_service
    provider = await oidc_service.get_provider(db)
    if provider is None:
        raise HTTPException(status_code=400, detail="OIDC is not configured.")

    redirect_uri = f"{_external_base_url(request, settings)}/api/v1/auth/oidc/callback"
    redirect_resp = RedirectResponse(url="/", status_code=status.HTTP_302_FOUND)
    try:
        auth_url = await oidc_service.start_login(
            provider, redirect_uri, request, redirect_resp, settings
        )
    except OidcError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    redirect_resp.headers["location"] = auth_url
    return redirect_resp


@router.get("/auth/oidc/callback", response_model=None)
async def oidc_callback(
    request: Request,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
    error_description: str | None = None,
    response_mode: str = Query(default="redirect", alias="format"),
    db: AsyncSession = Depends(get_db),
) -> Response:
    settings: Settings = request.app.state.settings
    oidc_service: OidcService = request.app.state.oidc_service
    client_ip = get_client_ip(request, settings)

    if error:
        msg = error_description or error
        if response_mode == "json":
            raise HTTPException(status_code=400, detail=msg)
        return RedirectResponse(url=f"/login?oidc_error={quote(msg)}", status_code=302)

    if not code or not state:
        msg = "Missing OIDC authorization code or state."
        if response_mode == "json":
            raise HTTPException(status_code=400, detail=msg)
        return RedirectResponse(url=f"/login?oidc_error={quote(msg)}", status_code=302)

    provider = await oidc_service.get_provider(db)
    if provider is None or not provider.enabled:
        msg = "OIDC provider is not enabled."
        if response_mode == "json":
            raise HTTPException(status_code=400, detail=msg)
        return RedirectResponse(url=f"/login?oidc_error={quote(msg)}", status_code=302)

    resp: Response
    if response_mode == "json":
        resp = JSONResponse({"ok": True})
    else:
        resp = RedirectResponse(url="/", status_code=302)

    try:
        result = await oidc_service.handle_callback(db, provider, code, state, request, resp)
    except OidcError as exc:
        await record_audit_log(
            db,
            event_type="oidc_login_failed",
            target="oidc",
            ip_address=client_ip,
            details={"reason": exc.message},
        )
        if response_mode == "json":
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
        return RedirectResponse(
            url=f"/login?oidc_error={quote(exc.message)}", status_code=302
        )

    session = await create_user_session(db, result.user, request, resp, settings)
    await record_audit_log(
        db,
        event_type="login_success",
        target=result.user.username,
        actor=result.user,
        ip_address=client_ip,
        details={"auth_source": "oidc", "groups": result.groups},
    )
    if response_mode == "json":
        payload = {
            "user": UserOut.model_validate(result.user).model_dump(mode="json"),
            "csrf_token": session.csrf_token,
        }
        json_resp = JSONResponse(payload)
        for header_name, header_val in resp.headers.items():
            if header_name.lower() == "set-cookie":
                json_resp.headers.append("set-cookie", header_val)
        return json_resp
    return resp


@router.get("/users", response_model=list[UserOut])
async def list_users(
    _ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> list[UserOut]:
    users = (await db.execute(select(User).order_by(User.id.asc()))).scalars().all()
    return [UserOut.model_validate(u) for u in users]


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def create_user(
    payload: CreateUserRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> UserOut:
    username = payload.username.strip().lower()
    existing = (
        await db.execute(select(User).where(User.username == username))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=409, detail=f"User '{username}' already exists.")

    pw_err = validate_password_strength(payload.password)
    if pw_err:
        raise HTTPException(status_code=422, detail=pw_err)

    user = User(
        username=username,
        email=payload.email.strip() if payload.email else None,
        password_hash=hash_password(payload.password),
        role=payload.role,
        auth_source="local",
        is_active=True,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    await record_audit_log(
        db,
        event_type="user_created",
        target=user.username,
        actor=ctx.user,
        ip_address=get_client_ip(request, request.app.state.settings),
        details={"role": user.role},
    )
    return UserOut.model_validate(user)


@router.patch("/users/{user_id}", response_model=UserOut)
async def update_user(
    user_id: int,
    payload: UpdateUserRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> UserOut:
    user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=404, detail="User not found.")

    if user.id == ctx.user.id and (payload.role == "viewer" or payload.is_active is False):
        raise HTTPException(
            status_code=400, detail="Cannot demote or deactivate your own active session user."
        )

    if payload.email is not None:
        user.email = payload.email.strip() or None
    if payload.role is not None:
        user.role = payload.role
    if payload.is_active is not None:
        user.is_active = payload.is_active
    if payload.password is not None:
        pw_err = validate_password_strength(payload.password)
        if pw_err:
            raise HTTPException(status_code=422, detail=pw_err)
        user.password_hash = hash_password(payload.password)

    await db.commit()
    await db.refresh(user)
    await record_audit_log(
        db,
        event_type="user_updated",
        target=user.username,
        actor=ctx.user,
        ip_address=get_client_ip(request, request.app.state.settings),
        details={"role": user.role, "is_active": user.is_active},
    )
    return UserOut.model_validate(user)


@router.delete("/users/{user_id}")
async def delete_user(
    user_id: int,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict[str, bool]:
    if user_id == ctx.user.id:
        raise HTTPException(status_code=400, detail="Cannot delete your own user account.")
    user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=404, detail="User not found.")
    username = user.username
    await db.delete(user)
    await db.commit()
    await record_audit_log(
        db,
        event_type="user_deleted",
        target=username,
        actor=ctx.user,
        ip_address=get_client_ip(request, request.app.state.settings),
    )
    return {"ok": True}


@router.get("/sessions")
async def list_sessions(
    ctx: AuthContext = Depends(require_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, object]]:
    stmt = select(Session, User.username).join(User, Session.user_id == User.id)
    if ctx.user.role != "admin":
        stmt = stmt.where(Session.user_id == ctx.user.id)
    stmt = stmt.where(Session.revoked_at.is_(None), Session.expires_at > utcnow()).order_by(
        Session.created_at.desc()
    )
    rows = (await db.execute(stmt)).all()
    return [
        {
            "id": sess.id,
            "user_id": sess.user_id,
            "username": uname,
            "ip_address": sess.ip_address,
            "user_agent": sess.user_agent,
            "created_at": sess.created_at.isoformat(),
            "expires_at": sess.expires_at.isoformat(),
            "is_current": sess.id == ctx.session.id,
        }
        for sess, uname in rows
    ]


@router.delete("/sessions/{session_id}")
async def revoke_session_endpoint(
    session_id: int,
    ctx: AuthContext = Depends(require_csrf),
    db: AsyncSession = Depends(get_db),
) -> dict[str, bool]:
    sess = (await db.execute(select(Session).where(Session.id == session_id))).scalar_one_or_none()
    if sess is None:
        raise HTTPException(status_code=404, detail="Session not found.")
    if ctx.user.role != "admin" and sess.user_id != ctx.user.id:
        raise HTTPException(status_code=403, detail="Not permitted to revoke this session.")
    await revoke_session(db, session_id)
    return {"ok": True}
