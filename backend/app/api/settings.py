"""OIDC configuration, retention/pruning, redacted config export, and audit logs."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas import (
    OidcSettingsOut,
    OidcSettingsUpdateRequest,
    OidcTestRequest,
    RetentionSettingsUpdateRequest,
    WebUiSettingsOut,
    WebUiSettingsUpdateRequest,
)
from app.auth.dependencies import (
    AuthContext,
    get_db,
    record_audit_log,
    require_admin,
)
from app.auth.oidc import OidcError, OidcService, validate_issuer_url
from app.auth.sessions import get_client_ip
from app.avahi.network import InterfaceInfo, NetworkInterfaceService
from app.avahi.services_manager import AvahiStaticManager
from app.config import SecretBox, Settings
from app.db.models import AppSetting, AuditLog, FilterRule, InterfaceRepeater, OidcProvider
from app.db.retention import get_db_stats, get_retention_settings, prune_old_data
from app.security.redaction import redact_dict
from app.web_ui import (
    WebUiBindingConfig,
    WebUiServerController,
    detect_request_interface,
    get_web_ui_settings,
    normalize_web_ui_config,
    save_web_ui_settings,
)

router = APIRouter(tags=["settings"])


def _oidc_to_out(provider: OidcProvider | None, request: Request) -> OidcSettingsOut:
    if provider is None:
        return OidcSettingsOut(
            enabled=False,
            display_name="OIDC SSO",
            issuer_url="",
            client_id="",
            has_client_secret=False,
            scopes="openid profile email",
            groups_claim="groups",
            admin_groups=[],
            viewer_groups=[],
            auto_provision=True,
            disable_local_login=False,
            verified_admin_login_at=None,
            redirect_uri_hint=f"{request.base_url}api/v1/auth/oidc/callback",
        )
    return OidcSettingsOut(
        enabled=provider.enabled,
        display_name=provider.display_name,
        issuer_url=provider.issuer_url,
        client_id=provider.client_id,
        has_client_secret=bool(provider.client_secret_enc),
        scopes=provider.scopes,
        groups_claim=provider.groups_claim,
        admin_groups=list(provider.admin_groups_json or []),
        viewer_groups=list(provider.viewer_groups_json or []),
        auto_provision=provider.auto_provision,
        disable_local_login=provider.disable_local_login,
        verified_admin_login_at=provider.verified_admin_login_at,
        redirect_uri_hint=f"{str(request.base_url).rstrip('/')}/api/v1/auth/oidc/callback",
    )


@router.get("/settings/oidc", response_model=OidcSettingsOut)
async def get_oidc_settings(
    request: Request,
    _ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> OidcSettingsOut:
    oidc_service: OidcService = request.app.state.oidc_service
    provider = await oidc_service.get_provider(db)
    return _oidc_to_out(provider, request)


@router.put("/settings/oidc", response_model=OidcSettingsOut)
async def update_oidc_settings(
    payload: OidcSettingsUpdateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> OidcSettingsOut:
    secret_box: SecretBox = request.app.state.secret_box
    oidc_service: OidcService = request.app.state.oidc_service
    provider = await oidc_service.get_provider(db)

    issuer = payload.issuer_url.strip()
    if payload.enabled or issuer:
        if not issuer:
            raise HTTPException(status_code=422, detail="OIDC Issuer URL is required when enabled.")
        try:
            issuer = validate_issuer_url(issuer)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    if payload.enabled and not payload.client_id.strip():
        raise HTTPException(status_code=422, detail="OIDC Client ID is required when enabled.")

    if provider is None:
        provider = OidcProvider()
        db.add(provider)

    if payload.disable_local_login:
        if not payload.enabled or provider.verified_admin_login_at is None:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Local login can only be disabled after at least one verified OIDC admin login."
                ),
            )

    provider.enabled = payload.enabled
    provider.display_name = payload.display_name.strip()
    provider.issuer_url = issuer
    provider.client_id = payload.client_id.strip()
    provider.scopes = payload.scopes.strip() or "openid profile email"
    provider.groups_claim = payload.groups_claim.strip() or "groups"
    provider.admin_groups_json = [g.strip() for g in payload.admin_groups if g.strip()]
    provider.viewer_groups_json = [g.strip() for g in payload.viewer_groups if g.strip()]
    provider.auto_provision = payload.auto_provision
    provider.disable_local_login = payload.disable_local_login

    if payload.clear_client_secret:
        provider.client_secret_enc = None
    elif payload.client_secret:
        provider.client_secret_enc = secret_box.encrypt(payload.client_secret)

    await db.commit()
    await db.refresh(provider)

    await record_audit_log(
        db,
        event_type="oidc_settings_updated",
        target="oidc_providers",
        actor=ctx.user,
        ip_address=get_client_ip(request, request.app.state.settings),
        details={
            "enabled": provider.enabled,
            "issuer_url": provider.issuer_url,
            "disable_local_login": provider.disable_local_login,
        },
    )
    return _oidc_to_out(provider, request)


@router.post("/settings/oidc/test-discovery")
async def test_oidc_discovery(
    payload: OidcTestRequest,
    request: Request,
    _ctx: AuthContext = Depends(require_admin),
) -> dict[str, Any]:
    oidc_service: OidcService = request.app.state.oidc_service
    try:
        doc = await oidc_service.fetch_discovery(payload.issuer_url, force_refresh=True)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except OidcError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    return {
        "ok": True,
        "issuer": doc.get("issuer"),
        "authorization_endpoint": doc.get("authorization_endpoint"),
        "token_endpoint": doc.get("token_endpoint"),
        "jwks_uri": doc.get("jwks_uri"),
        "userinfo_endpoint": doc.get("userinfo_endpoint"),
        "scopes_supported": doc.get("scopes_supported", []),
    }


@router.get("/settings/retention")
async def get_retention(
    request: Request,
    _ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    settings: Settings = request.app.state.settings
    cfg = await get_retention_settings(db)
    stats = await get_db_stats(db, settings.resolved_db_path)
    return {"retention": cfg, "stats": stats}


@router.put("/settings/retention")
async def update_retention(
    payload: RetentionSettingsUpdateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    existing = (
        await db.execute(select(AppSetting).where(AppSetting.key == "retention"))
    ).scalar_one_or_none()
    data = payload.model_dump()
    if existing is None:
        db.add(AppSetting(key="retention", value_json=data))
    else:
        existing.value_json = data
    await db.commit()
    await record_audit_log(
        db,
        event_type="retention_settings_updated",
        target="app_settings",
        actor=ctx.user,
        ip_address=get_client_ip(request, request.app.state.settings),
        details=data,
    )
    return {"retention": data}


@router.post("/settings/prune")
async def run_prune(
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict[str, int]:
    deleted = await prune_old_data(db, engine=request.app.state.engine)
    await record_audit_log(
        db,
        event_type="retention_pruned",
        target="database",
        actor=ctx.user,
        ip_address=get_client_ip(request, request.app.state.settings),
        details=deleted,
    )
    return deleted


def _build_web_ui_out(
    *,
    request: Request,
    settings: Settings,
    cfg: WebUiBindingConfig,
    interfaces: list[InterfaceInfo],
    controller: WebUiServerController | None,
    rebind_scheduled: bool = False,
    restart_required: bool = False,
) -> WebUiSettingsOut:
    server_info = request.scope.get("server")
    local_host = (
        str(server_info[0])
        if isinstance(server_info, (tuple, list)) and len(server_info) >= 1
        else None
    )
    req_ip, req_iface = detect_request_interface(local_host, interfaces)

    if controller is not None:
        active_bindings = list(controller.active_bindings)
        active_interfaces = list(controller.active_interfaces)
        warnings = list(controller.warnings)
    elif cfg.bind_all:
        active_bindings = [f"{settings.host}:{settings.port}"]
        active_interfaces = ["*"]
        warnings = []
    else:
        targets = list(cfg.interfaces)
        if cfg.allow_loopback and "lo" not in targets:
            targets.append("lo")
        active_bindings = [f"0.0.0.0%{name}:{settings.port}" for name in targets]
        active_interfaces = targets
        warnings = []

    return WebUiSettingsOut(
        bind_all=cfg.bind_all,
        interfaces=cfg.interfaces,
        allow_loopback=cfg.allow_loopback,
        port=settings.port,
        env_host=settings.host,
        managed_by_server=controller is not None,
        active_bindings=active_bindings,
        active_interfaces=active_interfaces,
        warnings=warnings,
        current_request_ip=req_ip,
        current_request_interface=req_iface,
        rebind_scheduled=rebind_scheduled,
        restart_required=restart_required,
    )


@router.get("/settings/web-ui", response_model=WebUiSettingsOut)
async def get_web_ui(
    request: Request,
    _ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> WebUiSettingsOut:
    settings: Settings = request.app.state.settings
    network_svc: NetworkInterfaceService = request.app.state.network_service
    controller: WebUiServerController | None = getattr(
        request.app.state, "web_ui_controller", None
    )
    cfg = await get_web_ui_settings(db, settings)
    interfaces = await network_svc.list_interfaces(include_loopback=True)
    return _build_web_ui_out(
        request=request,
        settings=settings,
        cfg=cfg,
        interfaces=interfaces,
        controller=controller,
    )


@router.put("/settings/web-ui", response_model=WebUiSettingsOut)
async def update_web_ui(
    payload: WebUiSettingsUpdateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> WebUiSettingsOut:
    settings: Settings = request.app.state.settings
    network_svc: NetworkInterfaceService = request.app.state.network_service
    controller: WebUiServerController | None = getattr(
        request.app.state, "web_ui_controller", None
    )

    try:
        cfg = normalize_web_ui_config(
            payload.bind_all,
            payload.interfaces,
            payload.allow_loopback,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    interfaces = await network_svc.list_interfaces(include_loopback=True)
    if not cfg.bind_all and cfg.interfaces:
        known = {iface.name for iface in interfaces}
        unknown = [name for name in cfg.interfaces if name not in known]
        if unknown:
            raise HTTPException(
                status_code=422,
                detail=f"Unknown network interface(s): {', '.join(unknown)}",
            )

    await save_web_ui_settings(db, cfg)
    await record_audit_log(
        db,
        event_type="web_ui_settings_updated",
        target="app_settings",
        actor=ctx.user,
        ip_address=get_client_ip(request, settings),
        details=cfg.to_dict(),
    )

    rebind_scheduled = False
    restart_required = True
    if controller is not None:
        rebind_scheduled = controller.request_rebind(delay=0.35)
        restart_required = not rebind_scheduled

    return _build_web_ui_out(
        request=request,
        settings=settings,
        cfg=cfg,
        interfaces=interfaces,
        controller=controller,
        rebind_scheduled=rebind_scheduled,
        restart_required=restart_required,
    )


@router.get("/settings/export")
async def export_redacted_backup(
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    oidc_service: OidcService = request.app.state.oidc_service
    static_mgr: AvahiStaticManager = request.app.state.avahi_static_mgr

    rules_stmt = select(FilterRule).order_by(FilterRule.priority.asc(), FilterRule.id.asc())
    rules = (await db.execute(rules_stmt)).scalars().all()
    repeaters = (
        await db.execute(select(InterfaceRepeater).order_by(InterfaceRepeater.id.asc()))
    ).scalars().all()
    settings_rows = (await db.execute(select(AppSetting))).scalars().all()
    provider = await oidc_service.get_provider(db)

    await record_audit_log(
        db,
        event_type="config_exported",
        target="backup",
        actor=ctx.user,
        ip_address=get_client_ip(request, request.app.state.settings),
    )

    payload = {
        "repeaters": [
            {
                "id": rep.id,
                "name": rep.name,
                "description": rep.description,
                "source_interfaces": list(rep.source_interfaces_json or []),
                "target_interfaces": list(rep.target_interfaces_json or []),
                "bidirectional": rep.bidirectional,
                "enabled": rep.enabled,
            }
            for rep in repeaters
        ],
        "rules": [
            {
                "name": r.name,
                "description": r.description,
                "enabled": r.enabled,
                "priority": r.priority,
                "action": r.action,
                "source_interfaces": r.source_interfaces_json,
                "target_interfaces": r.target_interfaces_json,
                "source_cidrs": r.source_cidrs_json,
                "service_types": r.service_types_json,
                "instance_pattern": r.instance_pattern,
                "hostname_pattern": r.hostname_pattern,
                "record_types": r.record_types_json,
                "ip_version": r.ip_version,
                "log_matches": r.log_matches,
                "last_match": r.last_match,
            }
            for r in rules
        ],
        "settings": {row.key: row.value_json for row in settings_rows},
        "oidc": _oidc_to_out(provider, request).model_dump(mode="json"),
        "static_services": static_mgr.list_services(),
        "static_hosts": static_mgr.list_hosts(),
    }
    return redact_dict(payload)


@router.get("/audit-logs")
async def list_audit_logs(
    event_type: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(AuditLog)
    count_stmt = select(func.count(AuditLog.id))
    if event_type:
        stmt = stmt.where(AuditLog.event_type == event_type)
        count_stmt = count_stmt.where(AuditLog.event_type == event_type)
    total = (await db.execute(count_stmt)).scalar_one()
    rows = (
        await db.execute(
            stmt.order_by(AuditLog.timestamp.desc(), AuditLog.id.desc()).offset(offset).limit(limit)
        )
    ).scalars().all()
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [
            {
                "id": r.id,
                "timestamp": r.timestamp.isoformat(),
                "actor_username": r.actor_username,
                "event_type": r.event_type,
                "target": r.target,
                "ip_address": r.ip_address,
                "details": r.details_json,
            }
            for r in rows
        ],
    }
